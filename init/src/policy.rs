// SPDX-License-Identifier: GPL-3.0-or-later
//
//! init's restart policy (ITEM-046 #46.2): backoff schedule, stable-run
//! reset and crash-loop detector. Pure: no I/O and no clock reads -- the
//! supervise loop passes the `Instant`s in, so host tests drive it with
//! synthetic times.
//!
//! Constants are the ones `docs/pseudobsd.md` "The first init (#46,
//! design 2026-11-19)" records; they live here and nowhere else.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Delay before the first restart (and after a stable run).
pub const FIRST_BACKOFF: Duration = Duration::from_secs(1);
/// The delay never grows past this.
pub const BACKOFF_CAP: Duration = Duration::from_secs(30);
/// A run at least this long resets the backoff to `FIRST_BACKOFF`.
pub const STABLE_RUN: Duration = Duration::from_secs(60);
/// This many exits ...
pub const LOOP_EXITS: usize = 5;
/// ... within this window (inclusive) is a crash loop: give up.
pub const LOOP_WINDOW: Duration = Duration::from_secs(120);

/// What to do after the supervised process exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Restart after `delay`; this is restart number `n` (1-based).
    Restart { delay: Duration, n: u32 },
    /// `LOOP_EXITS` exits within `LOOP_WINDOW`: stop restarting.
    GiveUp,
}

/// Restart state across the supervised process's lifetimes.
#[derive(Debug, Clone)]
pub struct Policy {
    next_backoff: Duration,
    restarts: u32,
    exits: VecDeque<Instant>,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy {
    pub fn new() -> Self {
        Self {
            next_backoff: FIRST_BACKOFF,
            restarts: 0,
            exits: VecDeque::with_capacity(LOOP_EXITS),
        }
    }

    /// Record one exit of a process started at `started` that exited at
    /// `exited` (`exited >= started`), and decide. Every exit counts,
    /// whatever its status -- exit 0 included (a supervised daemon has no
    /// reason to exit, and a crashed child can reach the parent as exit 0).
    pub fn on_exit(&mut self, started: Instant, exited: Instant) -> Decision {
        if exited.saturating_duration_since(started) >= STABLE_RUN {
            self.next_backoff = FIRST_BACKOFF;
        }
        while let Some(&t) = self.exits.front() {
            if exited.saturating_duration_since(t) > LOOP_WINDOW {
                self.exits.pop_front();
            } else {
                break;
            }
        }
        self.exits.push_back(exited);
        if self.exits.len() >= LOOP_EXITS {
            return Decision::GiveUp;
        }
        let delay = self.next_backoff;
        self.next_backoff = (delay * 2).min(BACKOFF_CAP);
        self.restarts += 1;
        Decision::Restart { delay, n: self.restarts }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    // Feed exits at the given (start, exit) offsets in seconds from t0.
    fn run(p: &mut Policy, t0: Instant, runs: &[(u64, u64)]) -> Vec<Decision> {
        runs.iter().map(|&(a, b)| p.on_exit(t0 + s(a), t0 + s(b))).collect()
    }

    fn delays(d: &[Decision]) -> Vec<u64> {
        d.iter()
            .map(|d| match d {
                Decision::Restart { delay, .. } => delay.as_secs(),
                Decision::GiveUp => u64::MAX,
            })
            .collect()
    }

    #[test]
    fn backoff_doubles_to_the_cap() {
        // Runs of 39 s, exits 40 s apart: never stable, never 5 in 120 s.
        let t0 = Instant::now();
        let mut p = Policy::new();
        let runs: Vec<(u64, u64)> = (0..8).map(|i| (i * 40 + 1, i * 40 + 40)).collect();
        let d = run(&mut p, t0, &runs);
        assert_eq!(delays(&d), vec![1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(d[7], Decision::Restart { delay: s(30), n: 8 });
    }

    #[test]
    fn stable_run_resets_backoff() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        // Three short runs 40 s apart -> 1, 2, 4.
        let d = run(&mut p, t0, &[(1, 40), (41, 80), (81, 120)]);
        assert_eq!(delays(&d), vec![1, 2, 4]);
        // One 60 s run -> back to 1, then doubling again.
        let d = run(&mut p, t0, &[(125, 185), (186, 225)]);
        assert_eq!(delays(&d), vec![1, 2]);
    }

    #[test]
    fn a_59_second_run_does_not_reset() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        let d = run(&mut p, t0, &[(0, 40), (41, 100)]);
        assert_eq!(delays(&d), vec![1, 2]);
    }

    #[test]
    fn five_exits_in_120_s_give_up() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        let d = run(&mut p, t0, &[(0, 0), (1, 1), (3, 3), (7, 7), (15, 15)]);
        assert_eq!(delays(&d[..4]), vec![1, 2, 4, 8]);
        assert_eq!(d[4], Decision::GiveUp);
    }

    #[test]
    fn five_exits_exactly_120_s_apart_end_to_end_give_up() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        let d = run(&mut p, t0, &[(0, 0), (30, 30), (60, 60), (90, 90), (120, 120)]);
        assert_eq!(d[4], Decision::GiveUp);
    }

    #[test]
    fn five_exits_spread_over_more_than_120_s_do_not() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        let d = run(&mut p, t0, &[(0, 0), (31, 31), (62, 62), (93, 93), (121, 121)]);
        assert!(d.iter().all(|d| matches!(d, Decision::Restart { .. })), "{:?}", d);
        assert_eq!(d[4], Decision::Restart { delay: s(16), n: 5 });
    }

    #[test]
    fn exit_zero_counts_like_any_exit() {
        // The policy never sees a status: five quick exits give up whatever
        // they were. This pins that on_exit takes no status at all.
        let t0 = Instant::now();
        let mut p = Policy::new();
        for i in 0..4 {
            assert!(matches!(p.on_exit(t0 + s(i), t0 + s(i)), Decision::Restart { .. }));
        }
        assert_eq!(p.on_exit(t0 + s(4), t0 + s(4)), Decision::GiveUp);
    }
}
