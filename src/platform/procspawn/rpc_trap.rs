// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Call a function inside the stopped tracee and let it RUN to a return
//! trap, instead of single-stepping every instruction (ITEM-164).
//!
//! `tracer::rpc_func` single-steps the whole callee: one `PT_STEP`, one
//! `waitpid` and one `PT_GETREGS` per instruction. For libc's `setenv`
//! (called once per environment variable by `loader::prep_child_identity`,
//! #52.6) that cost ~0.38 s per call in a pty session's spawns, ~4.6 s per
//! spawn (ITEM-164 "Evidence"). Here the callee instead gets a return
//! address that points at an `int3` byte the loader already owns (the
//! `entry + 58` breakpoint byte, which the child has already executed
//! past), the tracee is continued once, and the call is over when the
//! tracee stops with `SIGTRAP` at that byte.
//!
//! The return address is written into a fresh slot BELOW the tracee's
//! current stack pointer and its 128-byte red zone, so nothing the tracee
//! already holds on its stack is touched, and the callee starts with the
//! SysV entry alignment (`rsp mod 16 == 8`, as right after a `call`).
//!
//! Everything here is pure logic over the `TrapTracee` trait, so the
//! bookkeeping (registers restored on every path, bounded wait, stop
//! classification) is host-tested against a mock; the ptrace binding
//! lives in `loader.rs` (PS5 only).

/// SysV AMD64 red zone below `rsp` that leaf code may use without moving
/// `rsp`; the return slot goes below it.
pub const RED_ZONE: u64 = 128;

/// FreeBSD `SIGTRAP`.
pub const SIGTRAP: i32 = 5;

/// Where the callee's `rsp` points at entry: an 8-byte return slot below
/// the red zone, placed so `rsp mod 16 == 8` (the alignment a `call`
/// leaves). `[rsp]` receives the trap address.
pub fn trap_call_rsp(saved_rsp: u64) -> u64 {
    let base = (saved_rsp - RED_ZONE) & !0xf;
    base - 8
}

/// How a `waitpid` status after the continue reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopKind {
    /// Stopped by `SIGTRAP`.
    Trap,
    /// Stopped by some other signal (a fault inside the callee, or a
    /// pending signal delivered while it ran).
    OtherSignal(i32),
    /// Not a stop at all (exited or killed).
    NotStopped,
}

/// Classify a FreeBSD `waitpid` status: `WIFSTOPPED` is
/// `(status & 0177) == 0177`, `WSTOPSIG` is `status >> 8`.
pub fn classify_stop(status: i32) -> StopKind {
    if status & 0o177 != 0o177 {
        return StopKind::NotStopped;
    }
    let sig = (status >> 8) & 0xff;
    if sig == SIGTRAP {
        StopKind::Trap
    } else {
        StopKind::OtherSignal(sig)
    }
}

/// Whether `rip` at the trap stop is the trap byte itself or just past it
/// (`int3` is one byte and x86 reports the address after it; accepting
/// both keeps a kernel that rewinds `rip` from failing every spawn --
/// the registers are restored from the saved copy either way).
pub fn rip_at_trap(rip: u64, bp_addr: u64) -> bool {
    rip == bp_addr.wrapping_add(1) || rip == bp_addr
}

/// What `call_to_trap` needs from the tracee.
pub trait TrapTracee {
    /// One register snapshot.
    type Regs: Clone;
    fn get_regs(&mut self) -> Option<Self::Regs>;
    fn set_regs(&mut self, r: &Self::Regs) -> bool;
    fn rsp(r: &Self::Regs) -> u64;
    fn rip(r: &Self::Regs) -> u64;
    fn rax(r: &Self::Regs) -> u64;
    /// `r` with `rip = entry`, `rsp = rsp`, and the six SysV argument
    /// registers (`rdi, rsi, rdx, rcx, r8, r9`) set.
    fn with_call(r: &Self::Regs, entry: u64, rsp: u64, args: [u64; 6]) -> Self::Regs;
    /// Write one little-endian u64 into the tracee.
    fn write_u64(&mut self, addr: u64, v: u64) -> bool;
    /// Resume the tracee (`PT_CONTINUE` at the current `rip`).
    fn cont(&mut self) -> bool;
    /// Non-blocking reap: `Some(Some(status))` stopped/changed,
    /// `Some(None)` still running, `None` the wait itself failed.
    fn try_wait(&mut self) -> Option<Option<i32>>;
    /// Sleep between polls; returns the milliseconds slept (the mock
    /// counts these instead of sleeping).
    fn pause(&mut self) -> u64;
}

/// Why a call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapCallError {
    /// The tracee never ran: its registers and stack contents are as
    /// before, so the caller may fall back to `rpc_func`.
    Setup,
    /// The tracee ran and did not come back cleanly: its state is
    /// unknown and the spawn must fail.
    Wait,
    Timeout,
    BadStop(StopKind),
    BadRip(u64),
    Restore,
}

impl TrapCallError {
    /// True when the tracee is untouched and a single-step fallback is safe.
    pub fn fallback_ok(self) -> bool {
        self == TrapCallError::Setup
    }
}

/// Call `entry(args...)` in the tracee, letting it run until it returns
/// into the `int3` at `bp_addr` (which the caller has already written).
/// Returns the callee's `rax`, with the tracee's registers restored to
/// their pre-call values. On `Setup` the tracee never ran and its
/// registers are as before; on any other error the tracee's state is
/// unknown (registers NOT restored) and the caller must fail the spawn.
pub fn call_to_trap<T: TrapTracee>(
    t: &mut T,
    entry: u64,
    args: [u64; 6],
    bp_addr: u64,
    timeout_ms: u64,
) -> Result<u64, TrapCallError> {
    let saved = t.get_regs().ok_or(TrapCallError::Setup)?;
    let rsp = trap_call_rsp(T::rsp(&saved));
    // The slot is below the red zone: whatever was there is dead stack,
    // so it needs no save/restore.
    if !t.write_u64(rsp, bp_addr) {
        return Err(TrapCallError::Setup);
    }
    let call = T::with_call(&saved, entry, rsp, args);
    if !t.set_regs(&call) {
        let _ = t.set_regs(&saved);
        return Err(TrapCallError::Setup);
    }
    if !t.cont() {
        if t.set_regs(&saved) {
            return Err(TrapCallError::Setup);
        }
        return Err(TrapCallError::Restore);
    }
    let mut waited: u64 = 0;
    let status = loop {
        match t.try_wait() {
            None => return Err(TrapCallError::Wait),
            Some(Some(s)) => break s,
            Some(None) => {
                if waited >= timeout_ms {
                    return Err(TrapCallError::Timeout);
                }
                waited += t.pause().max(1);
            }
        }
    };
    let kind = classify_stop(status);
    if kind != StopKind::Trap {
        return Err(TrapCallError::BadStop(kind));
    }
    let cur = t.get_regs().ok_or(TrapCallError::Wait)?;
    let rip = T::rip(&cur);
    if !rip_at_trap(rip, bp_addr) {
        return Err(TrapCallError::BadRip(rip));
    }
    let rax = T::rax(&cur);
    if !t.set_regs(&saved) {
        return Err(TrapCallError::Restore);
    }
    Ok(rax)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    struct R {
        rip: u64,
        rsp: u64,
        rax: u64,
        args: [u64; 6],
    }

    /// Mock tracee: records writes, register sets and continues; the
    /// scripted `waits` are returned in order by `try_wait`.
    struct Mock {
        regs: R,
        writes: Vec<(u64, u64)>,
        sets: Vec<R>,
        conts: usize,
        waits: Vec<Option<Option<i32>>>,
        /// Registers the tracee reports after it stops.
        after: R,
        stopped: bool,
        fail_write: bool,
        fail_cont: bool,
        slept: u64,
    }

    impl Mock {
        fn new(waits: Vec<Option<Option<i32>>>, after: R) -> Mock {
            Mock {
                regs: R { rip: 0x4000ab, rsp: 0x7fff_1238, rax: 9, args: [0; 6] },
                writes: vec![],
                sets: vec![],
                conts: 0,
                waits,
                after,
                stopped: false,
                fail_write: false,
                fail_cont: false,
                slept: 0,
            }
        }
    }

    impl TrapTracee for Mock {
        type Regs = R;
        fn get_regs(&mut self) -> Option<R> {
            Some(if self.stopped { self.after.clone() } else { self.regs.clone() })
        }
        fn set_regs(&mut self, r: &R) -> bool {
            self.sets.push(r.clone());
            self.regs = r.clone();
            self.stopped = false;
            true
        }
        fn rsp(r: &R) -> u64 {
            r.rsp
        }
        fn rip(r: &R) -> u64 {
            r.rip
        }
        fn rax(r: &R) -> u64 {
            r.rax
        }
        fn with_call(r: &R, entry: u64, rsp: u64, args: [u64; 6]) -> R {
            R { rip: entry, rsp, rax: r.rax, args }
        }
        fn write_u64(&mut self, addr: u64, v: u64) -> bool {
            if self.fail_write {
                return false;
            }
            self.writes.push((addr, v));
            true
        }
        fn cont(&mut self) -> bool {
            self.conts += 1;
            !self.fail_cont
        }
        fn try_wait(&mut self) -> Option<Option<i32>> {
            let w = if self.waits.is_empty() { Some(None) } else { self.waits.remove(0) };
            if let Some(Some(_)) = w {
                self.stopped = true;
            }
            w
        }
        fn pause(&mut self) -> u64 {
            self.slept += 1;
            1
        }
    }

    const BP: u64 = 0x4000aa;
    const TRAP: i32 = (SIGTRAP << 8) | 0o177;

    fn after(rip: u64) -> R {
        R { rip, rsp: 0x7fff_1100, rax: 0, args: [0; 6] }
    }

    #[test]
    fn rsp_is_below_red_zone_and_call_aligned() {
        for saved in [0x7fff_1238u64, 0x7fff_1230, 0x7fff_1231, 0x7fff_123f] {
            let rsp = trap_call_rsp(saved);
            assert_eq!(rsp % 16, 8, "saved={saved:#x}");
            assert!(rsp + 8 <= saved - RED_ZONE, "slot must sit below the red zone");
            assert!(saved - RED_ZONE - rsp < 32, "no needless gap");
        }
    }

    #[test]
    fn classify() {
        assert_eq!(classify_stop(TRAP), StopKind::Trap);
        assert_eq!(classify_stop((11 << 8) | 0o177), StopKind::OtherSignal(11));
        assert_eq!(classify_stop(0), StopKind::NotStopped); // exited 0
        assert_eq!(classify_stop(9), StopKind::NotStopped); // killed by 9
    }

    #[test]
    fn success_writes_return_slot_runs_once_and_restores_regs() {
        let mut m = Mock::new(vec![Some(None), Some(Some(TRAP))], after(BP + 1));
        m.after.rax = 0;
        let saved = m.regs.clone();
        let r = call_to_trap(&mut m, 0x1000, [1, 2, 3, 4, 5, 6], BP, 2000);
        assert_eq!(r, Ok(0));
        let slot = trap_call_rsp(saved.rsp);
        assert_eq!(m.writes, vec![(slot, BP)]);
        assert_eq!(m.conts, 1);
        assert_eq!(m.sets.len(), 2);
        assert_eq!(m.sets[0], R { rip: 0x1000, rsp: slot, rax: 9, args: [1, 2, 3, 4, 5, 6] });
        assert_eq!(m.sets[1], saved, "registers restored after the call");
        assert_eq!(m.slept, 1);
    }

    #[test]
    fn returns_rax_and_accepts_rewound_rip() {
        let mut a = after(BP);
        a.rax = 0xffff_ffff;
        let mut m = Mock::new(vec![Some(Some(TRAP))], a);
        assert_eq!(call_to_trap(&mut m, 0x1000, [0; 6], BP, 10), Ok(0xffff_ffff));
    }

    #[test]
    fn write_failure_is_setup_and_never_runs() {
        let mut m = Mock::new(vec![], after(BP + 1));
        m.fail_write = true;
        let r = call_to_trap(&mut m, 0x1000, [0; 6], BP, 10);
        assert_eq!(r, Err(TrapCallError::Setup));
        assert!(r.unwrap_err().fallback_ok());
        assert_eq!(m.conts, 0);
        assert!(m.sets.is_empty());
    }

    #[test]
    fn cont_failure_restores_regs_and_allows_fallback() {
        let mut m = Mock::new(vec![], after(BP + 1));
        m.fail_cont = true;
        let saved = m.regs.clone();
        assert_eq!(call_to_trap(&mut m, 0x1000, [0; 6], BP, 10), Err(TrapCallError::Setup));
        assert_eq!(m.sets.last(), Some(&saved));
    }

    #[test]
    fn wait_is_bounded() {
        let mut m = Mock::new(vec![], after(BP + 1));
        let r = call_to_trap(&mut m, 0x1000, [0; 6], BP, 50);
        assert_eq!(r, Err(TrapCallError::Timeout));
        assert!(!r.unwrap_err().fallback_ok());
        assert_eq!(m.slept, 50);
    }

    #[test]
    fn other_signal_or_exit_or_wrong_rip_fail() {
        let mut m = Mock::new(vec![Some(Some((11 << 8) | 0o177))], after(BP + 1));
        assert_eq!(
            call_to_trap(&mut m, 0x1000, [0; 6], BP, 10),
            Err(TrapCallError::BadStop(StopKind::OtherSignal(11)))
        );
        let mut m = Mock::new(vec![Some(Some(0))], after(BP + 1));
        assert_eq!(
            call_to_trap(&mut m, 0x1000, [0; 6], BP, 10),
            Err(TrapCallError::BadStop(StopKind::NotStopped))
        );
        let mut m = Mock::new(vec![Some(Some(TRAP))], after(0x5000));
        assert_eq!(call_to_trap(&mut m, 0x1000, [0; 6], BP, 10), Err(TrapCallError::BadRip(0x5000)));
        let mut m = Mock::new(vec![None], after(BP + 1));
        assert_eq!(call_to_trap(&mut m, 0x1000, [0; 6], BP, 10), Err(TrapCallError::Wait));
    }
}
