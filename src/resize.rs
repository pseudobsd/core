//! The resize hand-off's tail end (#214), kept out of `main.rs` so the host
//! tests can run it (`main.rs` builds only for the PS5 target).

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use tokio::sync::mpsc;

// #214: close the resize channel, then claim the SIGWINCH for a size that
// was queued before the close. `close()` makes every later `send` fail, and
// `window_change_request` then claims the signal itself (its `handed` is
// false); a message sent before the close stays receivable, so exactly one
// side claims each resize. The control fd is done, so no `ResizeNotify` is
// written. A reaped child is not signalled; like the `stop` closure, only
// an empty slot is claimed (a pending Ctrl-C wins).
pub fn claim_late_resize(
    resize_rx: &mut mpsc::UnboundedReceiver<(u32, u32)>,
    reaped: &AtomicBool,
    pending_signal: &AtomicI32,
) {
    resize_rx.close();
    let mut queued = false;
    while resize_rx.try_recv().is_ok() {
        queued = true;
    }
    if queued && !reaped.load(Ordering::SeqCst) {
        let _ = pending_signal.compare_exchange(0, libc::SIGWINCH, Ordering::SeqCst, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod claim_late_resize_tests {
    use super::*;
    use tokio::sync::mpsc;

    fn run(queued: bool, reaped: bool, slot: i32) -> (i32, bool) {
        let (tx, mut rx) = mpsc::unbounded_channel::<(u32, u32)>();
        if queued {
            tx.send((80, 24)).unwrap();
        }
        let r = AtomicBool::new(reaped);
        let p = AtomicI32::new(slot);
        claim_late_resize(&mut rx, &r, &p);
        // After the close a send must fail, so window_change_request claims.
        (p.load(Ordering::SeqCst), tx.send((1, 1)).is_err())
    }

    #[test]
    fn queued_size_claims_sigwinch() {
        assert_eq!(run(true, false, 0), (libc::SIGWINCH, true));
    }

    #[test]
    fn nothing_queued_claims_nothing() {
        assert_eq!(run(false, false, 0), (0, true));
    }

    #[test]
    fn reaped_child_is_not_signalled() {
        assert_eq!(run(true, true, 0), (0, true));
    }

    #[test]
    fn pending_ctrl_c_is_kept() {
        assert_eq!(run(true, false, libc::SIGINT), (libc::SIGINT, true));
    }
}
