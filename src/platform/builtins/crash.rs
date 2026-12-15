//! `crash` test builtin (crash-as-exit-0 pattern, zsshd `docs/rust.md`
//! "Console run (#100.4)" case 5): the child dies of SIGSEGV with no status
//! byte, and the parent must see `Reaped::Crashed` and survive.

use std::io::Write;

/// `crash`: a test builtin that forces a SIGSEGV in the child by writing
/// through a null pointer. This is undefined behaviour by design, confined
/// to the child's `extern "C"` body (it dies before any status byte, which
/// is how the parent tells a crash from success).
///
/// NEVER call this in the parent or in a test process: only through
/// `spawn_builtin`'s child (or a forked host child). The write is volatile
/// so the optimizer cannot turn the UB into something other than a fault.
pub fn do_crash(_out: &mut dyn Write, _args: &[&str]) -> i32 {
    // SAFETY: deliberately not safe; see above.
    unsafe { core::ptr::write_volatile(core::ptr::null_mut::<u8>(), 0) };
    0
}
