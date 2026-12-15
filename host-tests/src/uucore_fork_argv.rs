//! ITEM-069 #69.2 host test for the vendored uucore 0.13.0's single
//! public delta from upstream, `uucore::set_fork_child_argv`.
//!
//! On the PS5 fork child, `std::env::args_os()` can come back empty
//! (COW residue on a seeded boot; see `docs/records/wall-1-66-71.md` "Wall-1 empty
//! argv"), which makes uucore's `EXECUTION_PHRASE`/`UTIL_NAME`
//! LazyLocks index `ARGV[0]` on an empty Vec and panic. The fix:
//! psshd's `applet_child_main` calls `uucore::set_fork_child_argv`
//! with the applet's real argv before `coreutils::dispatch`; the
//! vendored `ARGV` LazyLock then consults that slot instead of
//! `std::env::args_os()`, so the forced value matches the applet's
//! argv regardless of what `args_os()` returns in the child.
//!
//! This test proves the override takes effect on the host. The host
//! does NOT have an empty `std::env::args_os()` (the test binary has
//! at least one argv), so the baseline of "fails without the fix" is
//! structural (the upstream uucore has no `set_fork_child_argv`
//! symbol; this test does not compile without the vendored patch).
//! The behavioral check is: with the override set to a known string
//! BEFORE uucore's `ARGV` LazyLock is forced, `uucore::util_name()`
//! and `uucore::execution_phrase()` return values derived from that
//! string instead of from `std::env::args_os()`.
//!
//! Only one test lives in this file on purpose: uucore's ARGV
//! LazyLock forces exactly once per process, so a second test in the
//! same binary would see whichever value the first test seeded and
//! race with it. Everything that needs covering fits one assertion
//! block.

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    #[test]
    fn set_fork_child_argv_overrides_util_name_and_execution_phrase() {
        // Seed the override BEFORE touching any uucore API. Must be
        // non-empty (UTIL_NAME / EXECUTION_PHRASE index `ARGV[0]`
        // unconditionally; `src/lib/lib.rs:448`, `:474` in 0.13.0). The first
        // element is the "applet name" uucore derives via
        // `Path::new(&ARGV[argv_index]).file_name()` (`:454`).
        let argv = vec![
            OsString::from("ls"),
            OsString::from("-la"),
            OsString::from("/data/pseudobsd/bin"),
        ];
        uucore::set_fork_child_argv(&argv);

        // util_name() forces UTIL_NAME, which in turn forces ARGV:
        // if the override is wired, ARGV comes from `argv` above,
        // not from `std::env::args_os()`. On host, args_os()[0] is
        // the test binary's own path (something like
        // ".../deps/psshd_host_tests-<hash>"), which would make
        // util_name return "psshd_host_tests-<hash>" if the
        // override failed to take effect. The override works iff
        // util_name() returns "ls".
        let name = uucore::util_name();
        assert_eq!(
            name, "ls",
            "set_fork_child_argv should steer util_name() to argv[0]'s basename; \
             got {name:?} instead -- the override did not take effect, so uucore \
             fell through to std::env::args_os() (the test binary's own argv)"
        );

        // execution_phrase() forces EXECUTION_PHRASE, which reads
        // ARGV[0] directly (:474; !get_utility_is_second_arg() is
        // the default). Same ARGV, same evidence of override.
        let phrase = uucore::execution_phrase();
        assert_eq!(
            phrase, "ls",
            "set_fork_child_argv should steer execution_phrase() to argv[0]; \
             got {phrase:?} -- the override did not take effect"
        );

        // Byte-for-byte: args_os() is not the source. If libstd's
        // args_os() had been read, its first element would start
        // with a '/' (the test binary's absolute path). "ls" has
        // no '/', so a passing assertion above combined with this
        // check closes the door on a value that accidentally
        // matched "ls" for another reason.
        assert!(
            !name.contains('/'),
            "util_name {name:?} contains a path separator -- uucore read \
             std::env::args_os() instead of the override"
        );
    }
}
