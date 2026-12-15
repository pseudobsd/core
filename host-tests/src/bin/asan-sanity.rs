// ITEM-082 82.4 ASan sanity: a deliberate use-after-free that proves
// `RUSTFLAGS="-Zsanitizer=address" cargo +nightly build -Zbuild-std ...`
// on `x86_64-unknown-freebsd` actually detects a heap UAF at runtime.
// AddressSanitizer on FreeBSD does NOT support LeakSanitizer
// (`AddressSanitizer: detect_leaks is not supported on this platform.`,
// Checked 2026-11-24), so this bin pivots the DoD's "deliberate leak" to
// the bug class ITEM-079 is actually about: a stale pointer read after
// its backing heap block is freed.
//
// 82.4's test_freebsd stage builds this bin with ASan on and runs it;
// the expected result is exit code 1 (ASan's default on error) with a
// `AddressSanitizer: heap-use-after-free` line in stderr.
//
// HAZARD: this bin performs a REAL heap use-after-free. It is only
// meaningful under an ASan build; a plain `cargo run --bin asan-sanity`
// would execute undefined behaviour. The bin is named only by `test_freebsd`
// and is never built on the host for `tools/host-test.sh`. Do not add it to
// `host-tests/src/lib.rs`'s `#[path]` module tree -- it is standalone on
// purpose, so no non-ASan code path ever runs its UAF.

#[inline(never)]
fn produce_then_free() -> *mut u8 {
    let b: Box<[u8; 4096]> = Box::new([0xAA; 4096]);
    let p = Box::into_raw(b) as *mut u8;
    // Free the backing block; the raw pointer `p` is now dangling.
    unsafe { drop(Box::from_raw(p as *mut [u8; 4096])) };
    p
}

fn main() {
    let p = produce_then_free();
    // ASan intercepts the load against the shadow map and reports
    // `heap-use-after-free` with the free stack (produce_then_free)
    // and the alloc stack (above it).
    let v = unsafe { std::ptr::read_volatile(p) };
    // We never reach this line under ASan; it's here so the compiler
    // keeps the read.
    println!("asan-sanity: ASan did NOT catch the use-after-free (read {v:#x})");
}
