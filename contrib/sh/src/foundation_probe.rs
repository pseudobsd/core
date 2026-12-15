//! ITEM-079 row 79.2 -- foundation review live probe.
//!
//! Dumps the raw bytes of libstd ARGC/ARGV/HOOK and an argv-scratch
//! sample in the sh fork server (parent) and in each fork child right
//! after fork -- BEFORE install_fork_child_panic_hook / budget_set /
//! dispatch -- plus a write-marker SHARED-vs-COW test on a dedicated
//! .bss static. See docs/records/foundation-review-79.md "Foundation review (#79.1)"
//! "What 79.2 should dump" for the spec.
//!
//! Gated on `forkd-test`; never compiled into production sh.elf. The
//! child write path is strict async-signal-safe (fixed stack buffer,
//! libc::write + libc::syscall only, no Rust allocation / panic /
//! lock), so the HOOK corruption 74.1b caught cannot be triggered by
//! the probe itself.
//!
//! Address resolution: the shell driver runs `llvm-nm --demangle` on
//! the UNSTRIPPED release sh and writes offsets plus one anchor
//! symbol's offset into `/data/psshd/foundation-probe-addrs.txt`. At
//! server start-up this module reads the file, takes the runtime
//! address of its own `psshd_foundation_probe_anchor` (a
//! `#[no_mangle] #[used] extern "C" fn`), and computes the slide as
//! `runtime(anchor) - static_nm(anchor)`. Every runtime address is
//! `offset + slide`. The slide is validated page-aligned
//! (0x4000 on the PS5) before any child deref; a bad slide refuses
//! the dump instead of faulting the child.
//!
//! pi review 2026-11-23 confirmed the slide reasoning: upstream
//! elfldr maps the whole payload as one `MAP_PRIVATE|MAP_ANON`
//! region, so one slide covers both .text (anchor) and .bss (ARGC /
//! ARGV / HOOK). argv_scratch is a SEPARATE anon-private mapping
//! (loader.rs:640) -- it is reached by dereferencing the ARGV
//! pointer, NOT by applying the slide, and the dump therefore shows
//! both the ARGV slot value and the first bytes it points at.

use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering};

use libc::c_int;

/// The pipe write-end the next-forked child will dump its foundation
/// frame into. Parent sets this just before `libc::fork()`; child
/// reads it as its first act and never touches anything else until
/// the write is done. Set back to `-1` in the parent after each
/// fork so a crash between fork and dump cannot leave a stale fd.
///
/// Accessed via SeqCst atomics only. A COW-broken read from the
/// child returns garbage, `libc::write` then fails with EBADF, and
/// the parent sees `foundation=short` on that child -- distinct
/// from a complete frame and itself evidence.
pub static CHILD_FOUNDATION_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

/// Parent-side: set the write-end a forked child will use. Call
/// immediately before `libc::fork()`.
#[inline]
pub fn set_child_write_fd(fd: c_int) {
    CHILD_FOUNDATION_WRITE_FD.store(fd, Ordering::SeqCst);
}

/// Parent-side: clear after a fork site returns (child already
/// captured the value in its own memory). Idempotent.
#[inline]
pub fn clear_child_write_fd() {
    CHILD_FOUNDATION_WRITE_FD.store(-1, Ordering::SeqCst);
}

/// Child-side: take the write fd. Returns `-1` when the parent did
/// not set one (the fork site was not probed, or a COW-broken read
/// returned zero/garbage).
#[inline]
pub fn take_child_write_fd() -> c_int {
    CHILD_FOUNDATION_WRITE_FD.load(Ordering::SeqCst) as c_int
}

/// On-disk offsets file path. Deployed by the shell probe.
pub const ADDRS_FILE_PATH: &str = "/data/psshd/foundation-probe-addrs.txt";

/// Page size the slide must divide into. FreeBSD/PS5 payload pages are
/// 0x4000 (16 KiB). A slide that is not a multiple of this is garbage
/// and the probe must refuse to deref it.
pub const PAGE_SIZE: usize = 0x4000;

/// Frame size written by a fork child into the foundation-probe pipe.
/// Parent reads exactly this many bytes, then klogs the decoded shape.
/// Layout (see `child_write_frame`):
///   phase      u8  (0=applet-child post-fork, 1=sh-child post-fork)
///   _pad       [u8;3]
///   pid        i32 LE
///   addr_argc  u64 LE
///   argc_bytes [u8;64]           // at ARGC
///   addr_hook  u64 LE
///   hook_bytes [u8;64]           // at HOOK
///   argv_val   u64 LE            // value at ARGV (the pointer itself)
///   argv_scratch_bytes [u8;32]   // deref(argv_val), or zeros
///   marker_pre  [u8;64]          // FOUNDATION_MARKER as child first saw
///   marker_post [u8;64]          // FOUNDATION_MARKER after child write
///   slide      u64 LE            // slide used
///   flags      u32 LE
///   _tail_pad  [u8;4]
pub const FRAME_LEN: usize = 1 + 3 + 4 + 8 + 64 + 8 + 64 + 8 + 32 + 64 + 64 + 8 + 4 + 4;

/// Flag bits in the frame.
pub const FLAG_SLIDE_OK: u32 = 1 << 0;
pub const FLAG_ADDRS_LOADED: u32 = 1 << 1;
pub const FLAG_ARGV_DEREF_OK: u32 = 1 << 2;
pub const FLAG_MARKER_WRITTEN: u32 = 1 << 3;

/// ITEM-079 #79.6: multi-anchor HOOK frame.
///
/// Written by `child_write_hook_at_anchor(fd, anchor_tag)` at each of
/// the post-install and pre-dispatch anchors. The anchor tag
/// discriminates: `0x11` = post-install (just after
/// `install_fork_child_panic_hook` returned), `0x12` = pre-dispatch
/// (immediately before `coreutils::dispatch` or `run_brush`'s first
/// panic-eligible step).
///
/// Written to the SAME pipe as the pre-install
/// foundation probe; the parent's reader distinguishes frame kinds
/// by the first byte (FRAME_LEN frames start with `phase` 0 or 1;
/// hook-anchor frames start with the tag 0x11 or 0x12; crash
/// frames (`panic_capture::CRASH_TAG`) start with 0x99).
///
/// Post-install layout (40 bytes):
///   tag       u8                = 0x11 (post-install)
///   _pad      [u8; 3]
///   pid       i32 LE
///   addr_hook u64 LE             // slide + HOOK_ADDR
///   hook      [u8; 24]           // bytes at &HOOK
///
/// Pre-dispatch layout (96 bytes, ITEM-079 #79.6c): the post-install
/// 40 bytes plus 6 u64 slots read at vtable_ptr+0x00/+0x08/+0x10/+0x18/+0x20/+0x28
/// (the dyn-Fn vtable's drop/size/align/call_once/call_mut/call slots).
/// vtable_ptr is extracted from `hook[16..24]` (little-endian u64) and
/// is zero when HOOK is Default. Each slot's read is mincore-guarded;
/// a slot whose page is not mapped reads 0 and its bit stays clear in
/// `mapped_mask`.
///   ... (first 40 bytes = post-install layout) ...
///   slots         [u64; 6] LE    // slot[i] = u64 at vtable_ptr + 8*i
///   mapped_mask   u32 LE         // bit i set iff vtable_ptr+8*i was mapped
///   _tail_pad     [u8; 4]
pub const HOOK_FRAME_LEN: usize = 1 + 3 + 4 + 8 + 24;
pub const HOOK_FRAME_LEN_PRE_DISPATCH: usize = HOOK_FRAME_LEN + 48 + 4 + 4;
pub const HOOK_TAG_POST_INSTALL: u8 = 0x11;
pub const HOOK_TAG_PRE_DISPATCH: u8 = 0x12;

/// ITEM-079 #79.9: per-iteration mid-brush snapshot written by the fork
/// child's `SpawnLauncher::spawn` after each external command returns.
/// Reads HOOK, ARGC/ARGV and the first `GUARD_SAMPLE_LEN` bytes of the
/// `stack-guard` canary (byte-adjacent to `child_stack_top()`) so the
/// parent can tell, from the klog line, whether (a) HOOK/ARGV bytes
/// drifted between externals -- stray in-child write to the libstd .bss
/// page -- or (b) the guard canary was disturbed -- stray write at/above
/// child_stack_top(), the hypothesis 79.8 raised. On-change filtering
/// happens in the child before the write: a snapshot whose hook + guard
/// bytes match the previous snapshot is skipped, so a clean run of a
/// 50-iteration loop produces one or two frames, not fifty (pi review
/// 2026-11-24; /dev/klog's small ring would otherwise drop the one line
/// that matters).
///
/// Layout (160 bytes):
///   tag          u8          = 0x13 (HOOK_TAG_MID_BRUSH)
///   _pad         [u8; 3]
///   pid          i32 LE
///   iter         u32 LE                 // per-child external counter
///   flags        u32 LE                 // FLAG_SLIDE_OK | FLAG_GUARD_PRESENT | FLAG_FIRST_AFTER_PRE_DISPATCH
///   addr_hook    u64 LE
///   hook_bytes   [u8; 24]
///   addr_argc    u64 LE
///   argc_bytes   [u8; 8]                // the 8 bytes at std ARGC.0
///   addr_argv    u64 LE
///   argv_val     u64 LE                 // the 8 bytes at std ARGV.0 (the pointer itself)
///   addr_guard   u64 LE                 // = child_stack_top() with guard on, 0 with it off
///   guard_size   u64 LE                 // CHILD_STACK_GUARD_SIZE; 0 when the stack-guard feature is off
///   guard_bytes  [u8; GUARD_SAMPLE_LEN]  // first GUARD_SAMPLE_LEN (=0xb0) bytes of the guard (zeros with the feature off)
pub const HOOK_FRAME_LEN_MID_BRUSH: usize =
    1 + 3 + 4 + 4 + 4 + 8 + 24 + 8 + 8 + 8 + 8 + 8 + 8 + GUARD_SAMPLE_LEN;
pub const HOOK_TAG_MID_BRUSH: u8 = 0x13;

/// Flag bit set on the mid-brush frame when `child_stack_guard_ptr()`
/// returned `Some` (i.e. `CHILD_STACK_GUARD_SIZE > 0`, feature on).
pub const FLAG_GUARD_PRESENT: u32 = 1 << 4;
/// Flag bit set on the first mid-brush frame of a child: distinguishes
/// "first emit, by construction (no baseline to diff against)" from
/// "the hook/guard bytes drifted at iteration N".
pub const FLAG_FIRST_AFTER_PRE_DISPATCH: u32 = 1 << 5;

/// ITEM-079 #79.14: heap COW probe tag. One frame per fork child, written
/// after the foundation (0x0/0x1) frame but before `install_fork_child_
/// panic_hook` -- same probe-pipe. Frame layout (128 bytes):
///   tag                   u8   = 0x14
///   _pad                  [u8; 3]
///   pid                   i32 LE
///   heap_marker_addr      u64 LE              // server's Box::leak'd vec
///   marker_pre            [u8; HEAP_SAMPLE_LEN]
///   marker_post           [u8; HEAP_SAMPLE_LEN]
///   child_own_malloc_addr u64 LE              // child's own Box::leak'd vec, 0 on fail
///   child_own_bytes       [u8; HEAP_SAMPLE_LEN]
///   flags                 u32 LE
///   _tail_pad             [u8; 4]
pub const HOOK_TAG_HEAP_PROBE: u8 = 0x14;

/// Bytes of each heap marker carried in the 0x14 frame. 32 bytes keeps
/// one klog line short (~190 chars total); the SHARED-vs-COW question is
/// identity of bytes, not pattern width.
pub const HEAP_SAMPLE_LEN: usize = 32;

/// Full length of the leaked heap marker block, in bytes. Larger than
/// HEAP_SAMPLE_LEN so the marker spans mspace chunk metadata on the
/// 0x880698000-0x8806d7fff small arena (pi review 2026-11-24).
pub const HEAP_MARKER_LEN: usize = 256;

/// Length of the 0x14 heap-probe frame on the wire.
pub const HEAP_PROBE_FRAME_LEN: usize =
    1 + 3 + 4 + 8 + HEAP_SAMPLE_LEN + HEAP_SAMPLE_LEN + 8 + HEAP_SAMPLE_LEN + 4 + 4;

/// Server allocated and primed `HEAP_MARKER` (post-`init_heap_marker`).
pub const FLAG_HEAP_MARKER_READY: u32 = 1 << 6;
/// Child read back 0x55 at `marker_post` after its own 0x55 write.
pub const FLAG_HEAP_MARKER_WRITTEN: u32 = 1 << 7;
/// Child's own `Box::leak` returned a non-null address and the 0xCC
/// read-back matched. 0 means the malloc or read-back failed (or faulted);
/// an absent 0x14 frame on a child that otherwise reaches `child_write_frame`
/// also implies the malloc faulted.
pub const FLAG_HEAP_OWN_ALLOC_OK: u32 = 1 << 8;

/// Bytes of the guard carried in each mid-brush frame. 0xb0 covers
/// every offset the pre-guard .bss page packed between
/// `child_stack_top()` and the libstd globals (per 79.8:
/// SH_FMEM_SEQ +0x00, SELF_CHECK +0x08, STARTER +0x18, rayon
/// THE_REGISTRY +0x28, signal GLOBAL_DATA +0x38, ENV_LOCK +0x50,
/// ARGC +0x60, ARGV +0x68, HOOK +0xa8), so a *sparse* stray write at
/// one of the old global offsets lands inside the sample. A 64-byte
/// sample (the 79.9 v1 size) would have missed HOOK's old +0xa8,
/// giving a false "canary intact" reading when HOOK/ARGV were
/// clobbered elsewhere -- pi review 2026-11-24. 176 bytes = 352
/// hex chars, one klog line, and the on-change filter still gates
/// this to one or two frames per 50-iteration loop.
pub const GUARD_SAMPLE_LEN: usize = 0xb0;

/// Number of vtable slots the pre-dispatch probe reads.
pub const VTABLE_SLOT_COUNT: usize = 6;

/// The 64-byte SHARED-vs-COW marker static. Placed in `.bss`
/// (zero-init). Parent fills with 0xAA just before each fork; child
/// reads once (marker_pre), writes 0x55 (marker_post), reports both
/// via the probe pipe. Parent re-reads via klog after reap.
/// Under COW the parent sees its own 0xAA; under SHARED the parent
/// sees the child's 0x55; under VM_INHERIT_NONE the child's write
/// faults and never sends a frame (parent sees Crashed, no frame).
///
/// `#[used]` keeps it alive even though nothing in production
/// references it; the forkd-test build is the only caller.
#[used]
pub static mut FOUNDATION_MARKER: [u8; 64] = [0u8; 64];

/// ITEM-079 #79.14: runtime address of the server-leaked heap marker
/// block, or 0 before `init_heap_marker` has run (or if the leak
/// failed). Lives in `SceLibcInternalHeap` (verify at init time by
/// klogging the address; the human cross-checks against the 79.13
/// core's `vmem SceLibcInternalHeap: 0x880698000-0x8806d7fff`).
/// COW-inherited by every fork child via plain inheritance of this
/// static. Set ONCE at server startup; never re-primed per fork --
/// re-priming would overwrite a prior sibling's 0x55 write and void
/// the cross-child SHARED signal (pi review 2026-11-24).
static HEAP_MARKER_ADDR: AtomicUsize = AtomicUsize::new(0);

/// Server-side (parent only, allocation allowed): leak one 256-byte
/// heap block, fill it with 0xAA, and record its runtime address.
/// Called once from `forkd::server` startup, before the server accepts
/// commands. Idempotent (a second call is a no-op). Host build: no-op.
#[cfg(not(target_vendor = "sie"))]
pub fn init_heap_marker() {}

#[cfg(target_vendor = "sie")]
pub fn init_heap_marker() {
    use crate::platform::klog;

    if HEAP_MARKER_ADDR.load(Ordering::SeqCst) != 0 {
        return;
    }
    // Vec::with_capacity + set_len gives us an aligned, uninit block
    // without zero-fill; the 0xAA write below is the only initialization
    // we care about. `Box::leak` on the resulting Vec's `into_boxed_slice`
    // keeps the allocation alive for the server's lifetime.
    let mut v: Vec<u8> = Vec::with_capacity(HEAP_MARKER_LEN);
    // SAFETY: capacity >= HEAP_MARKER_LEN; the 0xAA write below initializes
    // every byte before any caller observes them.
    #[allow(clippy::uninit_vec)] // deliberate: the probe wants an un-zeroed block
    unsafe { v.set_len(HEAP_MARKER_LEN) };
    let boxed: Box<[u8]> = v.into_boxed_slice();
    let raw: *mut [u8] = Box::into_raw(boxed);
    let addr = raw as *mut u8 as usize;
    // Fill 0xAA via write_volatile so the compiler does not hoist/combine
    // reads with the later child-side 0x55 write.
    unsafe {
        let p = raw as *mut u8;
        for i in 0..HEAP_MARKER_LEN {
            ptr::write_volatile(p.add(i), 0xAA);
        }
    }
    HEAP_MARKER_ADDR.store(addr, Ordering::SeqCst);
    klog(&format!(
        "forkd: heap-marker init addr=0x{:x} len={} \
         (expect inside SceLibcInternalHeap, cf. 79.13 vmem 0x880698000-0x8806d7fff)",
        addr, HEAP_MARKER_LEN,
    ));
}

/// Current heap marker address (0 before init or on alloc failure).
#[allow(dead_code)] // probe accessor; no caller in the current probe set
#[inline]
pub fn heap_marker_addr() -> usize {
    HEAP_MARKER_ADDR.load(Ordering::SeqCst)
}

/// Stable text-segment anchor. The shell probe's offsets file carries
/// the STATIC ELF address of this symbol; the slide is the difference
/// between its runtime address and that static value. Must be
/// `#[no_mangle]` so llvm-nm finds it by its own name, and must be
/// pointed at from somewhere the linker cannot drop -- that reference
/// lives in `ANCHOR_KEEPALIVE` below (a `#[used] static` that captures
/// its address). `extern "C"` for a stable ABI.
#[no_mangle]
pub extern "C" fn psshd_foundation_probe_anchor() {
    // Intentional NO-OP whose only job is to BE an address. A single
    // relaxed atomic increment keeps the function body non-empty so
    // ICF (identical-code-folding) cannot collapse it into some other
    // empty function.
    ANCHOR_TOUCH.fetch_add(1, Ordering::Relaxed);
}
static ANCHOR_TOUCH: AtomicUsize = AtomicUsize::new(0);

/// `#[used]` keep-alive reference to the anchor, so `--gc-sections`
/// cannot drop it even in a build where nothing else calls the
/// anchor at compile time.
#[used]
static ANCHOR_KEEPALIVE: extern "C" fn() = psshd_foundation_probe_anchor;

/// Resolved runtime addresses. Set once at server start-up (parent)
/// and inherited by every fork child via plain COW of this static
/// (the static lives in OUR crate's .bss, same mapping as ARGC/
/// ARGV/HOOK -- the whole point of the probe is to check whether
/// that inheritance works, but we still have to assume *some* read
/// in the child, and this one AtomicUsize set is the minimum).
static ARGC_ADDR: AtomicUsize = AtomicUsize::new(0);
static ARGV_ADDR: AtomicUsize = AtomicUsize::new(0);
static HOOK_ADDR: AtomicUsize = AtomicUsize::new(0);
static ANCHOR_STATIC_ADDR: AtomicUsize = AtomicUsize::new(0);
static SLIDE: AtomicUsize = AtomicUsize::new(0);
static ADDRS_STATE: AtomicU8 = AtomicU8::new(STATE_UNINIT);

const STATE_UNINIT: u8 = 0;
const STATE_LOADED: u8 = 1;
const STATE_SLIDE_OK: u8 = 2;
const STATE_SLIDE_BAD: u8 = 3;
const STATE_FILE_MISSING: u8 = 4;

/// Parse the offsets file. Format: whitespace-separated `key=hex`
/// pairs with keys `argc`, `argv`, `hook`, `anchor`; hex may be
/// 0x-prefixed or bare.
fn parse_addrs_file(text: &str) -> Option<(usize, usize, usize, usize)> {
    let mut argc = None;
    let mut argv = None;
    let mut hook = None;
    let mut anchor = None;
    for tok in text.split_ascii_whitespace() {
        let (k, v) = tok.split_once('=')?;
        let v = v.strip_prefix("0x").unwrap_or(v);
        let n = usize::from_str_radix(v, 16).ok()?;
        match k {
            "argc" => argc = Some(n),
            "argv" => argv = Some(n),
            "hook" => hook = Some(n),
            "anchor" => anchor = Some(n),
            _ => {}
        }
    }
    Some((argc?, argv?, hook?, anchor?))
}

/// Server-side init (parent only, allocation allowed). Reads the
/// offsets file, stores values, computes the slide, and validates
/// it. On failure sets a terminal state; later dump calls then emit
/// a one-line klog and skip the deref.
#[cfg(target_vendor = "sie")]
pub fn init_from_file() {
    use std::io::Read as _;

    let mut s = String::new();
    let mut f = match std::fs::File::open(ADDRS_FILE_PATH) {
        Ok(f) => f,
        Err(_) => {
            ADDRS_STATE.store(STATE_FILE_MISSING, Ordering::SeqCst);
            return;
        }
    };
    if f.read_to_string(&mut s).is_err() {
        ADDRS_STATE.store(STATE_FILE_MISSING, Ordering::SeqCst);
        return;
    }
    let (argc, argv, hook, anchor_static) = match parse_addrs_file(&s) {
        Some(t) => t,
        None => {
            ADDRS_STATE.store(STATE_FILE_MISSING, Ordering::SeqCst);
            return;
        }
    };
    ARGC_ADDR.store(argc, Ordering::SeqCst);
    ARGV_ADDR.store(argv, Ordering::SeqCst);
    HOOK_ADDR.store(hook, Ordering::SeqCst);
    ANCHOR_STATIC_ADDR.store(anchor_static, Ordering::SeqCst);
    ADDRS_STATE.store(STATE_LOADED, Ordering::SeqCst);

    let anchor_rt = psshd_foundation_probe_anchor as *const () as usize;
    if anchor_rt < anchor_static {
        ADDRS_STATE.store(STATE_SLIDE_BAD, Ordering::SeqCst);
        return;
    }
    let slide = anchor_rt - anchor_static;
    SLIDE.store(slide, Ordering::SeqCst);
    if slide.is_multiple_of(PAGE_SIZE) {
        ADDRS_STATE.store(STATE_SLIDE_OK, Ordering::SeqCst);
    } else {
        ADDRS_STATE.store(STATE_SLIDE_BAD, Ordering::SeqCst);
    }
}

/// Host build: no-op (keeps the call site cfg-free).
#[cfg(not(target_vendor = "sie"))]
pub fn init_from_file() {}

/// `true` iff init_from_file resolved a valid, page-aligned slide.
#[inline]
pub fn slide_ok() -> bool {
    ADDRS_STATE.load(Ordering::SeqCst) == STATE_SLIDE_OK
}

/// Current state tag, for the klog summary line.
pub fn state_label() -> &'static str {
    match ADDRS_STATE.load(Ordering::SeqCst) {
        STATE_UNINIT => "uninit",
        STATE_LOADED => "loaded",
        STATE_SLIDE_OK => "slide-ok",
        STATE_SLIDE_BAD => "slide-bad",
        STATE_FILE_MISSING => "file-missing",
        _ => "unknown",
    }
}

#[inline]
fn addr(off: &AtomicUsize) -> usize {
    off.load(Ordering::SeqCst).wrapping_add(SLIDE.load(Ordering::SeqCst))
}

/// Resolved runtime address of `std::panicking::HOOK`, or 0 when
/// the slide has not validated. Used by `crate::hook_wp` (ITEM-079
/// #79.13) to locate HOOK's `.bss` page for `mprotect`.
#[cfg_attr(not(feature = "hook-wp"), allow(dead_code))] // only the hook-wp build calls it
pub fn hook_addr_resolved() -> usize {
    if !slide_ok() {
        return 0;
    }
    addr(&HOOK_ADDR)
}

/// Bytes at one of the libstd-static runtime addresses, or zeros
/// (plus FLAG_SLIDE_OK unset) when the slide was not validated.
/// Caller holds a stack buffer; this reads strictly via
/// `ptr::read_volatile` after the slide check.
unsafe fn read_bytes_at(addr_p: usize, out: &mut [u8]) -> bool {
    if !slide_ok() || addr_p == 0 {
        for b in out.iter_mut() {
            *b = 0;
        }
        return false;
    }
    // Byte-by-byte read_volatile so the compiler does not reorder
    // or coalesce across writes to FOUNDATION_MARKER elsewhere.
    for (i, b) in out.iter_mut().enumerate() {
        let p = (addr_p + i) as *const u8;
        *b = ptr::read_volatile(p);
    }
    true
}

/// Pre-fork: in the parent (allocation allowed), klog the current
/// bytes at ARGC/ARGV/HOOK and the FOUNDATION_MARKER. Call directly
/// before each `libc::fork()` site in the forkd-test build so a
/// parent baseline is present on every forked command, run 1 or
/// run 2. Host build: no-op (keeps callers cfg-free).
#[cfg(not(target_vendor = "sie"))]
pub fn klog_parent_pre_fork(_context: &str) {}

#[cfg(target_vendor = "sie")]
pub fn klog_parent_pre_fork(context: &str) {
    use crate::platform::klog;

    let state = state_label();
    let slide = SLIDE.load(Ordering::SeqCst);

    let argc_a = addr(&ARGC_ADDR);
    let hook_a = addr(&HOOK_ADDR);
    let argv_a = addr(&ARGV_ADDR);

    let mut argc_buf = [0u8; 64];
    let mut hook_buf = [0u8; 64];
    let mut argv_scratch = [0u8; 32];
    let mut argv_val: u64 = 0;
    let marker_pre;
    // SAFETY: slide validated inside read_bytes_at; the FOUNDATION_MARKER
    // read is from our own .bss and always valid.
    unsafe {
        read_bytes_at(argc_a, &mut argc_buf);
        read_bytes_at(hook_a, &mut hook_buf);
        if slide_ok() && argv_a != 0 {
            argv_val = ptr::read_volatile(argv_a as *const u64);
            if argv_val != 0 {
                // Best effort: if argv_val is garbage, the deref may fault.
                // The server is not a fork child; a fault here would still
                // crash the server. Guard with alignment + a cheap kernel-
                // readable heuristic: refuse to deref an address below
                // the process's usual load base (0x100000) or above the
                // 48-bit canonical ceiling.
                if argv_val > 0x10_0000 && argv_val < 0x0000_7FFF_FFFF_F000 {
                    for (i, b) in argv_scratch.iter_mut().enumerate() {
                        *b = ptr::read_volatile((argv_val as usize + i) as *const u8);
                    }
                }
            }
        }
        marker_pre = ptr::read_volatile(ptr::addr_of!(FOUNDATION_MARKER));
    }

    klog(&format!(
        "forkd: foundation parent ctx={} pid={} slide=0x{:x} state={} \
         addr_argc=0x{:x} addr_hook=0x{:x} addr_argv=0x{:x} argv_val=0x{:x}",
        context,
        unsafe { libc::getpid() },
        slide,
        state,
        argc_a,
        hook_a,
        argv_a,
        argv_val,
    ));
    klog(&format!(
        "forkd: foundation parent argc={} hook={} scratch={} marker={}",
        hex_line(&argc_buf),
        hex_line(&hook_buf),
        hex_line(&argv_scratch),
        hex_line(&marker_pre),
    ));
}

/// Parent-side (ITEM-079 #79.6c): klog the vtable slots the fork child
/// would read, so the parent's baseline can be compared with every
/// child's post-install / pre-dispatch slot capture. Runs once at
/// server startup (forkd-test, PS5-only). Parent is single-threaded
/// at this point (before the fork server starts accepting commands).
///
/// Mechanism: temporarily install the real fork-child panic hook in
/// the parent (so HOOK carries the same vtable_ptr the children will
/// see after their own `install_fork_child_panic_hook`), read 24
/// HOOK bytes + 6 vtable slots, klog them, and remove the installed
/// hook via `std::panic::take_hook()` -- which returns HOOK to
/// `Hook::Default`, the state the server started in. A naive
/// "save prior with take_hook then restore with set_hook" would NOT
/// preserve state: `take_hook()` always returns a `Box` (the default
/// hook when HOOK was previously Default), and `set_hook(prior)`
/// would then leave HOOK as `Custom(default_hook_vtable)` rather than
/// Default, perturbing every later fork child's inherited HOOK
/// baseline (pi review 2026-11-24). This function assumes the server
/// has no prior custom hook (single-threaded startup, called before
/// the server accepts commands); nothing panic-eligible runs in the
/// install window.
///
/// Host build: no-op.
#[cfg(not(target_vendor = "sie"))]
pub fn klog_parent_vtable_at_startup() {}

#[cfg(target_vendor = "sie")]
pub fn klog_parent_vtable_at_startup() {
    use crate::platform::klog;

    if !slide_ok() {
        klog(&format!(
            "forkd: hook-anchor-parent state={} slide_ok=false -- vtable read skipped",
            state_label(),
        ));
        return;
    }

    // Install the fork-child hook so HOOK is
    // Custom(data_ptr=0x1, vtable_ptr=<the dyn-Fn vtable we want>).
    // No "save prior" step: this runs at server startup, before any
    // other code sets a custom hook; and the Rust panic API's
    // `take_hook`/`set_hook` round-trip cannot byte-exactly preserve
    // a Default HOOK (see this function's doc comment).
    crate::panic_hook::install_fork_child_panic_hook();

    let hook_a = addr(&HOOK_ADDR);
    let mut hook_bytes = [0u8; 24];
    // SAFETY: slide_ok returned true above; HOOK is in our own .bss.
    let ok = unsafe { read_bytes_at(hook_a, &mut hook_bytes) };

    let data_ptr =
        u64::from_le_bytes(hook_bytes[8..16].try_into().unwrap());
    let vtable_ptr =
        u64::from_le_bytes(hook_bytes[16..24].try_into().unwrap()) as usize;

    let is_custom = ok && data_ptr != 0 && vtable_ptr != 0;
    let mut slots = [0u64; VTABLE_SLOT_COUNT];
    let mut mapped_mask: u32 = 0;
    if is_custom {
        for (i, slot) in slots.iter_mut().enumerate() {
            let slot_addr = vtable_ptr.wrapping_add(i * 8);
            // SAFETY: mincore first; on a mapped RO .data.rel.ro page
            // a u64 volatile read is safe (vtable_ptr is 8-aligned
            // for a Rust dyn-Fn vtable).
            unsafe {
                if vtable_page_mapped(slot_addr) {
                    *slot = ptr::read_volatile(slot_addr as *const u64);
                    mapped_mask |= 1 << i;
                }
            }
        }
    }

    // Remove our installed hook: take_hook pops the Custom we set
    // and returns HOOK to Default. Dropping the returned box is
    // fine (it's the abort-on-panic closure we built; no resources
    // to release). Do this BEFORE klog so a panic in the format /
    // alloc path cannot abort the server through our own hook.
    let _mine = std::panic::take_hook();

    klog(&format!(
        "forkd: hook-anchor-parent pid={} addr_hook=0x{:x} hook={} \
         data_ptr=0x{:x} vtable_ptr=0x{:x} mapped_mask=0x{:x} \
         +0x00=0x{:x} +0x08=0x{:x} +0x10=0x{:x} \
         +0x18=0x{:x} +0x20=0x{:x} +0x28=0x{:x}",
        unsafe { libc::getpid() },
        hook_a,
        hex_line(&hook_bytes),
        data_ptr,
        vtable_ptr,
        mapped_mask,
        slots[0],
        slots[1],
        slots[2],
        slots[3],
        slots[4],
        slots[5],
    ));
}

/// Fill `FOUNDATION_MARKER` with 0xAA (parent pattern). Called just
/// before each fork so the child's post-fork read either sees 0xAA
/// (COW inherited correctly), 0x55 from an earlier child (SHARED
/// mapping), or zero (fresh anon / VM_INHERIT_NONE / unreachable).
/// Host build: still writes the marker so a host unit-test could
/// observe its layout; the real test is the PS5 run.
pub fn parent_prime_marker() {
    // SAFETY: single-threaded fork server; no other writer.
    unsafe {
        let p = ptr::addr_of_mut!(FOUNDATION_MARKER);
        for i in 0..64 {
            ptr::write_volatile((p as *mut u8).add(i), 0xAA);
        }
    }
}

/// Post-reap: in the parent, klog the FOUNDATION_MARKER value.
/// `child_pid` is the just-reaped child's pid. Host build: no-op.
#[cfg(not(target_vendor = "sie"))]
pub fn klog_parent_post_reap(_child_pid: libc::pid_t) {}

#[cfg(target_vendor = "sie")]
pub fn klog_parent_post_reap(child_pid: libc::pid_t) {
    use crate::platform::klog;
    // SAFETY: single-threaded fork server.
    let marker = unsafe { ptr::read_volatile(ptr::addr_of!(FOUNDATION_MARKER)) };
    klog(&format!(
        "forkd: foundation parent-post-reap child_pid={} marker={}",
        child_pid,
        hex_line(&marker),
    ));
}

/// Format a byte slice as a continuous hex string (no spaces) for a
/// one-line klog entry. Up to 128 bytes = 256 hex chars.
pub fn hex_line(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Child-side: the strict async-signal-safe dump. Fills a fixed stack
/// buffer with the frame layout above and writes it in one shot to
/// `fd`. No allocation, no panic, no std lock. ANY failure is
/// swallowed (short-write / EPIPE) -- the parent treats a short read
/// as "foundation=short", distinct from a complete frame.
///
/// `phase`: 0 = applet child, 1 = sh child.
/// SAFETY: the FOUNDATION_MARKER write is to our own .bss. Reads
/// through `read_bytes_at` deref the resolved runtime addresses;
/// `slide_ok()` must have returned true at init or the deref is
/// skipped. Host build: no-op (child_write_frame is never reached
/// on host because the sh fork server runs only on `target_vendor =
/// "sie"`; the stub exists so the host-forkd-test build type-checks).
#[cfg(not(target_vendor = "sie"))]
pub unsafe fn child_write_frame(_fd: c_int, _phase: u8) {}

#[cfg(target_vendor = "sie")]
pub unsafe fn child_write_frame(fd: c_int, phase: u8) {
    let mut buf = [0u8; FRAME_LEN];
    let mut off = 0usize;

    // phase (1) + pad (3)
    buf[off] = phase;
    off += 4;

    // pid (4 LE)
    let pid = unsafe { libc::getpid() } as i32 as u32;
    buf[off..off + 4].copy_from_slice(&pid.to_le_bytes());
    off += 4;

    // addr_argc (8) + argc_bytes (64)
    let argc_a = addr(&ARGC_ADDR);
    buf[off..off + 8].copy_from_slice(&(argc_a as u64).to_le_bytes());
    off += 8;
    unsafe { read_bytes_at(argc_a, &mut buf[off..off + 64]) };
    off += 64;

    // addr_hook (8) + hook_bytes (64)
    let hook_a = addr(&HOOK_ADDR);
    buf[off..off + 8].copy_from_slice(&(hook_a as u64).to_le_bytes());
    off += 8;
    unsafe { read_bytes_at(hook_a, &mut buf[off..off + 64]) };
    off += 64;

    // argv_val (8) + argv_scratch (32)
    let argv_a = addr(&ARGV_ADDR);
    let mut argv_val: u64 = 0;
    let mut scratch = [0u8; 32];
    let mut argv_deref_ok = false;
    if slide_ok() && argv_a != 0 {
        unsafe {
            argv_val = ptr::read_volatile(argv_a as *const u64);
        }
        if argv_val > 0x10_0000 && argv_val < 0x0000_7FFF_FFFF_F000 {
            // Same canonical-range heuristic as the parent; a wild
            // ARGV pointer in the child is itself evidence (M1) but
            // must not fault the child. The kernel refuses an out-of-
            // range read with EFAULT via read_volatile's deref, which
            // would still SIGSEGV. So the heuristic is belt-and-
            // suspenders; in practice a fully zeroed ARGV page would
            // leave argv_val = 0 and we never enter this branch.
            unsafe {
                for (i, b) in scratch.iter_mut().enumerate() {
                    *b = ptr::read_volatile((argv_val as usize + i) as *const u8);
                }
            }
            argv_deref_ok = true;
        }
    }
    buf[off..off + 8].copy_from_slice(&argv_val.to_le_bytes());
    off += 8;
    buf[off..off + 32].copy_from_slice(&scratch);
    off += 32;

    // marker_pre (64): read as the child first sees it.
    unsafe {
        let m = ptr::read_volatile(ptr::addr_of!(FOUNDATION_MARKER));
        buf[off..off + 64].copy_from_slice(&m);
    }
    off += 64;

    // Write 0x55 into FOUNDATION_MARKER (the SHARED-vs-COW probe).
    let marker_written;
    unsafe {
        let p = ptr::addr_of_mut!(FOUNDATION_MARKER) as *mut u8;
        for i in 0..64 {
            ptr::write_volatile(p.add(i), 0x55);
        }
        let m = ptr::read_volatile(ptr::addr_of!(FOUNDATION_MARKER));
        buf[off..off + 64].copy_from_slice(&m);
        marker_written = m[0] == 0x55;
    }
    off += 64;

    // slide (8)
    let slide = SLIDE.load(Ordering::SeqCst) as u64;
    buf[off..off + 8].copy_from_slice(&slide.to_le_bytes());
    off += 8;

    // flags (4)
    let mut flags: u32 = 0;
    let st = ADDRS_STATE.load(Ordering::SeqCst);
    if st == STATE_SLIDE_OK {
        flags |= FLAG_SLIDE_OK;
    }
    if st == STATE_SLIDE_OK || st == STATE_LOADED {
        flags |= FLAG_ADDRS_LOADED;
    }
    if argv_deref_ok {
        flags |= FLAG_ARGV_DEREF_OK;
    }
    if marker_written {
        flags |= FLAG_MARKER_WRITTEN;
    }
    buf[off..off + 4].copy_from_slice(&flags.to_le_bytes());
    off += 4;

    // tail pad (4)
    off += 4;
    debug_assert_eq!(off, FRAME_LEN);

    // Best-effort write; discard the return (short-write handled by
    // the parent reader).
    unsafe {
        libc::write(fd, buf.as_ptr() as *const _, FRAME_LEN);
    }
}

/// ITEM-079 #79.14: child-side heap-COW probe. Called by the fork child
/// immediately after `child_write_frame` (same probe pipe) and before
/// `install_fork_child_panic_hook`. Reads 32 bytes from the parent-leaked
/// `HEAP_MARKER` (`marker_pre`), writes 0x55 over the whole block,
/// reads 32 bytes back (`marker_post`), then `Box::leak`s its OWN
/// 256-byte block (fills 0xCC, reads back) so the child's heap address
/// can be compared to the parent's. Writes one `HEAP_PROBE_FRAME_LEN`
/// frame; a short read on the parent side names a child-side fault.
///
/// Not strictly async-signal-safe: `Box::leak` calls Sony libc `malloc`,
/// which locks `SceLibcInternalHeap`. Pi review 2026-11-24 confirmed
/// this is safe here -- the fork server is single-threaded so no heap
/// mutex is held at `fork()`, and `install_fork_child_panic_hook` itself
/// already `Box::new`s before this insertion point.
///
/// Host build: no-op.
#[cfg(not(target_vendor = "sie"))]
pub unsafe fn child_write_heap_probe_frame(_fd: c_int) {}

#[cfg(target_vendor = "sie")]
pub unsafe fn child_write_heap_probe_frame(fd: c_int) {
    let mut buf = [0u8; HEAP_PROBE_FRAME_LEN];
    let mut off = 0usize;

    // tag (1) + pad (3)
    buf[off] = HOOK_TAG_HEAP_PROBE;
    off += 4;

    // pid (4 LE)
    let pid = unsafe { libc::getpid() } as i32 as u32;
    buf[off..off + 4].copy_from_slice(&pid.to_le_bytes());
    off += 4;

    // heap_marker_addr (8)
    let heap_addr = HEAP_MARKER_ADDR.load(Ordering::SeqCst);
    buf[off..off + 8].copy_from_slice(&(heap_addr as u64).to_le_bytes());
    off += 8;

    let mut flags: u32 = 0;
    if slide_ok() {
        flags |= FLAG_SLIDE_OK;
    }
    if heap_addr != 0 {
        flags |= FLAG_HEAP_MARKER_READY;
    }

    // marker_pre: 32 bytes at HEAP_MARKER, read volatile byte-by-byte.
    if heap_addr != 0 {
        unsafe {
            for i in 0..HEAP_SAMPLE_LEN {
                let p = (heap_addr + i) as *const u8;
                buf[off + i] = ptr::read_volatile(p);
            }
        }
    }
    off += HEAP_SAMPLE_LEN;

    // Write 0x55 across the WHOLE HEAP_MARKER_LEN block, then read back
    // HEAP_SAMPLE_LEN bytes into marker_post.
    let mut marker_post_first = 0u8;
    if heap_addr != 0 {
        unsafe {
            let p = heap_addr as *mut u8;
            for i in 0..HEAP_MARKER_LEN {
                ptr::write_volatile(p.add(i), 0x55);
            }
            for i in 0..HEAP_SAMPLE_LEN {
                let v = ptr::read_volatile(p.add(i));
                buf[off + i] = v;
                if i == 0 {
                    marker_post_first = v;
                }
            }
        }
        if marker_post_first == 0x55 {
            flags |= FLAG_HEAP_MARKER_WRITTEN;
        }
    }
    off += HEAP_SAMPLE_LEN;

    // Child's own Box::leak: allocate a fresh HEAP_MARKER_LEN block,
    // fill with 0xCC via write_volatile, read back HEAP_SAMPLE_LEN bytes.
    // On any failure the 8+32 output stays zero.
    let own_addr_slot = off;
    off += 8;
    let own_bytes_slot = off;
    off += HEAP_SAMPLE_LEN;

    // Separate scope so the Vec we leak is unambiguously consumed by
    // Box::into_raw; the raw pointer intentionally lives past this
    // function (the child _exits shortly after, no reader).
    let mut own_v: Vec<u8> = Vec::with_capacity(HEAP_MARKER_LEN);
    // SAFETY: capacity >= HEAP_MARKER_LEN; the 0xCC write below writes
    // every byte before any observation of them.
    #[allow(clippy::uninit_vec)] // deliberate: the probe wants an un-zeroed block
    unsafe { own_v.set_len(HEAP_MARKER_LEN) };
    let own_boxed: Box<[u8]> = own_v.into_boxed_slice();
    let own_raw = Box::into_raw(own_boxed) as *mut u8;
    let own_addr = own_raw as usize;
    if own_addr != 0 {
        unsafe {
            for i in 0..HEAP_MARKER_LEN {
                ptr::write_volatile(own_raw.add(i), 0xCC);
            }
            let mut first_ok = true;
            for i in 0..HEAP_SAMPLE_LEN {
                let v = ptr::read_volatile(own_raw.add(i));
                buf[own_bytes_slot + i] = v;
                if i == 0 && v != 0xCC {
                    first_ok = false;
                }
            }
            buf[own_addr_slot..own_addr_slot + 8]
                .copy_from_slice(&(own_addr as u64).to_le_bytes());
            if first_ok {
                flags |= FLAG_HEAP_OWN_ALLOC_OK;
            }
        }
    }

    // flags (4)
    buf[off..off + 4].copy_from_slice(&flags.to_le_bytes());
    off += 4;

    // tail pad (4)
    off += 4;
    debug_assert_eq!(off, HEAP_PROBE_FRAME_LEN);

    // Best-effort write; short write is itself evidence on the parent.
    unsafe {
        libc::write(fd, buf.as_ptr() as *const _, HEAP_PROBE_FRAME_LEN);
    }
}

/// Server-side (ITEM-079 #79.14): after a fork child is reaped, klog
/// the CURRENT 32 bytes of the server's `HEAP_MARKER` block. Under COW
/// the server sees 0xAA (child's 0x55 landed in a private page);
/// under SHARED the server sees 0x55. Called once per reap, after
/// `klog_from`. Host build: no-op.
#[cfg(not(target_vendor = "sie"))]
pub fn klog_parent_post_reap_heap(_child_pid: libc::pid_t) {}

#[cfg(target_vendor = "sie")]
pub fn klog_parent_post_reap_heap(child_pid: libc::pid_t) {
    use crate::platform::klog;

    let addr = HEAP_MARKER_ADDR.load(Ordering::SeqCst);
    if addr == 0 {
        klog(&format!(
            "forkd: heap-marker parent-post-reap child_pid={} addr=0 (init_heap_marker never ran)",
            child_pid,
        ));
        return;
    }
    let mut bytes = [0u8; HEAP_SAMPLE_LEN];
    // SAFETY: the parent allocated and leaked this block in
    // `init_heap_marker`; it lives until the server exits.
    unsafe {
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = ptr::read_volatile((addr + i) as *const u8);
        }
    }
    klog(&format!(
        "forkd: heap-marker parent-post-reap child_pid={} addr=0x{:x} bytes={}",
        child_pid,
        addr,
        hex_line(&bytes),
    ));
}

/// mincore-guarded "is this vtable slot's page mapped?" check.
///
/// Local to this module so its vec sizing is independent of
/// `panic_capture::page_mapped` (which assumes a 0x4000 kernel page).
/// FreeBSD's kernel page size is typically 0x1000 on amd64; the PS5's
/// payload mapping is 0x4000-aligned but the kernel's underlying page
/// size may be smaller, so an `mincore(addr, 0x4000, vec)` can write
/// up to 4 status bytes when the kernel uses 4 KiB pages. A 16-byte
/// stack `vec` safely covers both the 1-byte (16 KiB kernel pages)
/// and 4-byte (4 KiB kernel pages) cases with slack, and keeps the
/// probe payload-page size (0x4000) consistent with everything else
/// in this module.
///
/// Returns true iff mincore reports success (the first page covering
/// `addr` is mapped). PS5-only: the PAGE_SIZE constant and the `*mut
/// i8` mincore arg are FreeBSD-specific.
#[cfg(target_vendor = "sie")]
unsafe fn vtable_page_mapped(addr: usize) -> bool {
    if addr == 0 {
        return false;
    }
    let page = addr & !(PAGE_SIZE - 1);
    let mut vec = [0u8; 16];
    let rc = unsafe {
        libc::mincore(
            page as *const _,
            PAGE_SIZE,
            vec.as_mut_ptr() as *mut i8,
        )
    };
    rc == 0
}

/// Child-side (ITEM-079 #79.6): write a HOOK anchor frame. Async-signal-
/// safe: fixed stack buffer, `libc::write` + `read_bytes_at` (which is
/// `read_volatile` on an address range we already validated). No alloc,
/// no std lock, no panic.
///
/// Post-install (0x11) writes `HOOK_FRAME_LEN` (40) bytes. Pre-dispatch
/// (0x12, ITEM-079 #79.6c) writes `HOOK_FRAME_LEN_PRE_DISPATCH` (96)
/// bytes: the same 40 bytes plus 6 vtable slots at
/// vtable_ptr+0x00/+0x08/+0x10/+0x18/+0x20/+0x28 (byte-wise volatile
/// reads so an unaligned corrupt `vtable_ptr` never UBs) and a u32
/// mask of which slot pages were mincore-reported as mapped. HOOK is
/// treated as `Hook::Custom` iff bytes 8..16 of the 24-byte HOOK read
/// are non-zero (the enum is niche-optimized on `Box::data`'s non-null
/// invariant; a Default state leaves data_ptr zero, Custom writes a
/// `NonNull::dangling()` / real pointer there).
///
/// Host build: no-op (the sh fork server runs only on
/// `target_vendor = "sie"`).
#[cfg(not(target_vendor = "sie"))]
pub unsafe fn child_write_hook_at_anchor(_fd: c_int, _anchor_tag: u8) {}

#[cfg(target_vendor = "sie")]
pub unsafe fn child_write_hook_at_anchor(fd: c_int, anchor_tag: u8) {
    // Largest shape wins; shorter frames write fewer bytes.
    let mut buf = [0u8; HOOK_FRAME_LEN_PRE_DISPATCH];
    let mut off = 0usize;
    buf[off] = anchor_tag;
    off += 4; // tag + 3 pad
    let pid = unsafe { libc::getpid() } as i32 as u32;
    buf[off..off + 4].copy_from_slice(&pid.to_le_bytes());
    off += 4;
    let hook_a = addr(&HOOK_ADDR);
    buf[off..off + 8].copy_from_slice(&(hook_a as u64).to_le_bytes());
    off += 8;
    unsafe { read_bytes_at(hook_a, &mut buf[off..off + 24]) };
    // vtable_ptr lives at bytes 16..24 of the 24-byte HOOK read, i.e.
    // buf[off+16 .. off+24]. data_ptr (the Custom niche) is at
    // buf[off+8 .. off+16]: Hook is Custom when those 8 bytes are
    // non-zero.
    let hook_bytes_start = off;
    off += 24;

    let write_len = if anchor_tag == HOOK_TAG_PRE_DISPATCH {
        // Extract data_ptr and vtable_ptr from the hook bytes just read.
        let mut data_ptr_le = [0u8; 8];
        data_ptr_le.copy_from_slice(&buf[hook_bytes_start + 8..hook_bytes_start + 16]);
        let data_ptr = u64::from_le_bytes(data_ptr_le);
        let mut vtable_le = [0u8; 8];
        vtable_le.copy_from_slice(&buf[hook_bytes_start + 16..hook_bytes_start + 24]);
        let vtable_ptr = u64::from_le_bytes(vtable_le) as usize;

        let mut mapped_mask: u32 = 0;
        // Only attempt reads when Hook is Custom (data_ptr != 0),
        // vtable_ptr is non-zero, and the slide was validated. A
        // Default HOOK leaves all slots zero and mapped_mask clear.
        let is_custom = data_ptr != 0 && vtable_ptr != 0 && slide_ok();
        for i in 0..VTABLE_SLOT_COUNT {
            let slot_addr = vtable_ptr.wrapping_add(i * 8);
            let slot_off = off + i * 8;
            if is_custom && unsafe { vtable_page_mapped(slot_addr) } {
                // Byte-wise volatile read: the whole point of the
                // probe is to detect a corrupt vtable_ptr, which may
                // be unaligned. A u64 read on a misaligned address
                // is UB; byte-wise is not.
                unsafe {
                    for j in 0..8 {
                        let p = (slot_addr + j) as *const u8;
                        buf[slot_off + j] = ptr::read_volatile(p);
                    }
                }
                mapped_mask |= 1 << i;
            }
            // else: leave the 8 bytes at buf[slot_off..slot_off+8] zero.
        }
        off += VTABLE_SLOT_COUNT * 8;
        buf[off..off + 4].copy_from_slice(&mapped_mask.to_le_bytes());
        off += 4;
        // tail pad
        off += 4;
        debug_assert_eq!(off, HOOK_FRAME_LEN_PRE_DISPATCH);
        HOOK_FRAME_LEN_PRE_DISPATCH
    } else {
        debug_assert_eq!(off, HOOK_FRAME_LEN);
        HOOK_FRAME_LEN
    };
    // Best-effort write; discard the return.
    unsafe {
        libc::write(fd, buf.as_ptr() as *const _, write_len);
    }
}

// --------------------------------------------------------------------
// ITEM-079 #79.9: mid-brush per-external snapshots in the fork child.
// --------------------------------------------------------------------

/// Probe write-fd cached by the fork-child sh body after it takes the
/// pre-install fd (see forkd.rs `nested_sh_fork_child_body`). The
/// SpawnLauncher reads this after each `child.wait()` to emit a
/// mid-brush snapshot. `-1` means "no probe open" (production build, or
/// the forkd-test build when the parent did not set a pre-fork fd).
///
/// Lives in .bss; every fork child COW-inherits the parent's `-1` and
/// then overwrites it with its own fd.
pub static PROBE_FD_IN_CHILD: AtomicI32 = AtomicI32::new(-1);

/// Per-child iteration counter for mid-brush snapshots. Reset to 0 at
/// the start of each fork child (`set_probe_fd_in_child`). Plain COW
/// of the AtomicU32 would start each child at the parent's value; the
/// reset keeps iter counts child-local and comparable across runs.
pub static MID_BRUSH_ITER: AtomicU32 = AtomicU32::new(0);

/// Last mid-brush HOOK read, for on-change filtering. 24 HOOK bytes +
/// 8 ARGC bytes + 8 ARGV bytes + first `GUARD_SAMPLE_LEN` guard bytes.
/// When the next snapshot's bytes match these, the frame is skipped
/// (pi review 2026-11-24: per-external chatter would overrun
/// /dev/klog). Wrapped in `UnsafeCell` so the async-signal-safe path
/// writes it without going through a Mutex; the fork child is
/// single-threaded past brush-side async point boundaries, and the
/// snapshot runs only after `child.wait()` returns on the single
/// current-thread runtime.
#[repr(C)]
pub struct MidBrushSnapshot {
    pub hook: [u8; 24],
    pub argc: [u8; 8],
    pub argv_val: [u8; 8],
    pub guard: [u8; GUARD_SAMPLE_LEN],
    pub initialised: u8,
    pub _pad: [u8; 7],
}

/// Previous-snapshot cache. Guarded by the single-threaded contract of
/// the fork-child sh runtime (one brush, one current-thread tokio
/// runtime); no concurrent writer in practice.
pub static mut LAST_MID_BRUSH: MidBrushSnapshot = MidBrushSnapshot {
    hook: [0; 24],
    argc: [0; 8],
    argv_val: [0; 8],
    guard: [0; GUARD_SAMPLE_LEN],
    initialised: 0,
    _pad: [0; 7],
};

/// Child-side: cache the pre-install probe fd and reset the iteration
/// counter. Call once from the fork-child sh body, right after
/// `take_child_write_fd()`. `-1` is a no-op (leaves the atomic at `-1`).
///
/// Also resets the on-change cache so the first mid-brush snapshot of
/// this child always emits.
#[inline]
pub fn set_probe_fd_in_child(fd: c_int) {
    PROBE_FD_IN_CHILD.store(fd, Ordering::SeqCst);
    MID_BRUSH_ITER.store(0, Ordering::SeqCst);
    // SAFETY: called once at the start of the fork child, before brush
    // starts; no concurrent reader.
    unsafe {
        LAST_MID_BRUSH.initialised = 0;
    }
}

/// Child-side: clear the cached fd. Call before `_exit` so a stray
/// post-run_brush snapshot cannot write to a fd the child is about to
/// close. Idempotent.
#[inline]
pub fn clear_probe_fd_in_child() {
    PROBE_FD_IN_CHILD.store(-1, Ordering::SeqCst);
}

/// Child-side: return the cached probe fd, or `-1`.
#[inline]
pub fn probe_fd_in_child() -> c_int {
    PROBE_FD_IN_CHILD.load(Ordering::SeqCst) as c_int
}

/// Child-side mid-brush snapshot. Reads HOOK/ARGC/ARGV and the guard
/// bytes (at `child_stack_top()`), applies on-change filtering, and
/// writes one `HOOK_FRAME_LEN_MID_BRUSH` frame when the hook/guard
/// bytes drifted from the last snapshot (or on the first call after
/// `set_probe_fd_in_child`). Called by `SpawnLauncher::spawn` on the
/// future-side after `child.wait()` completes.
///
/// Async-signal-safe: fixed stack buffer, `libc::write` only, no std
/// alloc, no panic, no std lock. The cached `LAST_MID_BRUSH` is
/// updated via raw pointer writes.
///
/// `fd` is read from `probe_fd_in_child()`; a `-1` short-circuits.
/// Host build: no-op.
#[cfg(not(target_vendor = "sie"))]
pub fn mid_brush_snapshot() {}

#[cfg(target_vendor = "sie")]
pub fn mid_brush_snapshot() {
    use crate::platform::procspawn::child::{
        child_stack_guard_ptr, CHILD_STACK_GUARD_SIZE,
    };

    let fd = probe_fd_in_child();
    if fd < 0 {
        return;
    }

    // Pull live bytes into local scratch (all stack, no alloc).
    let hook_a = addr(&HOOK_ADDR);
    let argc_a = addr(&ARGC_ADDR);
    let argv_a = addr(&ARGV_ADDR);

    let mut hook_bytes = [0u8; 24];
    let mut argc_bytes = [0u8; 8];
    let mut argv_bytes = [0u8; 8];
    let mut guard_bytes = [0u8; GUARD_SAMPLE_LEN];

    // SAFETY: read_bytes_at checks slide_ok() and returns zeros on fail.
    unsafe {
        read_bytes_at(hook_a, &mut hook_bytes);
        read_bytes_at(argc_a, &mut argc_bytes);
        read_bytes_at(argv_a, &mut argv_bytes);
    }

    // Guard read is independent of the libstd-slide file; the guard is
    // in psshd's own .bss and its address is computed directly from
    // `child_stack_top()`.
    let guard_present = child_stack_guard_ptr().is_some();
    let addr_guard: u64 = child_stack_guard_ptr()
        .map(|p| p as u64)
        .unwrap_or(0);
    if let Some(gp) = child_stack_guard_ptr() {
        // SAFETY: the stack-guard feature guarantees `CHILD_STACK_GUARD_SIZE`
        // bytes are readable at `gp`; GUARD_SAMPLE_LEN <= 16 KiB.
        unsafe {
            for (i, b) in guard_bytes.iter_mut().enumerate().take(GUARD_SAMPLE_LEN) {
                *b = ptr::read_volatile(gp.add(i));
            }
        }
    }

    // On-change filter: compare hook + guard + argv_val against the
    // cached snapshot. argc bytes also compared.
    // SAFETY: single-threaded fork child.
    let (was_init, matches) = unsafe {
        let last = ptr::addr_of!(LAST_MID_BRUSH);
        let init = (*last).initialised != 0;
        let m = init
            && (*last).hook == hook_bytes
            && (*last).argc == argc_bytes
            && (*last).argv_val == argv_bytes
            && (*last).guard == guard_bytes;
        (init, m)
    };
    let iter = MID_BRUSH_ITER.fetch_add(1, Ordering::SeqCst);
    if was_init && matches {
        // No drift since the last snapshot; stay silent.
        return;
    }

    // Record the new baseline before writing.
    // SAFETY: single-threaded fork child; no concurrent reader.
    unsafe {
        let last = ptr::addr_of_mut!(LAST_MID_BRUSH);
        (*last).hook = hook_bytes;
        (*last).argc = argc_bytes;
        (*last).argv_val = argv_bytes;
        (*last).guard = guard_bytes;
        (*last).initialised = 1;
    }

    // Build the frame.
    let mut buf = [0u8; HOOK_FRAME_LEN_MID_BRUSH];
    let mut off = 0usize;
    buf[off] = HOOK_TAG_MID_BRUSH;
    off += 4; // tag + 3 pad
    let pid = unsafe { libc::getpid() } as i32 as u32;
    buf[off..off + 4].copy_from_slice(&pid.to_le_bytes());
    off += 4;
    buf[off..off + 4].copy_from_slice(&iter.to_le_bytes());
    off += 4;

    let mut flags: u32 = 0;
    if slide_ok() {
        flags |= FLAG_SLIDE_OK;
    }
    if guard_present {
        flags |= FLAG_GUARD_PRESENT;
    }
    if !was_init {
        flags |= FLAG_FIRST_AFTER_PRE_DISPATCH;
    }
    buf[off..off + 4].copy_from_slice(&flags.to_le_bytes());
    off += 4;

    buf[off..off + 8].copy_from_slice(&(hook_a as u64).to_le_bytes());
    off += 8;
    buf[off..off + 24].copy_from_slice(&hook_bytes);
    off += 24;

    buf[off..off + 8].copy_from_slice(&(argc_a as u64).to_le_bytes());
    off += 8;
    buf[off..off + 8].copy_from_slice(&argc_bytes);
    off += 8;

    buf[off..off + 8].copy_from_slice(&(argv_a as u64).to_le_bytes());
    off += 8;
    buf[off..off + 8].copy_from_slice(&argv_bytes);
    off += 8;

    buf[off..off + 8].copy_from_slice(&addr_guard.to_le_bytes());
    off += 8;
    buf[off..off + 8].copy_from_slice(&(CHILD_STACK_GUARD_SIZE as u64).to_le_bytes());
    off += 8;
    buf[off..off + GUARD_SAMPLE_LEN].copy_from_slice(&guard_bytes);
    off += GUARD_SAMPLE_LEN;

    debug_assert_eq!(off, HOOK_FRAME_LEN_MID_BRUSH);

    // SAFETY: best-effort write; discard the return (short-write handled
    // by the parent reader).
    unsafe {
        libc::write(fd, buf.as_ptr() as *const _, HOOK_FRAME_LEN_MID_BRUSH);
    }
}

/// Server-side: read one child's probe frames from `fr` and klog
/// them. Called after reap, when the write end is closed in the
/// child. Discriminates by the first byte of each frame:
///
/// - phase 0 / 1 (foundation frames, FRAME_LEN = 332 bytes)
/// - `HOOK_TAG_POST_INSTALL` 0x11 / `HOOK_TAG_PRE_DISPATCH` 0x12
///   (hook-anchor frames, HOOK_FRAME_LEN = 40 bytes)
/// - `panic_capture::CRASH_TAG` 0x99 (crash frames,
///   CRASH_FRAME_LEN = 56 bytes)
///
/// Reads until EOF or an unknown tag. Short reads klog
/// `foundation=short`. Host build: no-op.
#[cfg(not(target_vendor = "sie"))]
pub fn klog_from(_fr: c_int, _child_pid: libc::pid_t) {}

#[cfg(target_vendor = "sie")]
pub fn klog_from(fr: c_int, child_pid: libc::pid_t) {
    use crate::platform::klog;

    // Loop over frames: peek the first byte to decide which frame
    // shape follows, then read that many bytes total.
    loop {
        let mut head = [0u8; 1];
        let n = unsafe { libc::read(fr, head.as_mut_ptr() as *mut _, 1) };
        if n <= 0 {
            break; // EOF, pipe closed
        }
        let tag = head[0];
        let frame_len = match tag {
            0 | 1 => FRAME_LEN,
            HOOK_TAG_POST_INSTALL => HOOK_FRAME_LEN,
            HOOK_TAG_PRE_DISPATCH => HOOK_FRAME_LEN_PRE_DISPATCH,
            HOOK_TAG_MID_BRUSH => HOOK_FRAME_LEN_MID_BRUSH,
            HOOK_TAG_HEAP_PROBE => HEAP_PROBE_FRAME_LEN,
            crate::panic_capture::CRASH_TAG => crate::panic_capture::CRASH_FRAME_LEN,
            _ => {
                klog(&format!(
                    "forkd: foundation pid={} unknown-tag=0x{:x}",
                    child_pid, tag,
                ));
                break;
            }
        };
        // Read the remainder of the frame.
        let mut buf = [0u8; FRAME_LEN]; // Big enough for all shapes.
        buf[0] = tag;
        let mut filled = 1usize;
        while filled < frame_len {
            let m = unsafe {
                libc::read(
                    fr,
                    buf.as_mut_ptr().add(filled) as *mut _,
                    frame_len - filled,
                )
            };
            if m <= 0 {
                break;
            }
            filled += m as usize;
        }
        if filled < frame_len {
            klog(&format!(
                "forkd: foundation pid={} short {}/{} tag=0x{:x}",
                child_pid, filled, frame_len, tag,
            ));
            break;
        }

        match tag {
            HOOK_TAG_POST_INSTALL | HOOK_TAG_PRE_DISPATCH => {
                let anchor = match tag {
                    HOOK_TAG_POST_INSTALL => "post-install",
                    HOOK_TAG_PRE_DISPATCH => "pre-dispatch",
                    _ => "unknown",
                };
                let pid = i32::from_le_bytes(buf[4..8].try_into().unwrap());
                let addr_hook = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                klog(&format!(
                    "forkd: hook-anchor pid={} reaped_pid={} anchor={} addr_hook=0x{:x} hook={}",
                    pid,
                    child_pid,
                    anchor,
                    addr_hook,
                    hex_line(&buf[16..40]),
                ));
                if tag == HOOK_TAG_PRE_DISPATCH {
                    // vtable_ptr is bytes 16..24 of the HOOK read, which
                    // lives at buf[32..40] of the frame.
                    let vtable_ptr =
                        u64::from_le_bytes(buf[32..40].try_into().unwrap());
                    let mapped_mask =
                        u32::from_le_bytes(buf[88..92].try_into().unwrap());
                    let mut slots = [0u64; VTABLE_SLOT_COUNT];
                    for (i, slot) in slots.iter_mut().enumerate() {
                        let base = 40 + i * 8;
                        *slot = u64::from_le_bytes(
                            buf[base..base + 8].try_into().unwrap(),
                        );
                    }
                    klog(&format!(
                        "forkd: hook-anchor-slots pid={} reaped_pid={} \
                         vtable_ptr=0x{:x} mapped_mask=0x{:x} \
                         +0x00=0x{:x} +0x08=0x{:x} +0x10=0x{:x} \
                         +0x18=0x{:x} +0x20=0x{:x} +0x28=0x{:x}",
                        pid,
                        child_pid,
                        vtable_ptr,
                        mapped_mask,
                        slots[0],
                        slots[1],
                        slots[2],
                        slots[3],
                        slots[4],
                        slots[5],
                    ));
                }
                continue;
            }
            HOOK_TAG_MID_BRUSH => {
                // Layout (160 bytes):
                //   tag u8 + _pad[3] + pid u32 + iter u32 + flags u32 +
                //   addr_hook u64 + hook[24] + addr_argc u64 + argc[8] +
                //   addr_argv u64 + argv_val u64 +
                //   addr_guard u64 + guard_size u64 + guard[64]
                let pid = i32::from_le_bytes(buf[4..8].try_into().unwrap());
                let iter = u32::from_le_bytes(buf[8..12].try_into().unwrap());
                let flags = u32::from_le_bytes(buf[12..16].try_into().unwrap());
                let addr_hook = u64::from_le_bytes(buf[16..24].try_into().unwrap());
                let hook_slice = &buf[24..48];
                let addr_argc = u64::from_le_bytes(buf[48..56].try_into().unwrap());
                let argc_slice = &buf[56..64];
                let addr_argv = u64::from_le_bytes(buf[64..72].try_into().unwrap());
                let argv_val_u = u64::from_le_bytes(buf[72..80].try_into().unwrap());
                let addr_guard = u64::from_le_bytes(buf[80..88].try_into().unwrap());
                let guard_size = u64::from_le_bytes(buf[88..96].try_into().unwrap());
                let guard_slice = &buf[96..96 + GUARD_SAMPLE_LEN];
                let first = (flags & FLAG_FIRST_AFTER_PRE_DISPATCH) != 0;
                klog(&format!(
                    "forkd: mid-brush pid={} reaped_pid={} iter={} flags=0x{:x} first={} \
                     addr_hook=0x{:x} hook={} addr_argc=0x{:x} argc={} \
                     addr_argv=0x{:x} argv_val=0x{:x} \
                     addr_guard=0x{:x} guard_size={} guard={}",
                    pid,
                    child_pid,
                    iter,
                    flags,
                    first,
                    addr_hook,
                    hex_line(hook_slice),
                    addr_argc,
                    hex_line(argc_slice),
                    addr_argv,
                    argv_val_u,
                    addr_guard,
                    guard_size,
                    hex_line(guard_slice),
                ));
                continue;
            }
            HOOK_TAG_HEAP_PROBE => {
                // ITEM-079 #79.14: heap COW probe frame. Layout (128 bytes):
                //   tag u8 + _pad[3] + pid u32 + heap_marker_addr u64 +
                //   marker_pre[32] + marker_post[32] + child_own_addr u64 +
                //   child_own_bytes[32] + flags u32 + _tail_pad[4]
                let pid = i32::from_le_bytes(buf[4..8].try_into().unwrap());
                let heap_addr =
                    u64::from_le_bytes(buf[8..16].try_into().unwrap());
                let pre = &buf[16..16 + HEAP_SAMPLE_LEN];
                let post_off = 16 + HEAP_SAMPLE_LEN;
                let post = &buf[post_off..post_off + HEAP_SAMPLE_LEN];
                let own_addr_off = post_off + HEAP_SAMPLE_LEN;
                let own_addr = u64::from_le_bytes(
                    buf[own_addr_off..own_addr_off + 8].try_into().unwrap(),
                );
                let own_bytes_off = own_addr_off + 8;
                let own_bytes = &buf[own_bytes_off..own_bytes_off + HEAP_SAMPLE_LEN];
                let flags_off = own_bytes_off + HEAP_SAMPLE_LEN;
                let flags = u32::from_le_bytes(
                    buf[flags_off..flags_off + 4].try_into().unwrap(),
                );
                klog(&format!(
                    "forkd: heap-probe pid={} reaped_pid={} flags=0x{:x} \
                     heap_marker_addr=0x{:x} marker_pre={} marker_post={} \
                     child_own_addr=0x{:x} child_own_bytes={}",
                    pid,
                    child_pid,
                    flags,
                    heap_addr,
                    hex_line(pre),
                    hex_line(post),
                    own_addr,
                    hex_line(own_bytes),
                ));
                continue;
            }
            t if t == crate::panic_capture::CRASH_TAG => {
                let pid = i32::from_le_bytes(buf[4..8].try_into().unwrap());
                let signo = i32::from_le_bytes(buf[8..12].try_into().unwrap());
                let fault_addr = u64::from_le_bytes(buf[16..24].try_into().unwrap());
                let rip = u64::from_le_bytes(buf[24..32].try_into().unwrap());
                let r14 = u64::from_le_bytes(buf[32..40].try_into().unwrap());
                let slot = u64::from_le_bytes(buf[40..48].try_into().unwrap());
                let flags = u32::from_le_bytes(buf[48..52].try_into().unwrap());
                klog(&format!(
                    "forkd: panic-capture pid={} reaped_pid={} signo={} fault_addr=0x{:x} \
                     rip=0x{:x} r14=0x{:x} slot=0x{:x} flags=0x{:x}",
                    pid, child_pid, signo, fault_addr, rip, r14, slot, flags,
                ));
                continue;
            }
            _ => {}
        }

        // Foundation frame (phase 0 or 1): fall through to the
        // existing decode below. The buf already has FRAME_LEN
        // bytes (tag is phase at buf[0]).
        klog_foundation_frame_decoded(child_pid, &buf[..FRAME_LEN]);
    }
}

#[cfg(target_vendor = "sie")]
fn klog_foundation_frame_decoded(child_pid: libc::pid_t, buf: &[u8]) {
    use crate::platform::klog;
    debug_assert!(buf.len() >= FRAME_LEN);

    // Decode.
    let phase = buf[0];
    let pid = i32::from_le_bytes(buf[4..8].try_into().unwrap());
    let addr_argc = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let argc_bytes = &buf[16..80];
    let addr_hook = u64::from_le_bytes(buf[80..88].try_into().unwrap());
    let hook_bytes = &buf[88..152];
    let argv_val = u64::from_le_bytes(buf[152..160].try_into().unwrap());
    let argv_scratch = &buf[160..192];
    let marker_pre = &buf[192..256];
    let marker_post = &buf[256..320];
    let slide = u64::from_le_bytes(buf[320..328].try_into().unwrap());
    let flags = u32::from_le_bytes(buf[328..332].try_into().unwrap());

    let phase_s = match phase {
        0 => "applet",
        1 => "sh",
        _ => "unknown",
    };

    klog(&format!(
        "forkd: foundation child-head pid={} reaped_pid={} phase={} slide=0x{:x} \
         flags=0x{:x} addr_argc=0x{:x} addr_hook=0x{:x} argv_val=0x{:x}",
        pid, child_pid, phase_s, slide, flags, addr_argc, addr_hook, argv_val,
    ));
    klog(&format!(
        "forkd: foundation child-data pid={} argc={} hook={}",
        pid,
        hex_line(argc_bytes),
        hex_line(hook_bytes),
    ));
    klog(&format!(
        "forkd: foundation child-marker pid={} scratch={} marker_pre={} marker_post={}",
        pid,
        hex_line(argv_scratch),
        hex_line(marker_pre),
        hex_line(marker_post),
    ));
}
