// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! ITEM-079 #79.17 desk follow-up: in-memory layout of `ForkedChild`
//! and `platform::process::Child`.
//!
//! Orchestrator ask (2026-11-24 15:21 PST): given the 79.17 live result
//! shows the writer value `{u32 applet_pid, u32 0xffffffff}` matches the
//! applet pid the sh child JUST had the fork server spawn, and these two
//! objects are the only things the sh child builds between
//! `ServerMsg::Started(pid)` and the wait, do either contain any natural
//! 8-byte word equal to `{pid as u32, 0xffffffff}`?
//!
//! What this test checks (host-only; no SDK, no console):
//! - `size_of` and `align_of` of `ForkedChild` and `Child`.
//! - Field offsets via `std::mem::offset_of!` through `*Ctor::
//!   field_offsets()` (the structs' fields are not pub).
//! - A hexdump of a freshly built `ForkedChild { sock=7, pid=154,
//!   waited=None }` and `Child` that wraps it, both written into a
//!   buffer pre-filled with `0xCD` so any byte the constructor leaves
//!   uninitialised (e.g. Option niches, padding) shows up as `0xCD`.
//! - A scan of the raw bytes for any aligned 8-byte little-endian u64
//!   that equals `{154 as u32, 0xffffffff}` = `0xffffffff_0000009a`.
//!
//! Output goes to a file named at `FORKED_CHILD_LAYOUT_OUT` (default
//! `forked-child-layout-<uid>.txt` in the temp dir: a fixed /tmp name made
//! by one user is unwritable for the next, e.g. the CI runner's role account
//! on a dev Mac, 2026-12-15). The test's job is to surface
//! evidence; it only asserts the dump ran.

// `sie` is not in the host rustc's check-cfg; the cfg is intentionally false here
// (same as src/lib.rs).
#![allow(unexpected_cfgs)]

use std::fs::File;
use std::io::Write as _;
use std::mem::{align_of, size_of};

use psshd_host_tests::forkd::client::{ForkedChild, ForkedChildCtor};
use psshd_host_tests::process::{self as process, ChildCtor};

const APPLET_PID: i32 = 154; // 79.17 pid 153 -> applet 154 (0xffffffff_0000009a)

fn dump(buf: &[u8], base: usize) -> String {
    let mut s = String::new();
    for row in 0..buf.len().div_ceil(16) {
        let off = row * 16;
        let end = (off + 16).min(buf.len());
        let mut line = format!("  +0x{:03x}:", base + off);
        for b in &buf[off..end] {
            line.push_str(&format!(" {b:02x}"));
        }
        line.push('\n');
        s.push_str(&line);
    }
    s
}

/// Scan `buf` for aligned 8-byte u64s equal to `want`.
fn scan_u64_hits(buf: &[u8], want: u64) -> Vec<usize> {
    let mut hits = Vec::new();
    let mut off = 0;
    while off + 8 <= buf.len() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[off..off + 8]);
        if u64::from_le_bytes(b) == want {
            hits.push(off);
        }
        off += 8;
    }
    hits
}

/// Also scan for ANY aligned 8-byte u64 of shape `{lo, 0xffffffff}`
/// where `lo` is a plausible pid (0 < lo < 0x10000). This is the
/// writer's signature regardless of which pid value it writes.
fn scan_pidlike_hits(buf: &[u8]) -> Vec<(usize, u32)> {
    let mut hits = Vec::new();
    let mut off = 0;
    while off + 8 <= buf.len() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[off..off + 8]);
        let v = u64::from_le_bytes(b);
        if v >> 32 == 0xffffffff {
            let lo = (v & 0xffffffff) as u32;
            if lo > 0 && lo < 0x10000 {
                hits.push((off, lo));
            }
        }
        off += 8;
    }
    hits
}

#[test]
fn item_079_17_layout_of_forked_child_and_child() {
    // Dirty background: fill the destination buffer with 0xCD so any
    // byte the constructor leaves uninitialised (Option niche payload,
    // padding) is visible as 0xCD rather than stack garbage or zero.
    const BG: u8 = 0xcd;

    let out_path = std::env::var("FORKED_CHILD_LAYOUT_OUT").unwrap_or_else(|_| {
        // SAFETY: getuid takes no arguments and cannot fail.
        let uid = unsafe { libc::getuid() };
        std::env::temp_dir()
            .join(format!("forked-child-layout-{uid}.txt"))
            .to_string_lossy()
            .into_owned()
    });
    let mut f = File::create(&out_path).unwrap_or_else(|e| {
        panic!("open {out_path}: {e}");
    });

    writeln!(f, "ITEM-079 #79.17 desk: in-memory layout check").unwrap();
    writeln!(f).unwrap();

    // --- ForkedChild ---
    let (off_sock, off_pid, off_waited) = ForkedChildCtor::field_offsets();
    writeln!(f, "== ForkedChild ==").unwrap();
    writeln!(f, "  size_of  = {}", size_of::<ForkedChild>()).unwrap();
    writeln!(f, "  align_of = {}", align_of::<ForkedChild>()).unwrap();
    writeln!(f, "  offset sock   = {off_sock}").unwrap();
    writeln!(f, "  offset pid    = {off_pid}").unwrap();
    writeln!(f, "  offset waited = {off_waited}").unwrap();

    let mut buf = [BG; 256];
    let fc_size = size_of::<ForkedChild>();
    assert!(
        fc_size <= buf.len(),
        "ForkedChild unexpectedly big ({fc_size})"
    );
    // SAFETY: we overwrite the first `fc_size` bytes with a valid
    // ForkedChild. Prior content (0xCD) remains outside that range.
    unsafe {
        let fc = ForkedChildCtor::new_for_test(7, APPLET_PID);
        std::ptr::write(buf.as_mut_ptr() as *mut ForkedChild, fc);
    }
    writeln!(f, "  bytes (sock=7, pid={APPLET_PID}, waited=None):").unwrap();
    f.write_all(dump(&buf[..fc_size], 0).as_bytes()).unwrap();

    let want = ((0xffffffffu64) << 32) | (APPLET_PID as u32 as u64);
    let hits = scan_u64_hits(&buf[..fc_size], want);
    writeln!(
        f,
        "  scan: aligned u64 == 0x{want:016x} ({{pid={APPLET_PID}, 0xffffffff}}) -> hits {hits:?}"
    )
    .unwrap();
    let pidlike = scan_pidlike_hits(&buf[..fc_size]);
    writeln!(
        f,
        "  scan: any aligned u64 == {{0xffffffff << 32 | small}} -> {pidlike:?}"
    )
    .unwrap();
    writeln!(f).unwrap();

    // --- Child ---
    let c_off = ChildCtor::field_offsets();
    writeln!(f, "== process::Child ==").unwrap();
    writeln!(f, "  size_of  = {}", size_of::<process::Child>()).unwrap();
    writeln!(f, "  align_of = {}", align_of::<process::Child>()).unwrap();
    writeln!(f, "  offset pid     = {}", c_off.pid).unwrap();
    writeln!(f, "  offset stdin   = {}", c_off.stdin).unwrap();
    writeln!(f, "  offset stdout  = {}", c_off.stdout).unwrap();
    writeln!(f, "  offset stderr  = {}", c_off.stderr).unwrap();
    writeln!(f, "  offset waited  = {}", c_off.waited).unwrap();
    writeln!(f, "  offset forked  = {}", c_off.forked).unwrap();
    #[cfg(not(target_vendor = "sie"))]
    writeln!(f, "  offset host_child = {}", c_off.host_child).unwrap();

    let mut cbuf = [BG; 1024];
    let c_size = size_of::<process::Child>();
    assert!(
        c_size <= cbuf.len(),
        "process::Child unexpectedly big ({c_size})"
    );
    // SAFETY: we overwrite the first `c_size` bytes with a valid
    // Child. Prior content (0xCD) remains outside that range.
    unsafe {
        let c = ChildCtor::new_for_test(APPLET_PID, 7);
        std::ptr::write(cbuf.as_mut_ptr() as *mut process::Child, c);
    }
    writeln!(f, "  bytes (pid={APPLET_PID}, forked.sock=7):").unwrap();
    f.write_all(dump(&cbuf[..c_size], 0).as_bytes()).unwrap();

    let hits_c = scan_u64_hits(&cbuf[..c_size], want);
    writeln!(
        f,
        "  scan: aligned u64 == 0x{want:016x} -> hits {hits_c:?}"
    )
    .unwrap();
    let pidlike_c = scan_pidlike_hits(&cbuf[..c_size]);
    writeln!(
        f,
        "  scan: any aligned u64 == {{0xffffffff << 32 | small}} -> {pidlike_c:?}"
    )
    .unwrap();

    writeln!(f).unwrap();
    writeln!(
        f,
        "note: Option<T>'s None payload bytes are undefined in Rust."
    )
    .unwrap();
    writeln!(f, "      The 0xCD background shows which bytes the").unwrap();
    writeln!(f, "      constructor left uninitialised.").unwrap();

    f.flush().unwrap();
    eprintln!("wrote {out_path}");
}
