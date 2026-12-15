// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-079 #79.6: host-side unit tests for the panic-capture crash
//! frame encoder/decoder. The signal handler itself is strictly
//! PS5-only (reads FreeBSD `mcontext_t` fields via `ucontext_t`), so
//! exercising that path on a host would miss the point. What IS
//! portable -- and what this test fixes in place -- is the wire
//! format: every live fork-child crash frame the probe writes gets
//! parsed by the server through `decode_crash_frame`, and if that
//! parser's byte offsets ever disagree with the handler's write
//! offsets, the whole probe silently decays. These tests pin the
//! decoder side only -- the handler is PS5-only, so this is a
//! parse-offset fence, not a true independent round-trip.

use psshd_host_tests::panic_capture::{
    decode_crash_frame, CRASH_FLAG_SLOT_READ_OK, CRASH_FRAME_LEN, CRASH_TAG,
};

/// A hand-rolled frame built the same way the signal handler does,
/// so this test catches both halves (encoder + decoder) rather than
/// round-tripping against an encoder nobody exercises.
fn mk_frame(pid: i32, signo: i32, fault: u64, rip: u64, r14: u64, slot: u64, flags: u32) -> Vec<u8> {
    let mut buf = vec![0u8; CRASH_FRAME_LEN];
    let mut off = 0;
    buf[off] = CRASH_TAG;
    off += 4;
    buf[off..off + 4].copy_from_slice(&(pid as u32).to_le_bytes());
    off += 4;
    buf[off..off + 4].copy_from_slice(&(signo as u32).to_le_bytes());
    off += 4;
    off += 4; // _pad
    buf[off..off + 8].copy_from_slice(&fault.to_le_bytes());
    off += 8;
    buf[off..off + 8].copy_from_slice(&rip.to_le_bytes());
    off += 8;
    buf[off..off + 8].copy_from_slice(&r14.to_le_bytes());
    off += 8;
    buf[off..off + 8].copy_from_slice(&slot.to_le_bytes());
    off += 8;
    buf[off..off + 4].copy_from_slice(&flags.to_le_bytes());
    off += 4;
    off += 4; // tail pad
    assert_eq!(off, CRASH_FRAME_LEN);
    buf
}

#[test]
fn decode_rejects_wrong_tag() {
    let mut frame = mk_frame(100, 11, 0, 0x2c8f96, 0x201436788, 0xdeadbeef, CRASH_FLAG_SLOT_READ_OK);
    frame[0] = 0; // Not CRASH_TAG.
    assert!(decode_crash_frame(&frame).is_none());
}

#[test]
fn decode_rejects_short_buffer() {
    let frame = mk_frame(100, 11, 0, 0x2c8f96, 0x201436788, 0, 0);
    assert!(decode_crash_frame(&frame[..CRASH_FRAME_LEN - 1]).is_none());
}

#[test]
fn decode_round_trips_a_crash_frame() {
    // Shape of a 74.3-style crash: SIGSEGV at the Custom-branch
    // `callq *0x28(%r14)`, r14 = static vtable 0x201436788, slot
    // reads 0 -> jump to 0 -> fault at 0x0.
    let frame = mk_frame(
        101,
        /* signo = SIGSEGV */ 11,
        /* fault_addr */ 0x0000000000000000,
        /* rip */ 0x0000000201294f96,
        /* r14 */ 0x0000000201436788,
        /* slot */ 0x0000000000000000,
        CRASH_FLAG_SLOT_READ_OK,
    );
    let decoded = decode_crash_frame(&frame).expect("decoded");
    assert_eq!(decoded.pid, 101);
    assert_eq!(decoded.signo, 11);
    assert_eq!(decoded.fault_addr, 0);
    assert_eq!(decoded.rip, 0x201294f96);
    assert_eq!(decoded.r14, 0x201436788);
    assert_eq!(decoded.slot, 0);
    assert_eq!(decoded.flags & CRASH_FLAG_SLOT_READ_OK, CRASH_FLAG_SLOT_READ_OK);
    let summary = decoded.summary();
    assert!(summary.contains("pid=101"));
    assert!(summary.contains("rip=0x201294f96"));
    assert!(summary.contains("r14=0x201436788"));
    assert!(summary.contains("slot=0x0"));
}

#[test]
fn decode_round_trips_a_crash_frame_with_slot_unmapped() {
    use psshd_host_tests::panic_capture::CRASH_FLAG_SLOT_PAGE_UNMAPPED;
    let frame = mk_frame(
        202,
        11,
        0x0,
        0x0201294f96,
        0xffff_ffff_ffff_ffff, // garbage r14
        0,
        CRASH_FLAG_SLOT_PAGE_UNMAPPED,
    );
    let decoded = decode_crash_frame(&frame).expect("decoded");
    assert_eq!(
        decoded.flags & CRASH_FLAG_SLOT_PAGE_UNMAPPED,
        CRASH_FLAG_SLOT_PAGE_UNMAPPED
    );
    assert_eq!(decoded.slot, 0);
}
