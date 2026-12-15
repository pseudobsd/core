// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Bytewise layout of the two `setsockopt` inputs that
//! `kernel_overlap_sockets` consumes (`docs/spawn-mechanism.md` section
//! 8.1).
//!
//! The parent injects two `setsockopt` calls into the child:
//!
//! 1. On the **master** AF_INET6/SOCK_DGRAM socket:
//!    `setsockopt(IPPROTO_IPV6, IPV6_2292PKTOPTIONS, buf, 24)` with `buf`
//!    pre-populated to a 24-byte cmsg header reading
//!    `(length=20, IPPROTO_IPV6, IPV6_TCLASS, 0, 0, 0)` as six 4-byte
//!    fields.
//! 2. On the **victim** socket:
//!    `setsockopt(IPPROTO_IPV6, IPV6_PKTINFO, buf, 20)` with the first 20
//!    bytes of `buf` zeroed. The trailing four bytes of the master's
//!    buffer are reused for the victim's shorter cmsg; the length delta
//!    (24 vs 20) is the one-cmsg-field-fewer input the kernel primitive
//!    expects.
//!
//! The spec stresses that this layout is stable across every known
//! implementation of the primitive. Centralising it here, with host tests
//! that pin every byte, keeps the live-console path from re-proving it.

/// Byte length of the master socket's `setsockopt` input.
pub const MASTER_CMSG_LEN: usize = 24;
/// Byte length of the victim socket's `setsockopt` input.
pub const VICTIM_CMSG_LEN: usize = 20;
/// Size of the shared buffer the parent builds in the child's args page
/// to hold both cmsg payloads back-to-back.
pub const SHARED_BUF_LEN: usize = MASTER_CMSG_LEN;

// FreeBSD values. The SDK's `<netinet/in.h>` is the authoritative source;
// the integer literals are re-stated here so host tests can run without
// pulling the SDK bindings in.
pub const IPPROTO_IPV6: i32 = 41;
pub const IPV6_TCLASS: i32 = 61;
pub const IPV6_PKTINFO: i32 = 46;
pub const IPV6_2292PKTOPTIONS: i32 = 25;

/// Fill `buf[..24]` with the 24-byte master cmsg: six little-endian
/// `u32`s `(20, IPPROTO_IPV6, IPV6_TCLASS, 0, 0, 0)`.
pub fn fill_master_cmsg(buf: &mut [u8]) {
    assert!(buf.len() >= MASTER_CMSG_LEN, "buf too small");
    let words: [u32; 6] = [
        VICTIM_CMSG_LEN as u32,   // cmsg_len (20)
        IPPROTO_IPV6 as u32,       // cmsg_level
        IPV6_TCLASS as u32,        // cmsg_type
        0,
        0,
        0,
    ];
    for (i, w) in words.iter().enumerate() {
        buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
}

/// Zero `buf[..20]`, leaving the trailing four bytes alone. This is the
/// state the spec requires just before the victim's `setsockopt` call.
pub fn fill_victim_cmsg(buf: &mut [u8]) {
    assert!(buf.len() >= VICTIM_CMSG_LEN, "buf too small");
    for b in &mut buf[..VICTIM_CMSG_LEN] {
        *b = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::TryInto;

    fn read_u32(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
    }

    #[test]
    fn master_cmsg_has_exact_six_field_layout() {
        let mut buf = [0xaau8; 32];
        fill_master_cmsg(&mut buf);
        assert_eq!(read_u32(&buf, 0), 20);
        assert_eq!(read_u32(&buf, 4), IPPROTO_IPV6 as u32);
        assert_eq!(read_u32(&buf, 8), IPV6_TCLASS as u32);
        assert_eq!(read_u32(&buf, 12), 0);
        assert_eq!(read_u32(&buf, 16), 0);
        assert_eq!(read_u32(&buf, 20), 0);
        // Byte 24 onward untouched.
        assert_eq!(buf[24..], [0xaa; 8]);
    }

    #[test]
    fn victim_cmsg_zeros_first_twenty_and_leaves_tail_alone() {
        let mut buf = [0x5a_u8; MASTER_CMSG_LEN];
        fill_master_cmsg(&mut buf);
        // Trailing four bytes before the victim overwrite.
        let saved_tail = [buf[20], buf[21], buf[22], buf[23]];
        fill_victim_cmsg(&mut buf);
        for b in buf.iter().take(VICTIM_CMSG_LEN) {
            assert_eq!(*b, 0);
        }
        assert_eq!([buf[20], buf[21], buf[22], buf[23]], saved_tail);
    }

    #[test]
    fn length_delta_between_master_and_victim_is_one_u32() {
        // The master writes six 4-byte fields; the victim writes five.
        // The delta is what the spec calls "one-cmsg-field-fewer".
        assert_eq!(MASTER_CMSG_LEN - VICTIM_CMSG_LEN, 4);
    }

    #[test]
    #[should_panic(expected = "buf too small")]
    fn master_rejects_short_buffer() {
        let mut buf = [0u8; MASTER_CMSG_LEN - 1];
        fill_master_cmsg(&mut buf);
    }

    #[test]
    #[should_panic(expected = "buf too small")]
    fn victim_rejects_short_buffer() {
        let mut buf = [0u8; VICTIM_CMSG_LEN - 1];
        fill_victim_cmsg(&mut buf);
    }
}
