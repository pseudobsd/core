// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Lift the child's libc heap ceiling to unlimited
//! (`docs/spawn-mechanism.md` section 7.5, ITEM-057).
//!
//! The SDK libc's `sceLibcParam` struct holds, at offset 16, a POINTER
//! to the `sceLibcHeapSize` scalar -- not the scalar itself. The loader
//! must read the pointer out of the child's AS, then write `-1` at that
//! pointer's target. ITEM-057: writing `-1` directly at
//! `libc_param + 16` corrupts the pointer, leaving the child's observed
//! max heap at the SDK default (3 MiB on 13.60); a Rust std payload
//! whose `main` reads a >3 MiB file into a `Vec<u8>` then fails with
//! `[SceLibcInternalHeap] Maximum System Size: 0x00300000`. The
//! `elfldr_set_heap_size` C in reactor-highelfldr's `elfldr.c` already
//! does the indirection, and its symbolic PT_IO trace matches this
//! layout (`docs/records/spawn-probe-23.md` "elfldr_set_heap_size:488...").
//!
//! The parent then mirrors the scalar at `libc_param + 72` ("needs
//! sceLibc" value) into `libc_param + 32` so the rtld's libc-init path
//! picks up the unlimited size. Those two fields are read/written
//! directly, not through a pointer.
//!
//! This module is pure: it takes two closures the caller wires to its
//! own child-AS I/O. The sequence it performs is exercised in host
//! tests here, and the loader's PS5 path wraps it around `read_bytes`
//! and `write_bytes` from `tracer.rs`.

use super::constants::{
    LIBC_PARAM_HEAP_NEEDED, LIBC_PARAM_HEAP_NEEDED_SRC, LIBC_PARAM_HEAP_SIZE_PTR,
    PROC_PARAM_LIBC_PARAM_PTR,
};

/// Addresses the bump sequence resolved, and whether each write
/// succeeded. The loader's PS5 path logs a `BumpOps` at every failing
/// write; the host tests assert against the expected values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BumpOps {
    /// `sceKernelGetProcParam()` result, as returned to the loader.
    pub proc_param: u64,
    /// Value read from `proc_param + 56` (`sceLibcParam *`).
    pub libc_param: u64,
    /// Value read from `libc_param + 16` -- the ADDRESS of the
    /// `sceLibcHeapSize` scalar in the child's AS.
    pub heap_size_addr: u64,
    /// Value read from `libc_param + 72` (the "needs sceLibc" scalar
    /// the rtld's libc-init reads before heap allocation).
    pub need_value: u64,
    /// `true` once `-1` was written at `heap_size_addr`.
    pub heap_size_written: bool,
    /// `true` once `need_value` was written at `libc_param + 32`.
    pub mirror_written: bool,
}

/// Perform the bump sequence on the child's AS. Returns a `BumpOps`
/// describing which addresses were resolved and which writes landed.
///
/// The loader treats a zero `proc_param`, a zero `libc_param`, a
/// zero `heap_size_addr`, or a read failure as non-fatal: small
/// payloads do not need the bump. A write failure is also non-fatal;
/// the child simply runs with the default ceiling. `BumpOps` carries
/// the detail so the loader can klog it either way.
pub fn bump_libc_heap_mem<R, W>(
    proc_param: u64,
    size: u64,
    mut read_u64: R,
    mut write_u64: W,
) -> BumpOps
where
    R: FnMut(u64) -> Option<u64>,
    W: FnMut(u64, u64) -> bool,
{
    let mut ops = BumpOps {
        proc_param,
        ..BumpOps::default()
    };
    if proc_param == 0 {
        return ops;
    }

    // Step 1 -- read the sceLibcParam pointer from proc_param + 56.
    let libc_param = match read_u64(proc_param + PROC_PARAM_LIBC_PARAM_PTR as u64) {
        Some(v) => v,
        None => return ops,
    };
    ops.libc_param = libc_param;
    if libc_param == 0 {
        return ops;
    }

    // Step 2 -- read the sceLibcHeapSize scalar's ADDRESS from
    // libc_param + 16 (it's a pointer, not the scalar itself).
    let heap_size_addr = match read_u64(libc_param + LIBC_PARAM_HEAP_SIZE_PTR as u64) {
        Some(v) => v,
        None => return ops,
    };
    ops.heap_size_addr = heap_size_addr;
    if heap_size_addr == 0 {
        return ops;
    }

    // Step 3 -- write the requested size at the scalar's address (not
    // at the pointer slot). This is the fix ITEM-057 landed; `size` is
    // the caller's choice (-1 = unlimited, as elfldr uses).
    if write_u64(heap_size_addr, size) {
        ops.heap_size_written = true;
    }

    // Step 4 -- mirror libc_param + 72 (the "needs sceLibc" scalar
    // the rtld reads during libc init) into libc_param + 32. Elfldr
    // does this only when size == -1 (unlimited); the loader always
    // calls with -1 so there is no branch here.
    if let Some(need) = read_u64(libc_param + LIBC_PARAM_HEAP_NEEDED_SRC as u64) {
        ops.need_value = need;
        if write_u64(libc_param + LIBC_PARAM_HEAP_NEEDED as u64, need) {
            ops.mirror_written = true;
        }
    }

    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// Tiny mock of the child's AS: 8-byte addresses -> 8-byte values.
    /// A missing address is a read miss (returns None).
    #[derive(Default)]
    struct MockMem {
        words: HashMap<u64, u64>,
        /// Addresses that must fail reads (simulated pt_copyout fail).
        read_fail: Vec<u64>,
        /// Addresses that must fail writes (simulated pt_setlong fail).
        write_fail: Vec<u64>,
        /// Ordered log of every write that actually landed.
        writes_log: Vec<(u64, u64)>,
    }

    impl MockMem {
        fn new() -> Self {
            Self::default()
        }
        fn put(&mut self, addr: u64, val: u64) {
            self.words.insert(addr, val);
        }
        fn get(&self, addr: u64) -> Option<u64> {
            self.words.get(&addr).copied()
        }
        fn read(&mut self, addr: u64) -> Option<u64> {
            if self.read_fail.contains(&addr) {
                return None;
            }
            self.words.get(&addr).copied()
        }
        fn write(&mut self, addr: u64, val: u64) -> bool {
            if self.write_fail.contains(&addr) {
                return false;
            }
            self.words.insert(addr, val);
            self.writes_log.push((addr, val));
            true
        }
    }

    /// Run `bump_libc_heap_mem` against the mock with `size = -1`
    /// (unlimited, the production default), bridging the two closures
    /// through a `RefCell` so the test code reads them as one object
    /// afterwards.
    fn run(m: MockMem, proc_param: u64) -> (BumpOps, MockMem) {
        run_size(m, proc_param, (-1_i64) as u64)
    }

    /// Run `bump_libc_heap_mem` against the mock with an explicit size.
    fn run_size(m: MockMem, proc_param: u64, size: u64) -> (BumpOps, MockMem) {
        let cell = RefCell::new(m);
        let ops = bump_libc_heap_mem(
            proc_param,
            size,
            |a| cell.borrow_mut().read(a),
            |a, v| cell.borrow_mut().write(a, v),
        );
        (ops, cell.into_inner())
    }

    fn make_mem_good() -> (MockMem, u64, u64, u64) {
        // proc_param at 0x1000; libc_param at 0x2000; heap_size slot
        // at 0x3000; need = 1 at libc_param + 72.
        let proc_param = 0x1000;
        let libc_param = 0x2000;
        let heap_size_slot = 0x3000;
        let need = 1u64;
        let mut m = MockMem::new();
        m.put(proc_param + PROC_PARAM_LIBC_PARAM_PTR as u64, libc_param);
        m.put(libc_param + LIBC_PARAM_HEAP_SIZE_PTR as u64, heap_size_slot);
        m.put(heap_size_slot, 0x300000); // SDK default 3 MiB, as observed
        m.put(libc_param + LIBC_PARAM_HEAP_NEEDED_SRC as u64, need);
        m.put(libc_param + LIBC_PARAM_HEAP_NEEDED as u64, 0);
        (m, proc_param, libc_param, heap_size_slot)
    }

    #[test]
    fn writes_minus_one_through_the_pointer_not_at_the_slot() {
        let (m, pp, lp, hs) = make_mem_good();
        let (ops, m) = run(m, pp);

        assert_eq!(ops.proc_param, pp);
        assert_eq!(ops.libc_param, lp);
        assert_eq!(ops.heap_size_addr, hs);
        assert!(ops.heap_size_written, "write to *heap_size_addr failed");
        assert!(ops.mirror_written, "mirror +72 -> +32 did not land");

        // The -1 was written at the scalar's address, not at the
        // pointer slot (libc_param + 16): the pointer slot still holds
        // the pointer value `hs`, intact.
        assert_eq!(
            m.get(lp + LIBC_PARAM_HEAP_SIZE_PTR as u64),
            Some(hs),
            "pointer slot was clobbered -- the old (buggy) write landed there"
        );
        assert_eq!(
            m.get(hs),
            Some((-1_i64) as u64),
            "-1 did not reach the heap-size scalar"
        );
        // Mirror: libc_param + 32 = the value read from libc_param + 72.
        assert_eq!(m.get(lp + LIBC_PARAM_HEAP_NEEDED as u64), Some(1));
        // Reads/writes happened in the elfldr order: ptr @ +56, ptr @
        // +16, write -1, read +72, write +32.
        assert_eq!(
            m.writes_log,
            vec![
                (hs, (-1_i64) as u64),
                (lp + LIBC_PARAM_HEAP_NEEDED as u64, 1),
            ]
        );
    }

    #[test]
    fn concrete_size_reaches_the_heap_size_scalar() {
        let (m, pp, lp, hs) = make_mem_good();
        let (ops, m) = run_size(m, pp, 0x800000); // 8 MiB experiment value
        assert!(ops.heap_size_written);
        assert!(ops.mirror_written);
        assert_eq!(m.get(hs), Some(0x800000));
        assert_eq!(
            m.get(lp + LIBC_PARAM_HEAP_SIZE_PTR as u64),
            Some(hs),
            "pointer slot must stay intact"
        );
        assert_eq!(m.get(lp + LIBC_PARAM_HEAP_NEEDED as u64), Some(1));
    }

    #[test]
    fn zero_proc_param_is_a_clean_noop() {
        let (ops, m) = run(MockMem::new(), 0);
        assert_eq!(ops, BumpOps::default());
        assert!(m.writes_log.is_empty());
    }

    #[test]
    fn zero_libc_param_stops_after_the_first_read() {
        let mut m = MockMem::new();
        let pp = 0x1000;
        m.put(pp + PROC_PARAM_LIBC_PARAM_PTR as u64, 0);
        let (ops, m) = run(m, pp);
        assert_eq!(ops.proc_param, pp);
        assert_eq!(ops.libc_param, 0);
        assert_eq!(ops.heap_size_addr, 0);
        assert!(!ops.heap_size_written);
        assert!(!ops.mirror_written);
        assert!(m.writes_log.is_empty());
    }

    #[test]
    fn zero_heap_size_addr_stops_before_any_write() {
        let mut m = MockMem::new();
        let pp = 0x1000;
        let lp = 0x2000;
        m.put(pp + PROC_PARAM_LIBC_PARAM_PTR as u64, lp);
        m.put(lp + LIBC_PARAM_HEAP_SIZE_PTR as u64, 0);
        let (ops, m) = run(m, pp);
        assert_eq!(ops.libc_param, lp);
        assert_eq!(ops.heap_size_addr, 0);
        assert!(!ops.heap_size_written);
        assert!(!ops.mirror_written);
        assert!(m.writes_log.is_empty());
    }

    #[test]
    fn libc_param_ptr_read_failure_is_a_clean_noop() {
        let (mut m, pp, _lp, _hs) = make_mem_good();
        m.read_fail.push(pp + PROC_PARAM_LIBC_PARAM_PTR as u64);
        let (ops, m) = run(m, pp);
        assert_eq!(ops.proc_param, pp);
        assert_eq!(ops.libc_param, 0);
        assert!(!ops.heap_size_written);
        assert!(m.writes_log.is_empty());
    }

    #[test]
    fn heap_size_addr_read_failure_is_a_clean_noop() {
        let (mut m, pp, lp, _hs) = make_mem_good();
        m.read_fail.push(lp + LIBC_PARAM_HEAP_SIZE_PTR as u64);
        let (ops, m) = run(m, pp);
        assert_eq!(ops.libc_param, lp);
        assert_eq!(ops.heap_size_addr, 0);
        assert!(!ops.heap_size_written);
        assert!(m.writes_log.is_empty());
    }

    #[test]
    fn heap_size_write_failure_still_tries_the_mirror() {
        let (mut m, pp, lp, hs) = make_mem_good();
        m.write_fail.push(hs);
        let (ops, m) = run(m, pp);
        assert_eq!(ops.heap_size_addr, hs);
        assert!(!ops.heap_size_written);
        // Mirror still runs; the loader logs the failed heap-size write.
        assert!(ops.mirror_written);
        assert_eq!(m.writes_log, vec![(lp + LIBC_PARAM_HEAP_NEEDED as u64, 1)]);
    }

    #[test]
    fn mirror_read_failure_leaves_heap_size_written() {
        let (mut m, pp, lp, hs) = make_mem_good();
        m.read_fail.push(lp + LIBC_PARAM_HEAP_NEEDED_SRC as u64);
        let (ops, m) = run(m, pp);
        assert!(ops.heap_size_written);
        assert!(!ops.mirror_written);
        assert_eq!(ops.need_value, 0);
        assert_eq!(m.writes_log, vec![(hs, (-1_i64) as u64)]);
    }
}
