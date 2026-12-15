// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! A fake block of kernel memory, host tests only (118.1). Backs
//! `KernelRw` over an in-memory buffer at a fixed base address, so the
//! next rows (118.2-118.6) can exercise their own kernel-side accessors
//! on the host, without a console and before 118.7's real primitive
//! exists. Never built into psshd itself -- `#[cfg(test)]` in the parent
//! module.

use super::{KernelRw, KernelRwError};
use std::cell::RefCell;

/// A single contiguous fake "kernel" region. Addresses in
/// `[base, base + len)` read and write `mem`; every other address, or a
/// read/write that would run past `base + len`, is a `KernelRwError`
/// ("unmapped").
pub struct FakeKernelMem {
    base: u64,
    mem: RefCell<Vec<u8>>,
}

impl FakeKernelMem {
    /// A fresh fake region of `len` zeroed bytes starting at `base`.
    pub fn new(base: u64, len: usize) -> Self {
        Self {
            base,
            mem: RefCell::new(vec![0u8; len]),
        }
    }

    /// The buffer offset range `[kaddr, kaddr + len)` maps to, or
    /// `KernelRwError` if any byte of it falls outside `[base, base +
    /// mem.len())`.
    fn range(&self, kaddr: u64, len: usize) -> Result<(usize, usize), KernelRwError> {
        let start = kaddr.checked_sub(self.base).ok_or(KernelRwError)?;
        let start: usize = start.try_into().map_err(|_| KernelRwError)?;
        let end = start.checked_add(len).ok_or(KernelRwError)?;
        if end > self.mem.borrow().len() {
            return Err(KernelRwError);
        }
        Ok((start, end))
    }
}

impl KernelRw for FakeKernelMem {
    fn read(&self, kaddr: u64, buf: &mut [u8]) -> Result<(), KernelRwError> {
        let (start, end) = self.range(kaddr, buf.len())?;
        buf.copy_from_slice(&self.mem.borrow()[start..end]);
        Ok(())
    }

    fn write(&self, kaddr: u64, buf: &[u8]) -> Result<(), KernelRwError> {
        let (start, end) = self.range(kaddr, buf.len())?;
        self.mem.borrow_mut()[start..end].copy_from_slice(buf);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_then_read_round_trips() {
        let k = FakeKernelMem::new(0x1000, 16);
        k.write(0x1004, &[1, 2, 3, 4]).unwrap();
        let mut buf = [0u8; 4];
        k.read(0x1004, &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
    }

    #[test]
    fn unmapped_address_is_an_error() {
        let k = FakeKernelMem::new(0x1000, 16);
        let mut buf = [0u8; 4];
        assert_eq!(k.read(0x2000, &mut buf), Err(KernelRwError));
        assert_eq!(k.write(0x2000, &buf), Err(KernelRwError));
    }

    #[test]
    fn read_before_base_is_an_error() {
        let k = FakeKernelMem::new(0x1000, 16);
        let mut buf = [0u8; 4];
        assert_eq!(k.read(0x100, &mut buf), Err(KernelRwError));
    }

    #[test]
    fn a_run_past_the_end_is_rejected_even_though_it_starts_in_range() {
        let k = FakeKernelMem::new(0x1000, 16);
        let buf = [0u8; 8];
        assert_eq!(k.write(0x1010, &buf), Err(KernelRwError));
    }

    #[test]
    fn whole_region_round_trips() {
        let k = FakeKernelMem::new(0x2000, 8);
        let pattern = [0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04];
        k.write(0x2000, &pattern).unwrap();
        let mut buf = [0u8; 8];
        k.read(0x2000, &mut buf).unwrap();
        assert_eq!(buf, pattern);
    }
}
