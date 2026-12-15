// SPDX-License-Identifier: GPL-3.0-or-later
//
//! mmap-backed read of a child ELF (ITEM-057 Decision 3c).
//!
//! `spawn_ps5` used to read the child ELF with `std::fs::read`, which
//! allocates a `Vec<u8>` sized at the full ELF length on the libc heap.
//! On the PS5's SDK libc, a spawned child's observable heap ceiling can
//! stay at the SDK default (3 MiB) even after the loader's
//! `bump_libc_heap` writes `-1` to `*(libc_param+16)` -- see this
//! item's Decisions for the unexplained asymmetry between
//! `psshd -> sh` (3 MiB) and `sh -> heap-probe` (1 GiB).
//!
//! Mapping the ELF with `mmap(PROT_READ, MAP_PRIVATE)` keeps the whole
//! file off the libc heap: the kernel backs the mapping with its own
//! pages, demand-paged from the file. The 3+ MiB coreutils ELF that
//! `sh` must read to spawn `ls` no longer needs `sh`'s libc heap to
//! have been bumped to unlimited.
//!
//! RAII: `MmapElf::open` mmaps the file; `Drop` munmaps. Every exit
//! path from the caller -- early `?`, a `procspawn::spawn` failure, a
//! panic -- releases the mapping. `as_bytes` hands out a `&[u8]` tied
//! to `self`, so the borrow checker refuses any use after drop.
//!
//! The pointer is 8-byte aligned (mmap always page-aligns) and the
//! slice has a non-zero size (`open` refuses a zero-length file); both
//! are the invariants `slice::from_raw_parts` needs.

use std::io;
use std::path::Path;

/// A read-only `mmap`ed ELF file. `Drop` munmaps.
pub struct MmapElf {
    /// Return of `mmap`. Never `MAP_FAILED` and never null once
    /// `open` returns `Ok`.
    ptr: *mut libc::c_void,
    /// Size in bytes, matching the file length at open time.
    len: usize,
}

// `mmap` returns a raw kernel resource shared across threads safely
// as long as we only read from it. `MmapElf` exposes `&[u8]` which is
// `Send + Sync` on its own; the raw pointer inside is never aliased
// mutably. Spawning threads that read the bytes concurrently is
// supported (the loader does not, but library consumers may).
unsafe impl Send for MmapElf {}
unsafe impl Sync for MmapElf {}

impl MmapElf {
    /// Open `path` and map its full length `PROT_READ, MAP_PRIVATE`.
    /// The file descriptor is closed before this returns; the mapping
    /// outlives it (POSIX: `mmap` retains a reference to the vm
    /// object).
    pub fn open(path: &Path) -> io::Result<Self> {
        use std::os::fd::AsRawFd;

        let file = std::fs::File::open(path)?;
        let md = file.metadata()?;
        let len_u64 = md.len();
        if len_u64 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mmap_elf: zero-length ELF",
            ));
        }
        let len = usize::try_from(len_u64).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "mmap_elf: ELF size exceeds usize",
            )
        })?;

        // SAFETY: `fd` is valid for the call; `null_mut()` lets the
        // kernel choose the mapping address; `len` is non-zero;
        // `PROT_READ` matches `File::open`'s O_RDONLY; `MAP_PRIVATE`
        // gives us a copy-on-write mapping independent of other
        // openers.
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        // `file` drops here; its fd closes. The mapping remains valid.
        Ok(MmapElf { ptr, len })
    }

    /// The mapped bytes. The returned slice is tied to `self`; using
    /// it after `self` drops is a compile error.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `ptr` is non-null and non-MAP_FAILED (checked in
        // `open`), is `PROT_READ` for exactly `len` bytes, and is
        // 8-byte aligned (page-aligned by `mmap`). `len` fits usize
        // (checked in `open`). The lifetime binds to `self`.
        unsafe { core::slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }

    /// Length of the mapping in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the mapping is zero bytes long.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for MmapElf {
    fn drop(&mut self) {
        // SAFETY: `ptr` is the exact value `mmap` returned (or we
        // would not have constructed `Self`), and `len` is the value
        // passed to that `mmap`. `munmap` is required by POSIX to
        // tear down the entire mapping at those args.
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
    }
}

/// A read-write anonymous `mmap`ed region of exactly `len` bytes, zero
/// at construction. Used by the loader for the parent-side mirror
/// buffer of the child's ELF image: `base_size` can exceed the libc
/// heap's ceiling (coreutils' `base_size` is ~3.7 MiB; `sh`'s ~6.1
/// MiB), and the mirror must not live on the libc heap for the same
/// reason the ELF-read buffer must not (ITEM-057 3c).
///
/// `Drop` munmaps.
pub struct MmapAnon {
    /// Return of `mmap`. Never `MAP_FAILED` once `new` returns `Ok`.
    ptr: *mut libc::c_void,
    /// Size in bytes.
    len: usize,
}

// Same reasoning as `MmapElf`: the raw kernel resource is safe to
// pass between threads as long as the API we expose does not permit
// aliased mutable access.
unsafe impl Send for MmapAnon {}
unsafe impl Sync for MmapAnon {}

impl MmapAnon {
    /// Reserve `len` bytes of fresh anonymous memory, PROT_READ |
    /// PROT_WRITE, MAP_PRIVATE | MAP_ANON. The memory is zeroed by
    /// the kernel. `len` must be non-zero.
    pub fn new(len: usize) -> io::Result<Self> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mmap_anon: zero length",
            ));
        }
        // SAFETY: `null_mut()` lets the kernel choose; `len` is
        // non-zero; `-1` fd is required for MAP_ANON on BSD-ish
        // kernels and ignored on Linux.
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(MmapAnon { ptr, len })
    }

    /// Mutable slice over the full region. The returned borrow is
    /// tied to `self`.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` is non-null and valid for `len` rw bytes,
        // page-aligned, and not aliased (RAII + `&mut self`).
        unsafe { core::slice::from_raw_parts_mut(self.ptr as *mut u8, self.len) }
    }

    /// Immutable slice over the full region. Tied to `self`.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: as above, for read-only access.
        unsafe { core::slice::from_raw_parts(self.ptr as *const u8, self.len) }
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the mapping is zero bytes long.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for MmapAnon {
    fn drop(&mut self) {
        // SAFETY: `ptr`/`len` match the `mmap` call.
        unsafe {
            libc::munmap(self.ptr, self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Write `bytes` to a fresh temp file under `std::env::temp_dir`
    /// and return its path. The file is left on disk; each test uses
    /// its own filename so parallel runs don't collide.
    fn make_temp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("psshd-mmap-elf-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_file(&p);
        let mut f = std::fs::File::create(&p).expect("create temp file");
        f.write_all(bytes).expect("write temp file");
        p
    }

    #[test]
    fn maps_and_reads_bytes_identically_to_file() {
        let bytes: Vec<u8> = (0..4096u16).map(|i| (i & 0xFF) as u8).collect();
        let p = make_temp("roundtrip", &bytes);

        let m = MmapElf::open(&p).expect("open+mmap");
        assert_eq!(m.len(), bytes.len());
        assert_eq!(m.as_bytes(), bytes.as_slice());

        // Drop releases the mapping; the file is still on disk.
        drop(m);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn rejects_zero_length() {
        let p = make_temp("empty", b"");
        let err = match MmapElf::open(&p) {
            Ok(_) => panic!("zero-length must fail"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn rejects_missing_path() {
        let mut p = std::env::temp_dir();
        p.push(format!("psshd-mmap-elf-does-not-exist-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let err = match MmapElf::open(&p) {
            Ok(_) => panic!("missing path must fail"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn maps_a_multi_megabyte_file() {
        // 4 MiB is above the SDK default libc heap (3 MiB) and above
        // ITEM-057's canonical failing size (3.7 MiB coreutils); the
        // mmap path must not care.
        let bytes: Vec<u8> = (0..4 * 1024 * 1024u32).map(|i| (i & 0xFF) as u8).collect();
        let p = make_temp("4mib", &bytes);

        let m = MmapElf::open(&p).expect("open+mmap");
        assert_eq!(m.len(), bytes.len());
        // Spot-check: first byte, last byte, and a middle byte.
        assert_eq!(m.as_bytes()[0], bytes[0]);
        assert_eq!(m.as_bytes()[bytes.len() - 1], bytes[bytes.len() - 1]);
        assert_eq!(m.as_bytes()[1_000_000], bytes[1_000_000]);
        // Full-slice equality catches a mismatched len at either end.
        assert_eq!(m.as_bytes(), bytes.as_slice());

        drop(m);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn drop_actually_unmaps() {
        // Opening the same file many times in a loop and dropping
        // each handle must not leak virtual address space. On a
        // host with a 47-bit AS (macOS, Linux amd64), 1000 x 4 MiB
        // kept mapped would exhaust rlimit-vm quickly on some
        // configurations; dropping each handle releases the
        // mapping so the loop completes.
        let bytes: Vec<u8> = vec![0xAB; 4 * 1024 * 1024];
        let p = make_temp("drop-unmaps", &bytes);
        for _ in 0..200 {
            let m = MmapElf::open(&p).expect("open+mmap");
            assert_eq!(m.len(), bytes.len());
            // Touch a byte so the kernel actually faults a page in.
            assert_eq!(m.as_bytes()[0], 0xAB);
            drop(m);
        }
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn anon_round_trips_bytes() {
        let mut m = MmapAnon::new(4 * 1024 * 1024).expect("mmap anon 4 MiB");
        assert_eq!(m.len(), 4 * 1024 * 1024);
        // Zero at construction.
        assert!(m.as_bytes().iter().all(|&b| b == 0));
        // Write a pattern, read it back.
        let slice = m.as_mut_bytes();
        for (i, b) in slice.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        for (i, &b) in m.as_bytes().iter().enumerate() {
            if b != (i & 0xFF) as u8 {
                panic!("mismatch at {}", i);
            }
        }
    }

    #[test]
    fn anon_rejects_zero_length() {
        let err = match MmapAnon::new(0) {
            Ok(_) => panic!("zero length must fail"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn anon_drop_releases() {
        // Same shape as `drop_actually_unmaps`: a loop of allocate +
        // drop must not accumulate VM.
        for _ in 0..200 {
            let m = MmapAnon::new(4 * 1024 * 1024).expect("mmap anon");
            // Touch the first and last byte so the kernel faults
            // pages in (MAP_ANON is zero-fill-on-demand).
            assert_eq!(m.as_bytes()[0], 0);
            assert_eq!(m.as_bytes()[4 * 1024 * 1024 - 1], 0);
            drop(m);
        }
    }

    #[test]
    fn file_removal_after_open_is_fine_mapping_stays_valid() {
        // POSIX: an unlinked but still-mmaped file keeps its pages
        // alive until munmap. `spawn_ps5` doesn't rely on this
        // (procspawn::spawn returns before the mapping drops), but
        // the test documents the invariant.
        let bytes: Vec<u8> = (0..1024u16).map(|i| (i & 0xFF) as u8).collect();
        let p = make_temp("unlink-after-open", &bytes);
        let m = MmapElf::open(&p).expect("open+mmap");
        std::fs::remove_file(&p).expect("unlink");
        // Still readable: the mapping holds a reference to the vm
        // object.
        assert_eq!(m.as_bytes(), bytes.as_slice());
        drop(m);
    }
}
