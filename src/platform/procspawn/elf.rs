// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Minimal ELF64 reader for the loader (`docs/spawn-mechanism.md` sections
//! 7.1 and 7.2). This module is deliberately pure: no syscalls, no OS
//! interaction, just slice-index math. Everything here is exercised by the
//! `host-tests/` crate.
//!
//! The reader accepts only what the spec requires:
//!
//! - ELF64 little-endian, class 2, data 1, machine x86_64.
//! - A payload type of either `ET_DYN` (PIE, the common case for payloads
//!   built from the SDK template) or `ET_EXEC` (position-dependent).
//! - `PT_LOAD` program headers.
//! - `SHT_RELA` relocation sections carrying only `R_X86_64_RELATIVE`
//!   entries. Spec section 7.2: "Ignore other relocation types -- a
//!   payload that needs them is out of scope for this primitive".
//!
//! The reader never allocates: it hands iterators over the caller's slice.

use core::convert::TryInto;

/// `e_ident[EI_MAG0..=EI_MAG3]`: the four magic bytes `\x7fELF`.
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `e_ident[EI_CLASS] = 2`: ELF64.
pub const ELFCLASS64: u8 = 2;
/// `e_ident[EI_DATA] = 1`: little-endian.
pub const ELFDATA2LSB: u8 = 1;
/// `e_machine = 62`: `EM_X86_64`.
pub const EM_X86_64: u16 = 62;

/// `e_type = 2`: `ET_EXEC` (non-PIE).
pub const ET_EXEC: u16 = 2;
/// `e_type = 3`: `ET_DYN` (PIE or shared object).
pub const ET_DYN: u16 = 3;

/// `p_type = 1`: `PT_LOAD`.
pub const PT_LOAD: u32 = 1;

/// `sh_type = 4`: `SHT_RELA`.
pub const SHT_RELA: u32 = 4;

/// `PF_X`: segment is executable.
pub const PF_X: u32 = 0x1;
/// `PF_W`: segment is writable.
pub const PF_W: u32 = 0x2;
/// `PF_R`: segment is readable.
pub const PF_R: u32 = 0x4;

/// `R_X86_64_RELATIVE` relocation type (the low 32 bits of `r_info`). Spec
/// section 7.2: this is the one type the loader handles; everything else
/// is rejected.
pub const R_X86_64_RELATIVE: u32 = 8;

/// What went wrong while reading the ELF. Every variant is a parse-time
/// failure: no syscall, no OS state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    /// The slice is smaller than the ELF64 header.
    Truncated,
    /// `e_ident[EI_MAG0..=EI_MAG3]` is not `\x7fELF`.
    BadMagic,
    /// `e_ident[EI_CLASS]` is not `ELFCLASS64`.
    BadClass,
    /// `e_ident[EI_DATA]` is not `ELFDATA2LSB`.
    BadEndianness,
    /// `e_machine` is not `EM_X86_64`.
    BadMachine,
    /// `e_type` is not `ET_DYN` or `ET_EXEC`.
    UnsupportedType,
    /// A program/section header's size field does not match the ELF64
    /// layout this reader expects (56 / 64 bytes).
    BadHeaderSize,
    /// A program/section header table runs off the end of the slice.
    TableOutOfBounds,
    /// A `PT_LOAD` segment's `p_offset .. p_offset + p_filesz` runs off the
    /// end of the slice.
    SegmentOutOfBounds,
    /// A `SHT_RELA` section's bytes run off the end of the slice, or its
    /// `sh_entsize` is not 24 (the size of `Elf64_Rela`).
    RelaOutOfBounds,
    /// No `PT_LOAD` segment is present.
    NoLoadableSegments,
    /// A `SHT_RELA` entry carried a relocation type the loader does not
    /// implement. Spec section 7.2 names `R_X86_64_RELATIVE` as the only
    /// supported type; anything else is a hard reject.
    UnsupportedReloc(u32),
}

/// A parsed ELF64 header (first 64 bytes of the file). This reader only
/// looks at the fields it needs; the rest stays in the backing slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfHeader {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
}

/// One `PT_LOAD` program header.
#[derive(Debug, Clone, Copy)]
pub struct LoadSeg {
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

/// One `SHT_RELA` section header.
#[derive(Debug, Clone, Copy)]
pub struct RelaSection {
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_entsize: u64,
}

/// One `Elf64_Rela` entry.
#[derive(Debug, Clone, Copy)]
pub struct Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

impl Rela {
    /// Relocation type is the low 32 bits of `r_info`.
    pub fn r_type(&self) -> u32 {
        (self.r_info & 0xffff_ffff) as u32
    }
}

/// Everything the loader needs after a single parse pass: the header, the
/// extent covered by `PT_LOAD` segments, and the two tables' locations.
#[derive(Debug)]
pub struct ElfImage<'a> {
    pub bytes: &'a [u8],
    pub header: ElfHeader,
    /// Smallest `trunc_page(p_vaddr)` across all `PT_LOAD` headers.
    pub load_min: u64,
    /// Largest `round_up_page(p_vaddr + p_memsz)` across all `PT_LOAD`
    /// headers.
    pub load_max: u64,
}

/// Read a little-endian word from `slice[off..off+N]`, returning
/// `ElfError::Truncated` if that range runs off the end.
fn read_u16(slice: &[u8], off: usize) -> Result<u16, ElfError> {
    slice
        .get(off..off + 2)
        .ok_or(ElfError::Truncated)
        .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
}
fn read_u32(slice: &[u8], off: usize) -> Result<u32, ElfError> {
    slice
        .get(off..off + 4)
        .ok_or(ElfError::Truncated)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}
fn read_u64(slice: &[u8], off: usize) -> Result<u64, ElfError> {
    slice
        .get(off..off + 8)
        .ok_or(ElfError::Truncated)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}
fn read_i64(slice: &[u8], off: usize) -> Result<i64, ElfError> {
    read_u64(slice, off).map(|v| v as i64)
}

/// Parse and sanity-check an ELF64 header.
pub fn parse_header(bytes: &[u8]) -> Result<ElfHeader, ElfError> {
    if bytes.len() < 64 {
        return Err(ElfError::Truncated);
    }
    if bytes[0..4] != ELF_MAGIC {
        return Err(ElfError::BadMagic);
    }
    if bytes[4] != ELFCLASS64 {
        return Err(ElfError::BadClass);
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(ElfError::BadEndianness);
    }
    let e_type = read_u16(bytes, 16)?;
    let e_machine = read_u16(bytes, 18)?;
    if e_machine != EM_X86_64 {
        return Err(ElfError::BadMachine);
    }
    if e_type != ET_DYN && e_type != ET_EXEC {
        return Err(ElfError::UnsupportedType);
    }
    let e_entry = read_u64(bytes, 24)?;
    let e_phoff = read_u64(bytes, 32)?;
    let e_shoff = read_u64(bytes, 40)?;
    let e_phentsize = read_u16(bytes, 54)?;
    let e_phnum = read_u16(bytes, 56)?;
    let e_shentsize = read_u16(bytes, 58)?;
    let e_shnum = read_u16(bytes, 60)?;
    // ELF64 program header is 56 bytes; section header is 64 bytes.
    if e_phentsize != 56 || (e_shentsize != 64 && e_shnum != 0) {
        return Err(ElfError::BadHeaderSize);
    }
    Ok(ElfHeader {
        e_type,
        e_machine,
        e_entry,
        e_phoff,
        e_shoff,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
    })
}

/// Return the program headers of type `PT_LOAD`, each as a `LoadSeg`. The
/// slice must cover the whole file.
pub fn load_segments<'a>(
    bytes: &'a [u8],
    h: &ElfHeader,
) -> Result<LoadSegIter<'a>, ElfError> {
    let ph_end = (h.e_phoff as usize)
        .checked_add((h.e_phnum as usize).checked_mul(h.e_phentsize as usize).ok_or(ElfError::TableOutOfBounds)?)
        .ok_or(ElfError::TableOutOfBounds)?;
    if ph_end > bytes.len() {
        return Err(ElfError::TableOutOfBounds);
    }
    Ok(LoadSegIter {
        bytes,
        phoff: h.e_phoff as usize,
        phentsize: h.e_phentsize as usize,
        remaining: h.e_phnum as usize,
    })
}

/// Iterator over the ELF's `PT_LOAD` program headers (skips others).
pub struct LoadSegIter<'a> {
    bytes: &'a [u8],
    phoff: usize,
    phentsize: usize,
    remaining: usize,
}

impl Iterator for LoadSegIter<'_> {
    type Item = Result<LoadSeg, ElfError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining > 0 {
            let off = self.phoff;
            self.phoff += self.phentsize;
            self.remaining -= 1;
            // ELF64 program header layout:
            //   0  u32  p_type
            //   4  u32  p_flags
            //   8  u64  p_offset
            //  16  u64  p_vaddr
            //  24  u64  p_paddr
            //  32  u64  p_filesz
            //  40  u64  p_memsz
            //  48  u64  p_align
            let p_type = match read_u32(self.bytes, off) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            if p_type != PT_LOAD {
                continue;
            }
            let p_flags = read_u32(self.bytes, off + 4);
            let p_offset = read_u64(self.bytes, off + 8);
            let p_vaddr = read_u64(self.bytes, off + 16);
            let p_filesz = read_u64(self.bytes, off + 32);
            let p_memsz = read_u64(self.bytes, off + 40);
            let p_align = read_u64(self.bytes, off + 48);
            return Some(match (p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align) {
                (Ok(fl), Ok(of), Ok(va), Ok(fs), Ok(ms), Ok(al)) => Ok(LoadSeg {
                    p_flags: fl,
                    p_offset: of,
                    p_vaddr: va,
                    p_filesz: fs,
                    p_memsz: ms,
                    p_align: al,
                }),
                (Err(e), ..) | (_, Err(e), ..) | (_, _, Err(e), ..)
                | (_, _, _, Err(e), ..) | (_, _, _, _, Err(e), _)
                | (_, _, _, _, _, Err(e)) => Err(e),
            });
        }
        None
    }
}

/// Translate a `PT_LOAD`'s `p_flags` into the FreeBSD `PROT_*` bits the
/// child's `mprotect` wants.
pub fn prot_from_pflags(p_flags: u32) -> i32 {
    let mut prot = 0i32;
    if p_flags & PF_R != 0 {
        prot |= 0x01; // PROT_READ
    }
    if p_flags & PF_W != 0 {
        prot |= 0x02; // PROT_WRITE
    }
    if p_flags & PF_X != 0 {
        prot |= 0x04; // PROT_EXEC
    }
    prot
}

/// Compute the `[load_min, load_max)` byte range the loader needs to map
/// in the child, measured from file base. Spec section 7.1:
/// `base_size = round_up_page(max(p_vaddr + p_memsz)) - trunc_page(min p_vaddr)`.
pub fn image_extent(
    bytes: &[u8],
    h: &ElfHeader,
    page_size: usize,
) -> Result<(u64, u64), ElfError> {
    let mut have_any = false;
    let mut min: u64 = u64::MAX;
    let mut max: u64 = 0;
    for seg in load_segments(bytes, h)? {
        let seg = seg?;
        if seg.p_memsz == 0 {
            continue;
        }
        have_any = true;
        let hi = seg
            .p_vaddr
            .checked_add(seg.p_memsz)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if seg.p_vaddr < min {
            min = seg.p_vaddr;
        }
        if hi > max {
            max = hi;
        }
    }
    if !have_any {
        return Err(ElfError::NoLoadableSegments);
    }
    let ps = page_size as u64;
    let min_page = min & !(ps - 1);
    let max_page = (max + ps - 1) & !(ps - 1);
    Ok((min_page, max_page))
}

/// Iterate `SHT_RELA` sections. Returned in header order.
pub fn rela_sections<'a>(
    bytes: &'a [u8],
    h: &ElfHeader,
) -> Result<RelaSectionIter<'a>, ElfError> {
    if h.e_shnum == 0 {
        return Ok(RelaSectionIter {
            bytes,
            shoff: 0,
            shentsize: 0,
            remaining: 0,
        });
    }
    let sh_end = (h.e_shoff as usize)
        .checked_add((h.e_shnum as usize).checked_mul(h.e_shentsize as usize).ok_or(ElfError::TableOutOfBounds)?)
        .ok_or(ElfError::TableOutOfBounds)?;
    if sh_end > bytes.len() {
        return Err(ElfError::TableOutOfBounds);
    }
    Ok(RelaSectionIter {
        bytes,
        shoff: h.e_shoff as usize,
        shentsize: h.e_shentsize as usize,
        remaining: h.e_shnum as usize,
    })
}

pub struct RelaSectionIter<'a> {
    bytes: &'a [u8],
    shoff: usize,
    shentsize: usize,
    remaining: usize,
}

impl Iterator for RelaSectionIter<'_> {
    type Item = Result<RelaSection, ElfError>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining > 0 {
            let off = self.shoff;
            self.shoff += self.shentsize;
            self.remaining -= 1;
            // ELF64 section header layout:
            //   0  u32  sh_name
            //   4  u32  sh_type
            //   8  u64  sh_flags
            //  16  u64  sh_addr
            //  24  u64  sh_offset
            //  32  u64  sh_size
            //  40  u32  sh_link
            //  44  u32  sh_info
            //  48  u64  sh_addralign
            //  56  u64  sh_entsize
            let sh_type = match read_u32(self.bytes, off + 4) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            if sh_type != SHT_RELA {
                continue;
            }
            let sh_offset = read_u64(self.bytes, off + 24);
            let sh_size = read_u64(self.bytes, off + 32);
            let sh_entsize = read_u64(self.bytes, off + 56);
            return Some(match (sh_offset, sh_size, sh_entsize) {
                (Ok(o), Ok(s), Ok(es)) => {
                    if es != 24 {
                        return Some(Err(ElfError::RelaOutOfBounds));
                    }
                    let end = (o as usize).checked_add(s as usize);
                    match end {
                        Some(e) if e <= self.bytes.len() => Ok(RelaSection {
                            sh_offset: o,
                            sh_size: s,
                            sh_entsize: es,
                        }),
                        _ => Err(ElfError::RelaOutOfBounds),
                    }
                }
                (Err(e), ..) | (_, Err(e), _) | (_, _, Err(e)) => Err(e),
            });
        }
        None
    }
}

/// Decode one `Elf64_Rela` at `bytes[off..off+24]`.
pub fn read_rela(bytes: &[u8], off: usize) -> Result<Rela, ElfError> {
    let r_offset = read_u64(bytes, off)?;
    let r_info = read_u64(bytes, off + 8)?;
    let r_addend = read_i64(bytes, off + 16)?;
    Ok(Rela {
        r_offset,
        r_info,
        r_addend,
    })
}

/// Apply the copy-and-relocate pass from spec section 7.2 to a parent-side
/// mirror buffer sized `base_size` bytes, starting at virtual address
/// `load_min`.
///
/// For each `PT_LOAD`: `p_filesz` bytes from `bytes[p_offset..]` are
/// copied to `mirror[(p_vaddr - load_min)..]`. For each `SHT_RELA`
/// entry whose relocation type is `R_X86_64_RELATIVE`: the 64-bit value
/// `base_addr + r_addend` is written to `mirror[(r_offset - load_min)..]`.
/// Any other relocation type is silently SKIPPED, per spec section 7.2
/// ("Ignore other relocation types -- a payload that needs them is out
/// of scope for this primitive"); live acceptance payloads built by
/// prospero-clang often carry `R_X86_64_GLOB_DAT` (type 6) for
/// `__stack_chk_guard` and similar runtime hooks. Treating a non-
/// RELATIVE type as an error would reject every such payload before
/// its mirror is even written.
pub fn apply_image(
    bytes: &[u8],
    h: &ElfHeader,
    load_min: u64,
    mirror: &mut [u8],
    base_addr: u64,
) -> Result<(), ElfError> {
    // PT_LOAD copies.
    for seg in load_segments(bytes, h)? {
        let seg = seg?;
        if seg.p_filesz == 0 {
            continue;
        }
        let src = seg
            .p_offset
            .checked_add(seg.p_filesz)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if (src as usize) > bytes.len() {
            return Err(ElfError::SegmentOutOfBounds);
        }
        let dst_start = (seg
            .p_vaddr
            .checked_sub(load_min)
            .ok_or(ElfError::SegmentOutOfBounds)?) as usize;
        let dst_end = dst_start
            .checked_add(seg.p_filesz as usize)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if dst_end > mirror.len() {
            return Err(ElfError::SegmentOutOfBounds);
        }
        mirror[dst_start..dst_end].copy_from_slice(
            &bytes[seg.p_offset as usize..(seg.p_offset + seg.p_filesz) as usize],
        );
    }
    // SHT_RELA: write base_addr + r_addend at r_offset.
    for sec in rela_sections(bytes, h)? {
        let sec = sec?;
        let mut cur = sec.sh_offset as usize;
        let end = cur + sec.sh_size as usize;
        while cur < end {
            let rel = read_rela(bytes, cur)?;
            cur += sec.sh_entsize as usize;
            let t = rel.r_type();
            if t != R_X86_64_RELATIVE {
                // Spec section 7.2: non-RELATIVE types are skipped, not
                // treated as errors. Real payloads carry GLOB_DAT (6),
                // JUMP_SLOT (7), etc. that the SDK's rtld handles via
                // the needed-and-relocate pass we injected earlier
                // (syscall 599) -- the loader does not re-apply those
                // itself.
                continue;
            }
            let dst_start = (rel
                .r_offset
                .checked_sub(load_min)
                .ok_or(ElfError::SegmentOutOfBounds)?) as usize;
            let dst_end = dst_start
                .checked_add(8)
                .ok_or(ElfError::SegmentOutOfBounds)?;
            if dst_end > mirror.len() {
                return Err(ElfError::SegmentOutOfBounds);
            }
            let v = base_addr.wrapping_add(rel.r_addend as u64);
            mirror[dst_start..dst_end].copy_from_slice(&v.to_le_bytes());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal ET_DYN ELF64 header: magic + fields the parser reads.
    fn fake_header(e_type: u16, e_phnum: u16, e_phoff: u64) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[0..4].copy_from_slice(&ELF_MAGIC);
        b[4] = ELFCLASS64;
        b[5] = ELFDATA2LSB;
        b[16..18].copy_from_slice(&e_type.to_le_bytes());
        b[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        b[32..40].copy_from_slice(&e_phoff.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&e_phnum.to_le_bytes());
        b[58..60].copy_from_slice(&64u16.to_le_bytes());
        b
    }

    fn write_phdr(
        out: &mut Vec<u8>,
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
    ) {
        out.extend_from_slice(&p_type.to_le_bytes());
        out.extend_from_slice(&p_flags.to_le_bytes());
        out.extend_from_slice(&p_offset.to_le_bytes());
        out.extend_from_slice(&p_vaddr.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // p_paddr
        out.extend_from_slice(&p_filesz.to_le_bytes());
        out.extend_from_slice(&p_memsz.to_le_bytes());
        out.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
    }

    #[test]
    fn rejects_short_slice() {
        assert_eq!(parse_header(&[]), Err(ElfError::Truncated));
        assert_eq!(parse_header(&[0; 63]), Err(ElfError::Truncated));
    }

    #[test]
    fn rejects_bad_magic() {
        let mut b = fake_header(ET_DYN, 0, 64);
        b[0] = 0;
        assert_eq!(parse_header(&b), Err(ElfError::BadMagic));
    }

    #[test]
    fn rejects_non_64bit_or_big_endian_or_wrong_machine() {
        let mut b = fake_header(ET_DYN, 0, 64);
        b[4] = 1; // ELFCLASS32
        assert_eq!(parse_header(&b), Err(ElfError::BadClass));
        let mut b = fake_header(ET_DYN, 0, 64);
        b[5] = 2; // ELFDATA2MSB
        assert_eq!(parse_header(&b), Err(ElfError::BadEndianness));
        let mut b = fake_header(ET_DYN, 0, 64);
        b[18..20].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_header(&b), Err(ElfError::BadMachine));
    }

    #[test]
    fn rejects_unsupported_elf_type() {
        let b = fake_header(42, 0, 64);
        assert_eq!(parse_header(&b), Err(ElfError::UnsupportedType));
    }

    #[test]
    fn accepts_et_dyn_and_et_exec() {
        let dyn_h = parse_header(&fake_header(ET_DYN, 0, 64)).unwrap();
        assert_eq!(dyn_h.e_type, ET_DYN);
        let exec_h = parse_header(&fake_header(ET_EXEC, 0, 64)).unwrap();
        assert_eq!(exec_h.e_type, ET_EXEC);
    }

    #[test]
    fn iterates_only_pt_load_segments() {
        let mut file = fake_header(ET_DYN, 3, 64).to_vec();
        // Pad to 64.
        file.resize(64, 0);
        write_phdr(&mut file, PT_LOAD, PF_R | PF_X, 0, 0, 0x100, 0x100);
        write_phdr(&mut file, 42, 0, 0, 0, 0, 0); // not PT_LOAD
        write_phdr(&mut file, PT_LOAD, PF_R | PF_W, 0x100, 0x200, 0x100, 0x200);
        // Add room for the segments themselves so bounds checks don't fail.
        file.resize(0x400, 0);
        let h = parse_header(&file).unwrap();
        let mut count = 0;
        for seg in load_segments(&file, &h).unwrap() {
            let seg = seg.unwrap();
            assert!(seg.p_flags & PF_R != 0);
            count += 1;
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn image_extent_spans_all_load_segments() {
        let mut file = fake_header(ET_DYN, 2, 64).to_vec();
        file.resize(64, 0);
        write_phdr(&mut file, PT_LOAD, PF_R, 0, 0x1000, 0x100, 0x100);
        write_phdr(&mut file, PT_LOAD, PF_R | PF_W, 0x100, 0x5000, 0x100, 0x200);
        file.resize(0x6000, 0);
        let h = parse_header(&file).unwrap();
        let (lo, hi) = image_extent(&file, &h, 0x4000).unwrap();
        // min = 0x1000 -> trunc to page 0x4000 = 0; max = 0x5200 -> round to 0x8000.
        assert_eq!(lo, 0);
        assert_eq!(hi, 0x8000);
    }

    #[test]
    fn prot_bits_match_pflags() {
        assert_eq!(prot_from_pflags(PF_R), 0x01);
        assert_eq!(prot_from_pflags(PF_R | PF_W), 0x03);
        assert_eq!(prot_from_pflags(PF_R | PF_X), 0x05);
        assert_eq!(prot_from_pflags(PF_R | PF_W | PF_X), 0x07);
        assert_eq!(prot_from_pflags(0), 0);
    }

    /// Build a tiny ET_DYN with one PT_LOAD of `p_filesz=8` at vaddr 0
    /// and one SHT_RELA section with a single relocation entry
    /// `r_offset=0`, `r_info=r_info`, `r_addend=0x1000`. The section
    /// header table is placed after the rela entry, and `e_shoff` is
    /// backpatched to its real offset.
    fn tiny_dyn_with_one_rela(r_info: u64) -> Vec<u8> {
        let mut file = fake_header(ET_DYN, 1, 64).to_vec();
        file[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum
        file.resize(64, 0);
        write_phdr(&mut file, PT_LOAD, PF_R | PF_W, 64 + 56, 0, 8, 8);
        file.extend_from_slice(&[0x11; 8]);
        let rela_off = file.len();
        file.extend_from_slice(&0u64.to_le_bytes()); // r_offset
        file.extend_from_slice(&r_info.to_le_bytes()); // r_info
        file.extend_from_slice(&0x1000i64.to_le_bytes()); // r_addend

        // Patch e_shoff now that we know where the section header goes.
        let shoff = file.len() as u64;
        file[40..48].copy_from_slice(&shoff.to_le_bytes());

        // section header (ELF64 is 64 bytes)
        file.extend_from_slice(&0u32.to_le_bytes()); // sh_name
        file.extend_from_slice(&SHT_RELA.to_le_bytes()); // sh_type
        file.extend_from_slice(&0u64.to_le_bytes()); // sh_flags
        file.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
        file.extend_from_slice(&(rela_off as u64).to_le_bytes()); // sh_offset
        file.extend_from_slice(&24u64.to_le_bytes()); // sh_size
        file.extend_from_slice(&0u32.to_le_bytes()); // sh_link
        file.extend_from_slice(&0u32.to_le_bytes()); // sh_info
        file.extend_from_slice(&1u64.to_le_bytes()); // sh_addralign
        file.extend_from_slice(&24u64.to_le_bytes()); // sh_entsize
        file
    }

    #[test]
    fn apply_image_copies_filesz_bytes_and_applies_relative_relocs() {
        let file = tiny_dyn_with_one_rela(R_X86_64_RELATIVE as u64);
        let h = parse_header(&file).unwrap();
        let mut mirror = vec![0u8; 0x4000];
        apply_image(&file, &h, 0, &mut mirror, 0x2000_0000).unwrap();
        // The relocation wrote `base_addr + r_addend = 0x2000_1000` at
        // mirror offset 0, overwriting the earlier PT_LOAD copy.
        let v = u64::from_le_bytes(mirror[0..8].try_into().unwrap());
        assert_eq!(v, 0x2000_1000);
    }

    #[test]
    fn apply_image_skips_unsupported_relocation_type() {
        // Spec section 7.2: non-RELATIVE reloc types are silently
        // skipped (the SDK's rtld handles them via the earlier
        // needed-and-relocate pass). apply_image must not fail just
        // because a .rela section carries a GLOB_DAT / JUMP_SLOT /
        // R_X86_64_64 entry.
        let file = tiny_dyn_with_one_rela(1); // R_X86_64_64
        let h = parse_header(&file).unwrap();
        let mut mirror = vec![0u8; 0x4000];
        assert_eq!(apply_image(&file, &h, 0, &mut mirror, 0), Ok(()));
    }

    #[test]
    fn r_type_isolates_low_32_bits_of_r_info() {
        let rel = Rela {
            r_offset: 0,
            r_info: (12345u64 << 32) | (R_X86_64_RELATIVE as u64),
            r_addend: 0,
        };
        assert_eq!(rel.r_type(), R_X86_64_RELATIVE);
    }
}
