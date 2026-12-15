// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #257.8: the install archive a bundled init carries (`make bundle` -> build/init-bundle.elf;
//! packed by tools/make-bundle.sh; format in docs/records/installer-257.md "257.8"). Compiled
//! only with the `bundle` feature. This module exposes the bytes and the decoder; `unpack.rs`
//! (#257.9) writes the files into the prefix.

/// The compressed archive: one zstd frame, read at compile time from the absolute path in
/// PSEUDOBSD_BUNDLE (only `make bundle` sets it). No build script: a build.rs in init changed the
/// plain init.elf's bytes (its run is a dependency of the binary, so it enters the binary's
/// metadata hash and every v0 symbol name). rustc records both the variable and the file in its
/// dep-info, so cargo rebuilds when either changes.
pub static ARCHIVE: &[u8] = include_bytes!(env!(
    "PSEUDOBSD_BUNDLE",
    "the `bundle` feature needs PSEUDOBSD_BUNDLE, the archive from tools/make-bundle.sh: build it with `make bundle`"
));

/// The embedded archive. `black_box` keeps every byte in the ELF (the linker may otherwise drop
/// what the code does not visibly read).
pub fn archive() -> &'static [u8] {
    std::hint::black_box(ARCHIVE)
}

/// The decompressed archive as a stream (one zstd frame; ruzstd keeps an 8 MiB window, never the
/// whole 33 MB). #257.9's `unpack::unpack` reads it.
pub fn reader() -> Result<impl std::io::Read, String> {
    ruzstd::decoding::StreamingDecoder::new(archive()).map_err(|e| format!("zstd frame header: {e}"))
}
