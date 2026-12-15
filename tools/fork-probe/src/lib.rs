// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Shared code for the forkd-probe server and forkd-client: the wire
//! framing (argv + three fds by SCM_RIGHTS over an AF_UNIX stream
//! socket), the status-byte convention, and the result-file paths.
//!
//! Portable: it names only the `libc` crate, so the host build
//! (`cargo check -p fork-probe --target <host>`) type-checks it, and the
//! real protocol in 64.6 reuses the same SCM_RIGHTS shape.

pub mod proto;
