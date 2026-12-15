// SPDX-License-Identifier: MIT OR Apache-2.0
//! big-payload-probe -- ITEM-257 #257.1 (desk side of the payload-size probe).
//!
//! A throwaway payload padded with an incompressible blob (about 40 MiB in the
//! `make build/big-payload-probe.elf` build; see build.rs and the Makefile). On
//! start it hashes the blob it carries and writes one line to klog and stdout:
//!
//! ```text
//! big-payload-probe: blob-bytes=<len> blob-sha256=<hex>
//! ```
//!
//! then `big-payload-probe: done`, and exits 0. The live runner
//! (tools/fork-probe/run-257-1-big-payload.sh, #257.2) compares that line with
//! build/big-payload-probe.expect, written by the same make target from the blob
//! file on the Mac: a match means the whole payload reached the console intact
//! and ran. No file, no socket, no child: klog is the only output that counts.

#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::process::ExitCode;

/// The padding: build.rs copies BIG_PAYLOAD_BLOB (or a 64-byte stand-in) here.
static BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/blob.bin"));

#[cfg(target_vendor = "sie")]
fn klog(line: &str) {
    ps5::klog::log(line);
}

#[cfg(not(target_vendor = "sie"))]
fn klog(_line: &str) {}

#[cfg(target_vendor = "sie")]
fn fw_version_hex() -> String {
    format!("0x{:08x}", ps5::fw_version())
}

#[cfg(not(target_vendor = "sie"))]
fn fw_version_hex() -> String {
    "host-build".to_string()
}

fn say(line: &str) {
    println!("{line}");
    klog(line);
}

/// The result line for `blob` (its length and lowercase-hex sha256).
fn result_line(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    let mut hex = String::with_capacity(64);
    for b in digest.iter() {
        let _ = write!(hex, "{b:02x}");
    }
    format!("big-payload-probe: blob-bytes={} blob-sha256={hex}", blob.len())
}

fn main() -> ExitCode {
    say(&format!(
        "big-payload-probe: start pid={} fw={}",
        std::process::id(),
        fw_version_hex()
    ));
    // black_box: read the blob as it is in memory at run time, never a value the
    // compiler could have folded from the static.
    say(&result_line(std::hint::black_box(BLOB)));
    say("big-payload-probe: done");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::result_line;

    #[test]
    fn result_line_of_empty_input() {
        assert_eq!(
            result_line(b""),
            "big-payload-probe: blob-bytes=0 \
             blob-sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
