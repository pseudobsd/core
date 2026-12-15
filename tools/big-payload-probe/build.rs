// SPDX-License-Identifier: MIT OR Apache-2.0
//
// ITEM-257 #257.1: put the blob src/main.rs embeds at $OUT_DIR/blob.bin.
//
// With BIG_PAYLOAD_BLOB set (only `make build/big-payload-probe.elf` sets it, to the
// ~40 MiB file the Makefile generated), that file is copied; without it a 64-byte
// stand-in is written, so the default workspace build and clippy never carry 40 MiB.

use std::env;
use std::fs;
use std::path::PathBuf;

const STAND_IN: &[u8; 64] = b"big-payload-probe stand-in blob: built without BIG_PAYLOAD_BLOB.";

fn main() {
    println!("cargo:rerun-if-env-changed=BIG_PAYLOAD_BLOB");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo")).join("blob.bin");
    match env::var_os("BIG_PAYLOAD_BLOB") {
        Some(src) => {
            let src = PathBuf::from(src);
            println!("cargo:rerun-if-changed={}", src.display());
            if let Err(e) = fs::copy(&src, &out) {
                panic!("BIG_PAYLOAD_BLOB={}: cannot copy it to {}: {e}", src.display(), out.display());
            }
        }
        None => {
            if let Err(e) = fs::write(&out, STAND_IN) {
                panic!("cannot write {}: {e}", out.display());
            }
        }
    }
}
