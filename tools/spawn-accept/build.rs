// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Build the four child payloads (`hello.elf`, `exit7.elf`, `crash.elf`,
//! `clean_exit.elf`) with the PS5 payload SDK's `prospero-clang`, writing
//! them to `$OUT_DIR`. The driver then `include_bytes!`es them from
//! `$OUT_DIR`.
//!
//! On a non-PS5 target (host `cargo check`), write empty stub bytes so
//! the `include_bytes!` sites compile; the driver's spawn routine is
//! already gated behind `target_vendor = "sie"` and is a no-op on host.
//!
//! All four payload sources live under `tools/spawn-accept/`.
//! `hello.c` is the matrix (e) test payload named in spec section 11;
//! it contains no loader code.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const PAYLOADS: &[(&str, &str)] = &[
    ("exit7.elf", "exit7.c"),
    // ITEM-034 34.4c: self-timing twin of exit7.c (same `_exit(7)` status),
    // used only by the target-startup-cost probe, not case (d)'s own loop.
    ("exit7_timed.elf", "exit7_timed.c"),
    ("crash.elf", "crash.c"),
    ("clean_exit.elf", "clean_exit.c"),
    ("hello.elf", "hello.c"),
    // Sentinel-less payloads for case (g) (ITEM-023 sub-item 23.1):
    // each exits (or crashes) without writing any sentinel byte so
    // the matrix can measure the raw wait4 shape for a real program.
    ("clean_nosentinel.elf", "clean_nosentinel.c"),
    ("exit7_nosentinel.elf", "exit7_nosentinel.c"),
    ("crash_nosentinel.elf", "crash_nosentinel.c"),
    ("sleep_nosentinel.elf", "sleep_nosentinel.c"),
    // ITEM-048 #48.3: extra-descriptor probe payload (case k, run live by
    // #48.4). Writes a marker to the fd given in argv[1] plus
    // clean_exit.c's stderr sentinel; see fdwrite.c's own doc comment.
    ("fdwrite.elf", "fdwrite.c"),
];

// ITEM-034 34.5 (orchestrator relay 19:09 PST): `prospero-clang` is a
// wrapper script (`$PS5_PAYLOAD_SDK/bin/prospero-clang`) that hardcodes
// `LIBS_DEPS="-lSceLibcInternal -lSceNet"` for EVERY C payload it links,
// unconditionally -- found by inspecting the wrapper's source directly, not
// inferred. `exit7_timed.elf` (every payload above, in fact) therefore
// links `libSceNet.sprx` even though none of them touch the network; a
// slow `libSceNet.sprx` module load/init at process startup (a known PS5
// homebrew cost) is a concrete, checkable candidate for the "fixed ~226ms
// window" the forest-check flagged, distinct from genuine rtld/libc-init
// work. Same source as `exit7_timed.c`, same self-timing protocol
// (`target_startup_cost_one`), linked WITHOUT `libSceNet.sprx` via the
// wrapper's own `-nodefaultlibs` escape hatch (confirmed live on the Mac:
// `prospero-clang -nodefaultlibs -lc -lSceLibcInternal -lkernel_web -o ...`
// links clean, `llvm-readelf -d` shows only `libSceLibcInternal.sprx` +
// `libkernel_web.sprx` as NEEDED). This is still loader-spawned, so it is
// NOT the missing cross-mechanism (forked/static-no-pie) reference the
// 18:06/19:09 forest-checks also named -- see docs/records/
// loader-performance-34.md's "34.5" subsection for why this one was built first
// (concrete mechanism in hand, buildable within the time box; a fork-based
// or non-PIE static reference stays open for a later row if this one does
// not settle it).
const NONET_PAYLOADS: &[(&str, &str)] = &[("exit7_timed_nonet.elf", "exit7_timed.c")];

fn main() {
    let out_dir: PathBuf = env::var_os("OUT_DIR")
        .expect("OUT_DIR unset")
        .into();

    for (_, src) in PAYLOADS {
        println!("cargo:rerun-if-changed={}", src);
    }
    println!("cargo:rerun-if-env-changed=PS5_PAYLOAD_SDK");

    let target = env::var("TARGET").unwrap_or_default();
    let is_ps5 = target.contains("sie-ps5");

    if !is_ps5 {
        // Host build: write empty stub files; the spawn body is cfg-gated
        // off so the bytes are never read at runtime.
        for (out, _) in PAYLOADS.iter().chain(NONET_PAYLOADS) {
            let p = out_dir.join(out);
            std::fs::write(&p, []).expect("write stub payload");
        }
        return;
    }

    let sdk = env::var("PS5_PAYLOAD_SDK")
        .expect("PS5_PAYLOAD_SDK must be set for the PS5 target build");
    let clang = Path::new(&sdk).join("bin").join("prospero-clang");

    for (out, src) in PAYLOADS {
        let out_path = out_dir.join(out);
        let status = Command::new(&clang)
            // Deterministic link: drop the random .note.gnu.build-id so two
            // clean builds produce byte-identical payload ELFs (ITEM-039.4).
            .args(["-Wall", "-Werror", "-Wl,--build-id=none", "-o"])
            .arg(&out_path)
            .arg(src)
            .status()
            .unwrap_or_else(|e| panic!("prospero-clang invocation failed: {}", e));
        if !status.success() {
            panic!(
                "prospero-clang failed to build {} from {} (exit {:?})",
                out, src, status.code()
            );
        }
    }

    for (out, src) in NONET_PAYLOADS {
        let out_path = out_dir.join(out);
        let status = Command::new(&clang)
            .args([
                "-Wall",
                "-Werror",
                "-Wl,--build-id=none",
                // See NONET_PAYLOADS' own doc comment: drops the wrapper's
                // default -lSceNet (and -lc/-lSceLibcInternal/-lkernel_web,
                // added back explicitly here in the order the wrapper
                // itself would have placed them).
                "-nodefaultlibs",
                "-lc",
                "-lSceLibcInternal",
                "-lkernel_web",
                "-o",
            ])
            .arg(&out_path)
            .arg(src)
            .status()
            .unwrap_or_else(|e| panic!("prospero-clang invocation failed: {}", e));
        if !status.success() {
            panic!(
                "prospero-clang failed to build {} from {} (exit {:?})",
                out, src, status.code()
            );
        }
    }
}
