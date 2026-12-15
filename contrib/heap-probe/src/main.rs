// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! heap-probe -- report the libc heap ceiling observed from inside
//! this process (ITEM-057 DoD).
//!
//! v2 (2026-11-20 23:20 PST): v1 could not disambiguate "the bump
//! worked" from "allocations bypassed the arena via the SDK libc's
//! mmap-threshold path" -- ProsperoAI (cited in ITEM-057 Decisions)
//! reports allocations >= 64 KiB go to `mmap` directly on this
//! console family, so v1's 1 MiB..1 GiB ladder told us nothing
//! about the arena cap. v2 probes two orthogonal paths:
//!
//! 1. **Phase A, a growth ladder.** Allocate 1/2/3/3.5/4/5/8/16/32/
//!    64 MiB blocks and WRITE to the first and last byte of each
//!    (via `std::ptr::write_volatile`, so the compiler cannot elide
//!    the allocation like v1's `let _ = try_alloc(...)` arguably
//!    did). Each block is kept alive (leaked) so if these go through
//!    the arena the arena must grow. The first FAIL shows where the
//!    arena+mmap ceiling sits (could be arena cap, could be the
//!    mmap-threshold switch).
//!
//! 2. **Phase B, arena exhaustion.** Allocate 8 KiB chunks in a loop
//!    -- well below any plausible mmap threshold (64 KiB per
//!    ProsperoAI; 2 MiB in stock jemalloc). Every chunk must go
//!    through the arena. The arena grows to its ceiling; the first
//!    FAIL prints the total bytes allocated so far, which IS the
//!    arena ceiling the libc was configured with. If no failure
//!    after 4096 chunks (32 MiB cumulative) the arena is at least
//!    32 MiB -- larger than the SDK's 3 MiB default, so the bump
//!    reached this child's libc.
//!
//! Output is unbuffered (`write!` + `flush()` after every line) so
//! the orchestrator can tell exactly how far it got even if a later
//! allocation hangs or crashes. The probe never links
//! `libSceSystemService` (none of its std uses pull it in) so it is
//! safe to spawn.

// Link the std runtime glue on the PS5 target (see Cargo.toml).
#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

use std::alloc::{alloc, Layout};
use std::io::{self, Write};
use std::process::ExitCode;

/// Path the probe also writes its full transcript to, so a standalone
/// elfldr launch (whose stdout goes to /dev/deci_stdout, not ssh) can be
/// read back over zsshd. The libc's own `[SceLibcInternalHeap]` diagnostic
/// still goes to stderr only; the probe's Phase A/B lines carry the same
/// arena-cap information.
const RESULT_PATH: &str = "/data/psshd/heap-probe-result.txt";

/// Writes to two sinks at once (stdout + the result file).
struct Tee<A: Write, B: Write> {
    a: A,
    b: B,
}

impl<A: Write, B: Write> Write for Tee<A, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.a.write(buf)?;
        self.b.write_all(buf)?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.a.flush()?;
        self.b.flush()
    }
}

fn human(size: usize) -> String {
    if size >= 1 << 30 {
        format!("{} GiB", size >> 30)
    } else if size >= 1 << 20 {
        format!("{} MiB", size >> 20)
    } else if size >= 1 << 10 {
        format!("{} KiB", size >> 10)
    } else {
        format!("{} B", size)
    }
}

/// Phase A: allocate each ladder size, write to first and last byte
/// via `write_volatile` to prevent DCE, and leak the block. The
/// volatile writes + the leak keep the compiler from eliding the
/// `alloc` call (v1's `alloc(); dealloc()` paired form was at
/// risk). Returns the first FAIL size (or 0 on all-ok).
fn phase_a_ladder(out: &mut impl Write) -> usize {
    const LADDER: &[usize] = &[
        1024 * 1024,
        2 * 1024 * 1024,
        3 * 1024 * 1024,
        3 * 1024 * 1024 + 512 * 1024, // 3.5 MiB
        4 * 1024 * 1024,
        5 * 1024 * 1024,
        8 * 1024 * 1024,
        16 * 1024 * 1024,
        32 * 1024 * 1024,
        64 * 1024 * 1024,
    ];
    let _ = writeln!(out, "heap-probe v2 PHASE_A: growth ladder (writes kept alive)");
    let _ = out.flush();
    for &n in LADDER {
        let layout = match Layout::from_size_align(n, 8) {
            Ok(l) => l,
            Err(_) => {
                let _ = writeln!(out, "PHASE_A: bad layout for {}", human(n));
                let _ = out.flush();
                return n;
            }
        };
        // SAFETY: `alloc` with a valid layout; we write before any
        // read; we never free the returned pointer so the arena
        // stays grown for the next step.
        let p = unsafe { alloc(layout) };
        if p.is_null() {
            let _ = writeln!(out, "PHASE_A: alloc({}) = FAIL (first)", human(n));
            let _ = out.flush();
            return n;
        }
        // SAFETY: `p` is non-null and valid for `n` bytes.
        unsafe {
            std::ptr::write_volatile(p, 0xAA_u8);
            std::ptr::write_volatile(p.add(n - 1), 0xBB_u8);
        }
        let _ = writeln!(out, "PHASE_A: alloc({}) = ok p={:p}", human(n), p);
        let _ = out.flush();
        // Intentionally leak p: do not call dealloc. The compiler
        // cannot prove the leak is dead because it has escaped
        // through volatile writes.
    }
    0
}

/// Phase B: allocate 8 KiB chunks until the arena fails. Each
/// chunk is below any plausible mmap threshold (ProsperoAI: 64 KiB;
/// jemalloc default: 2 MiB), so every allocation must go through
/// the arena. The first failure prints the cumulative byte count,
/// which IS the arena ceiling.
fn phase_b_exhaust(out: &mut impl Write) {
    const CHUNK: usize = 8 * 1024;
    const LIMIT: usize = 4096; // 32 MiB cumulative cap
    let layout = match Layout::from_size_align(CHUNK, 8) {
        Ok(l) => l,
        Err(_) => {
            let _ = writeln!(out, "PHASE_B: bad layout");
            return;
        }
    };
    let _ = writeln!(
        out,
        "heap-probe v2 PHASE_B: exhaust arena with {} x {}B chunks",
        LIMIT,
        CHUNK
    );
    let _ = out.flush();
    let mut succeeded = 0usize;
    for i in 0..LIMIT {
        // SAFETY: valid layout, writing before reading, leaking the
        // pointer so it must be allocated and the arena must grow.
        let p = unsafe { alloc(layout) };
        if p.is_null() {
            let _ = writeln!(
                out,
                "PHASE_B: FAIL at alloc #{} (succeeded {}, total {})",
                i,
                succeeded,
                human(succeeded * CHUNK)
            );
            let _ = out.flush();
            return;
        }
        unsafe {
            std::ptr::write_volatile(p, (i & 0xFF) as u8);
            std::ptr::write_volatile(p.add(CHUNK - 1), ((i >> 8) & 0xFF) as u8);
        }
        succeeded = i + 1;
        if succeeded % 128 == 0 {
            let _ = writeln!(
                out,
                "PHASE_B: ... {} chunks OK (total {})",
                succeeded,
                human(succeeded * CHUNK)
            );
            let _ = out.flush();
        }
    }
    let _ = writeln!(
        out,
        "PHASE_B: no failure in {} allocs (total {} -- arena cap >= this)",
        succeeded,
        human(succeeded * CHUNK)
    );
    let _ = out.flush();
}

fn main() -> ExitCode {
    let stdout = std::io::stdout();
    match std::fs::File::create(RESULT_PATH) {
        Ok(f) => {
            let mut out = Tee { a: stdout.lock(), b: f };
            run_probe(&mut out)
        }
        Err(_) => {
            let mut out = stdout.lock();
            run_probe(&mut out)
        }
    }
}

fn run_probe(out: &mut impl Write) -> ExitCode {
    let _ = writeln!(out, "heap-probe v2: starting (probing the SDK libc arena ceiling)");
    let _ = out.flush();
    let first_fail = phase_a_ladder(out);
    let _ = writeln!(
        out,
        "heap-probe v2: PHASE_A first FAIL = {}",
        if first_fail == 0 {
            "none (all 10 sizes succeeded)".to_string()
        } else {
            human(first_fail)
        }
    );
    let _ = out.flush();
    phase_b_exhaust(out);
    let _ = writeln!(out, "heap-probe v2: done");
    let _ = out.flush();
    ExitCode::SUCCESS
}
