// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! spawn-accept -- clean-room acceptance driver for ITEM-029 #29.4.
//!
//! Exercises the matrix (a)..(f) from `docs/spawn-mechanism.md`
//! section 11 against `psshd::platform::procspawn::spawn` (the 29.3
//! clean-room loader). Every case prints one
//!   `RESULT: <letter> <PASS|FAIL> <detail>`
//! line; a final
//!   `RESULT: summary <passed>/<total> wall=...`
//! line aggregates.
//!
//! Matrix:
//!   (a) exit status N          -- `exit7.elf` returns status 7.
//!   (b) crash vs exit 0        -- `clean_exit.elf` emits { 0xA5, 0 } on
//!                                  stderr before `_exit`; `crash.elf`
//!                                  SIGSEGVs with no sentinel. Both yield
//!                                  raw wait status 0x80 on this firmware;
//!                                  the sentinel is the distinguisher.
//!   (c) parent kill            -- spawn `hello.elf sleep:10000`, then
//!                                  kill(pid, SIGKILL); wait must come
//!                                  back signalled.
//!   (d) wall-time (+ memory)   -- 200-call loop timing; memory is a
//!                                  lower-bound estimate from the clean
//!                                  loader's own per-child mappings, no
//!                                  RSS/malloc-stat sysctl being known to
//!                                  resolve on this firmware (ITEM-031).
//!   (e) argv / env / cwd       -- `hello.elf` echoes each one to stdout.
//!   (f) 200-spawn parent fd    -- fd count unchanged after 200 spawns.
//!
//! Beyond the matrix, several standalone probes run after it (own
//! `RESULT: <letter>`, not folded into "summary"): (g) sentinel-less
//! exit/crash/signal shapes, (k) ITEM-048 #48.3's extra-descriptor
//! probe (`extra_fd_probe`, run first of these so `h`/`i`/`j`'s
//! "j is last" invariant stays true), then #34's own h/i/j timing
//! probes.
//!
//! The driver is a PS5 payload ELF; the host target_vendor path is a
//! no-op so `cargo check` on the dev Mac stays clean.

use psshd::platform;

#[cfg(target_vendor = "sie")]
use psshd::platform::procspawn::{self, loader::SpawnError};

// Payloads built by build.rs and placed in $OUT_DIR.
const EXIT7_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/exit7.elf"));
// ITEM-034 34.4c: self-timing twin of EXIT7_ELF, used only by
// `target_startup_cost_probe` (not case (d)'s own 200-iteration loop).
const EXIT7_TIMED_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/exit7_timed.elf"));
// ITEM-034 34.5: same source as EXIT7_TIMED_ELF, linked WITHOUT
// libSceNet.sprx (build.rs's NONET_PAYLOADS) -- see that doc comment.
const EXIT7_TIMED_NONET_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/exit7_timed_nonet.elf"));
const CRASH_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/crash.elf"));
const CLEAN_EXIT_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/clean_exit.elf"));
const HELLO_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/hello.elf"));

// case (g) payloads -- sentinel-less; see tools/spawn-accept/*_nosentinel.c
// and ITEM-023 sub-item 23.1. These exit or crash without writing any
// stderr marker so the parent sees only whatever raw wait4 shape (or
// ECHILD) the firmware produces for a real program.
const CLEAN_NOSENTINEL_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/clean_nosentinel.elf"));
const EXIT7_NOSENTINEL_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/exit7_nosentinel.elf"));
const CRASH_NOSENTINEL_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/crash_nosentinel.elf"));
const SLEEP_NOSENTINEL_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sleep_nosentinel.elf"));

// ITEM-048 #48.3: extra-descriptor probe payload (letter k, below).
const FDWRITE_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fdwrite.elf"));

// ITEM-048 #48.1's recommended fd numbers (spec section 9.1.D/E): 3 is
// the known-bad regression case; 4 and 5 isolate "fd 3 is a point
// defect" from "the vehicle owns the low end of the fd table"; 10 is
// clear of any plausible reserved low range; 1023 is a high number near
// FreeBSD's default per-process open-file soft cap.
#[cfg(target_vendor = "sie")]
const EXTRA_FD_NUMBERS: &[libc::c_int] = &[3, 4, 5, 10, 1023];

#[cfg(not(target_vendor = "sie"))]
fn main() {
    // Host build: the loader runs only on the console. Printing a note
    // through platform::klog (which on the host writes to stderr) keeps
    // the call shape testable without needing a PS5.
    platform::klog("spawn-accept: host build; no console available, exiting 0");
    // Reference the embedded payload bytes so they are not dead-code
    // stripped on the host path, which is useful when poking the build.
    let _ = (
        EXIT7_ELF.len(), EXIT7_TIMED_ELF.len(), EXIT7_TIMED_NONET_ELF.len(), CRASH_ELF.len(), CLEAN_EXIT_ELF.len(),
        HELLO_ELF.len(), CLEAN_NOSENTINEL_ELF.len(), EXIT7_NOSENTINEL_ELF.len(),
        CRASH_NOSENTINEL_ELF.len(), SLEEP_NOSENTINEL_ELF.len(), FDWRITE_ELF.len(),
    );
}

#[cfg(target_vendor = "sie")]
fn main() {
    platform::boot_banner(psshd::config::DEFAULT_PORT);
    platform::klog(&format!(
        "spawn-accept: start payloads=[exit7={},crash={},clean={},hello={}]",
        EXIT7_ELF.len(), CRASH_ELF.len(), CLEAN_EXIT_ELF.len(), HELLO_ELF.len()
    ));
    platform::klog(&format!(
        "spawn-accept: start payloads_g=[clean_ns={},exit7_ns={},crash_ns={},sleep_ns={}]",
        CLEAN_NOSENTINEL_ELF.len(), EXIT7_NOSENTINEL_ELF.len(),
        CRASH_NOSENTINEL_ELF.len(), SLEEP_NOSENTINEL_ELF.len()
    ));

    let mut passed = 0u32;
    let mut total = 0u32;
    let wall_start = std::time::Instant::now();

    for (name, outcome) in [
        ("a", case_a_exit_status()),
        ("b", case_b_crash_vs_exit()),
        ("c", case_c_parent_kill()),
        ("d", case_d_spawn_cost()),
        ("e", case_e_argv_env_cwd()),
        ("f", case_f_200_spawns()),
        ("g", case_g_exit_status_contract()),
    ] {
        total += 1;
        match outcome {
            Ok(detail) => {
                passed += 1;
                // RESULT lines go to klog so they are visible on port
                // 3232; stdout is not wired back through the loader.
                platform::klog(&format!("RESULT: {} PASS {}", name, detail));
            }
            Err(detail) => {
                platform::klog(&format!("RESULT: {} FAIL {}", name, detail));
            }
        }
    }

    let wall = wall_start.elapsed();
    platform::klog(&format!(
        "RESULT: summary {}/{} wall={}ms",
        passed, total, wall.as_millis()
    ));

    // ITEM-048 #48.3: run after the matrix's own "RESULT: summary" (so
    // that line keeps meaning "the a-g tally finished") but BEFORE the
    // h/i/j probes below, so run-34-3-timing.sh's documented invariant
    // "RESULT: j is always the LAST line" stays true -- this does not
    // touch any #34 tooling. Letter `k`: h, i and j are already #34's
    // standalone probes (frozen meaning); the row text's "case (h)" is
    // stale (written before #34's probes claimed that letter). See
    // `extra_fd_probe`'s own doc comment.
    extra_fd_probe();

    // ITEM-034 34.4c: run after the matrix, not folded into its (a)..(g)
    // tally -- so "RESULT: summary N/M" keeps its historical meaning
    // (always the same 7-case matrix) and 34.5's before/after compares
    // like-for-like. See `target_startup_cost_probe`'s own doc comment.
    target_startup_cost_probe(EXIT7_TIMED_ELF, "exit7_timed", "TARGET_STARTUP", "h");
    // ITEM-034 34.5 (Decision 4): a REAL applet's spawn cost, same boot,
    // same build, run after target_startup_cost_probe for the same reason
    // (keeps every earlier RESULT letter's meaning stable). See
    // `sort_real_applet_probe`'s own doc comment.
    sort_real_applet_probe();
    // ITEM-034 34.5 (orchestrator relay 19:09 PST): the SAME self-timing
    // target, linked WITHOUT libSceNet.sprx (NONET_PAYLOADS, build.rs) --
    // a same-mechanism reference testing whether the wrapper's default
    // network-library link is the "fixed ~226ms" cost, run LAST so h/i's
    // own RESULT letters keep their meaning. See `NONET_PAYLOADS`' doc
    // comment (build.rs) and docs/records/loader-performance-34.md "34.5".
    target_startup_cost_probe(
        EXIT7_TIMED_NONET_ELF,
        "exit7_timed_nonet",
        "TARGET_STARTUP_NONET",
        "j",
    );
}

// --- Case bodies ---------------------------------------------------------

#[cfg(target_vendor = "sie")]
fn case_a_exit_status() -> Result<String, String> {
    // Matrix (a): exit(7) -> raw wait status with WEXITSTATUS == 7.
    let (status, _out, _err) = run_captured(EXIT7_ELF, &["exit7"], &[], "/")?;
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 7 {
        Ok(format!("wait_status=0x{:x} exit_code=7", status))
    } else {
        Err(format!(
            "wait_status=0x{:x} (expected WIFEXITED && WEXITSTATUS==7)",
            status
        ))
    }
}

#[cfg(target_vendor = "sie")]
fn case_b_crash_vs_exit() -> Result<String, String> {
    // Clean side: 0xA5 + 0x00 at the end of stderr; raw wait 0x80.
    let (clean_status, _out, clean_err) =
        run_captured(CLEAN_EXIT_ELF, &["clean_exit"], &[], "/")?;
    let clean_has_sentinel = tail_sentinel(&clean_err);

    // Crash side: no sentinel, raw wait 0x80.
    let (crash_status, _out, crash_err) =
        run_captured(CRASH_ELF, &["crash"], &[], "/")?;
    let crash_has_sentinel = tail_sentinel(&crash_err);

    if clean_has_sentinel && !crash_has_sentinel {
        Ok(format!(
            "clean_status=0x{:x} crash_status=0x{:x} sentinel_clean=yes sentinel_crash=no",
            clean_status, crash_status
        ))
    } else {
        Err(format!(
            "clean_status=0x{:x} sentinel_clean={} crash_status=0x{:x} sentinel_crash={}",
            clean_status, clean_has_sentinel, crash_status, crash_has_sentinel
        ))
    }
}

#[cfg(target_vendor = "sie")]
fn case_c_parent_kill() -> Result<String, String> {
    // Matrix (c): spawn a long sleep, kill it, reap it.
    let stdio = StdioSet::dev_null_rw()?;
    let pid = procspawn::spawn(
        HELLO_ELF,
        &["hello", "sleep:10000"],
        &[],
        "/",
        "hello-sleep",
        stdio.child_stdio(),
    )
    .map_err(|e| format!("spawn failed: {:?}", e))?;
    // Drop stdio to close our copies of the child-side fds parent-side.
    drop(stdio);

    let kr = unsafe { libc::kill(pid, libc::SIGKILL) };
    if kr != 0 {
        return Err(format!("kill() returned {}", kr));
    }
    let status = wait_child(pid)?;
    // On this console a SIGKILL'd child may surface as WIFSIGNALED
    // (SIGKILL) or, per spec section 11, as the `0x80` quirk. Either
    // is acceptable; what matters is that the parent reaps cleanly and
    // the child is gone.
    Ok(format!("wait_status=0x{:x}", status))
}

/// ITEM-034 34.4a: driver-level twin of `loader.rs`'s private `seg_mark` --
/// same klog line shape, so `extract-34-3-segments.py`'s marker-driven
/// parsing treats a driver segment identically to a do_spawn/finish_spawn
/// one. Not exported from `loader.rs` (private to that module); duplicated
/// here rather than exposed across the crate boundary for two private
/// one-line helpers.
#[cfg(target_vendor = "sie")]
fn seg_mark_driver(label: &str, last: std::time::Instant) -> std::time::Instant {
    let now = std::time::Instant::now();
    platform::klog(&format!(
        "procspawn case(d) seg={} us={}",
        label,
        now.duration_since(last).as_micros()
    ));
    now
}

#[cfg(target_vendor = "sie")]
fn case_d_spawn_cost() -> Result<String, String> {
    // Matrix (d): wall time around a loop of spawns, plus a per-process
    // memory lower bound (ITEM-031). No RSS/malloc-stat sysctl is known
    // to resolve on this firmware yet (the one recorded attempt,
    // `vm.stats.vm.v_free_count`, returned -1), so this uses ITEM-031's
    // fallback: the clean loader's own per-child mappings, which it
    // always makes regardless of the payload --
    // `src/platform/procspawn/loader.rs`'s `inject_mmap` callers: the
    // ELF image extent (`do_spawn`'s `base_size`) plus four more
    // single-page maps (the args page, the argv scratch page, the
    // stack page, and `prep_child_identity`'s scratch page) -- using
    // the same `elf::parse_header` / `elf::image_extent` the loader
    // itself calls. This is a lower bound: it excludes the libc heap
    // bump (`bump_libc_heap`) and whatever the system app's own base
    // image already maps before the loader touches it.
    let header = procspawn::elf::parse_header(EXIT7_ELF)
        .map_err(|e| format!("case_d: EXIT7_ELF parse_header failed: {:?}", e))?;
    let (load_min, load_max) =
        procspawn::elf::image_extent(EXIT7_ELF, &header, procspawn::constants::PAGE_SIZE)
            .map_err(|e| format!("case_d: EXIT7_ELF image_extent failed: {:?}", e))?;
    let image_bytes = (load_max - load_min) as usize;
    const EXTRA_SINGLE_PAGE_MAPS: usize = 4;
    let mem_lower_bound =
        image_bytes + EXTRA_SINGLE_PAGE_MAPS * procspawn::constants::PAGE_SIZE;

    const N: u32 = 200;

    // ITEM-034 34.4a (forest-check addition, 2026-11-30): a one-time, pre-loop
    // estimate of a single klog write's own cost, so the live analysis can
    // subtract N marks' worth of overhead from a segment's reported time.
    // seg_mark() (loader.rs) captures `now()` BEFORE the klog write and
    // returns it as the next mark's start, so each mark's own write cost is
    // charged to the segment that FOLLOWS it -- the chain's very last mark's
    // write cost (SPAWN_END here) lands in no segment at all. This probe
    // uses a representative-length line, not the loop's own 200 spawns, so
    // it costs nothing against case (d)'s own measured wall time.
    const KLOG_OVERHEAD_PROBES: u32 = 50;
    let probe_t0 = std::time::Instant::now();
    for i in 0..KLOG_OVERHEAD_PROBES {
        platform::klog(&format!("procspawn case(d) seg=klog_overhead_probe us={}", i));
    }
    let probe_us = probe_t0.elapsed().as_micros() as f64 / KLOG_OVERHEAD_PROBES as f64;
    platform::klog(&format!(
        "procspawn case(d) klog_mark_overhead_us={:.1} (n={})",
        probe_us, KLOG_OVERHEAD_PROBES
    ));

    let mut okc = 0u32;
    let mut errc = 0u32;
    let t0 = std::time::Instant::now();
    for i in 0..N {
        // ITEM-034 34.4a: SPAWN_BEGIN/SPAWN_END bracket the WHOLE iteration,
        // including a stdio-open or spawn failure -- every control-flow exit
        // below logs SPAWN_END before leaving, so the extractor (marker-
        // driven, tools/fork-probe/extract-34-3-segments.py) never sees a
        // block missing its closer. `status=` on SPAWN_END tells the
        // extractor which case it is (a clean ok block is summed; a
        // truncated one is reported, not silently folded in).
        platform::klog(&format!("procspawn case(d) SPAWN_BEGIN n={}", i));
        // ITEM-034 34.4a (pi-deepseek review, 2026-11-30): a separate,
        // iteration-start timestamp distinct from the per-segment delta
        // chain's own `t`/`t2`, so SPAWN_END can log the WHOLE iteration's
        // measured wall time -- the review found "segments sum to the
        // per-spawn total" was asserted but not actually checkable (no
        // logged total to sum against). `iter_total_us` on SPAWN_END is
        // that total; 34.4b-live's analysis sums the block's own seg=
        // values and compares against it, the residual being exactly the
        // marker/klog-write overhead this row's klog_mark_overhead_us
        // probe estimates.
        let iter_t0 = std::time::Instant::now();
        let t = iter_t0;

        let stdio = match StdioSet::dev_null_rw() {
            Ok(s) => s,
            Err(e) => {
                platform::klog(&format!(
                    "procspawn case(d) SPAWN_END n={} status=stdio_open_err iter_total_us={}",
                    i,
                    iter_t0.elapsed().as_micros()
                ));
                return Err(e);
            }
        };
        let _ = seg_mark_driver("pre_spawn_stdio_open", t);

        // "spawn_to_running": wall time for do_spawn() alone (the call this
        // driver makes right after stdio is ready), independent of the
        // per-segment delta chain above -- directly comparable to Decision
        // 1's ~88.6 ms "spawn->running" baseline (vs. the ~314.76 ms full
        // per-iteration wall time this loop as a whole measures). Also an
        // independent cross-check against the sum of do_spawn's own
        // segments (elf_parse..detach/authid_restore), same spirit as
        // 34.3's authid_swap_window-vs-its-14-segments cross-check.
        let spawn_t0 = std::time::Instant::now();
        let spawn_result = procspawn::spawn(
            EXIT7_ELF,
            &["exit7"],
            &[],
            "/",
            "exit7",
            stdio.child_stdio(),
        );
        let spawn_to_running_us = spawn_t0.elapsed().as_micros();

        match spawn_result {
            Ok(pid) => {
                platform::klog(&format!(
                    "procspawn case(d) spawn_to_running_us={}",
                    spawn_to_running_us
                ));
                let mut t2 = std::time::Instant::now();
                drop(stdio);
                t2 = seg_mark_driver("post_spawn_stdio_drop", t2);
                let _ = wait_child(pid);
                let _ = seg_mark_driver("post_spawn_reap", t2);
                okc += 1;
                platform::klog(&format!(
                    "procspawn case(d) SPAWN_END n={} status=ok iter_total_us={}",
                    i,
                    iter_t0.elapsed().as_micros()
                ));
            }
            Err(_) => {
                drop(stdio);
                errc += 1;
                platform::klog(&format!(
                    "procspawn case(d) SPAWN_END n={} status=spawn_err iter_total_us={}",
                    i,
                    iter_t0.elapsed().as_micros()
                ));
            }
        }
    }
    let dt = t0.elapsed();
    let per = dt.as_micros() as f64 / N as f64 / 1000.0;
    // Spec section 11 (d) reference baseline: ~45 ms steady-state per
    // spawn, under 1 KiB per-spawn malloc cost. We do not hard-fail on
    // either number: the matrix passes if the loop completes. The
    // malloc-cost figure is a different quantity than `mem_lower_bound`
    // below (heap bytes bumped vs. bytes mapped into the child) -- do
    // not compare them directly.
    if okc + errc == N && errc == 0 {
        Ok(format!(
            "N={} wall={}ms avg={:.2}ms memory={}B(lower-bound,ITEM-031)",
            N,
            dt.as_millis(),
            per,
            mem_lower_bound
        ))
    } else {
        Err(format!(
            "N={} ok={} err={} wall={}ms",
            N, okc, errc, dt.as_millis()
        ))
    }
}

#[cfg(target_vendor = "sie")]
fn case_e_argv_env_cwd() -> Result<String, String> {
    let argv = ["hello", "exit:0"];
    let env = ["PROBE_ENV=hello-world"];
    // A non-root cwd: requesting "/" cannot tell a working chdir from the
    // old #30 defect (child reads "/"). Check the exact line below.
    let cwd = "/data";

    let (status, out, _err) = run_captured_with_stdin(
        HELLO_ELF,
        &argv,
        &env,
        cwd,
        b"test-stdin-line\n",
    )?;
    let out_s = String::from_utf8_lossy(&out).to_string();

    let mut missing: Vec<&'static str> = Vec::new();
    if !out_s.contains("ARGV0=hello") {
        missing.push("ARGV0");
    }
    if !out_s.contains("ARGV1=exit:0") {
        missing.push("ARGV1");
    }
    if !out_s.contains("ENV=hello-world") {
        missing.push("ENV");
    }
    // Exact line match: "CWD=/" alone would also match "CWD=/data".
    let cwd_ok = out_s.lines().any(|l| l.trim_end() == "CWD=/data");
    if !cwd_ok {
        missing.push("CWD=/data");
    }
    if missing.is_empty() {
        Ok(format!(
            "wait=0x{:x} cwd_ok={}",
            status, cwd_ok
        ))
    } else {
        Err(format!(
            "wait=0x{:x} missing={:?} cwd_ok={}",
            status, missing, cwd_ok
        ))
    }
}

#[cfg(target_vendor = "sie")]
fn case_f_200_spawns() -> Result<String, String> {
    // Matrix (f): 200 back-to-back spawns, parent survives, fd count
    // flat at the end.
    const N: u32 = 200;
    let fds_before = platform::open_fd_count();
    let mut okc = 0u32;
    let mut errc = 0u32;
    for _ in 0..N {
        let stdio = StdioSet::dev_null_rw()?;
        match procspawn::spawn(
            EXIT7_ELF,
            &["exit7"],
            &[],
            "/",
            "exit7",
            stdio.child_stdio(),
        ) {
            Ok(pid) => {
                drop(stdio);
                let _ = wait_child(pid);
                okc += 1;
            }
            Err(_) => {
                errc += 1;
            }
        }
    }
    let fds_after = platform::open_fd_count();
    if okc + errc == N && fds_after == fds_before {
        Ok(format!(
            "N={} ok={} err={} fds_before={} fds_after={}",
            N, okc, errc, fds_before, fds_after
        ))
    } else {
        Err(format!(
            "N={} ok={} err={} fds_before={} fds_after={} (parent-leak or spawn-hang)",
            N, okc, errc, fds_before, fds_after
        ))
    }
}

// --- Case (g): exit-status contract (ITEM-023 #23.1) --------------------
//
// Spawn each sentinel-less payload 20 times, record the raw wait4
// status (or ECHILD) and wait-time per trial, and also exercise
// kill(SIGKILL) and kill(SIGTERM) on a sleeping child. The goal is to
// learn, on this firmware, whether "clean exit 0" and "crash" can be
// told apart without a child-side stderr sentinel; 23.2 encodes the
// table this case produces into src/platform/process.rs.

#[cfg(target_vendor = "sie")]
const G_TRIALS: u32 = 20;

/// Per-trial outcome for case (g). `raw` is only meaningful when
/// `echild` is false; the summary groups by (echild, raw, wifsignaled,
/// wtermsig, wifexited, wexitstatus) so a decode table can be read off
/// klog without further post-processing on the host.
#[cfg(target_vendor = "sie")]
#[derive(Clone, Copy)]
struct GObs {
    echild: bool,
    raw: libc::c_int,
    elapsed_ms: u64,
}

/// Blocking reap variant that does NOT synthesize status 0x80 on
/// ECHILD; it returns the real kernel observation so case (g) can
/// measure the firmware's actual behaviour instead of wait_child's
/// spec-section-11 convention. SOFT_MS forces SIGKILL to break a
/// trace-stopped child; HARD_MS is a last-ditch timeout.
#[cfg(target_vendor = "sie")]
fn wait_child_raw(pid: libc::pid_t) -> GObs {
    const POLL_MS: u64 = 10;
    const SOFT_MS: u64 = 10_000;
    const HARD_MS: u64 = 30_000;

    let start = std::time::Instant::now();
    let mut kill_sent = false;
    loop {
        let mut status: libc::c_int = 0;
        let r = unsafe {
            libc::waitpid(pid, &mut status as *mut _, libc::WNOHANG)
        };
        if r == pid {
            return GObs {
                echild: false,
                raw: status,
                elapsed_ms: start.elapsed().as_millis() as u64,
            };
        }
        if r < 0 {
            let e = errno();
            if e == libc::ECHILD {
                return GObs {
                    echild: true,
                    raw: 0,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                };
            }
            // Any other errno is surfaced as echild=false, raw=-errno
            // so the summary can see it without this helper taking a
            // Result return (keeps the trial loop tidy).
            return GObs {
                echild: false,
                raw: -e,
                elapsed_ms: start.elapsed().as_millis() as u64,
            };
        }
        std::thread::sleep(std::time::Duration::from_millis(POLL_MS));
        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !kill_sent && elapsed_ms >= SOFT_MS {
            kill_sent = true;
            unsafe { libc::kill(pid, libc::SIGKILL) };
            platform::klog(&format!(
                "case_g: pid={} still present after {}ms; SIGKILL sent",
                pid, elapsed_ms
            ));
        }
        if elapsed_ms >= HARD_MS {
            // Give up: report via ESRCH check so the row shows the
            // firmware's final state rather than hanging forever.
            let k = unsafe { libc::kill(pid, 0) };
            let echild = k < 0 && errno() == libc::ESRCH;
            return GObs {
                echild,
                raw: 0,
                elapsed_ms,
            };
        }
    }
}

/// Describe one GObs as a short string suitable for a klog line and
/// for keying the summary counts. On a successful waitpid it also
/// decodes WIF*/W*STATUS so the host doesn't have to re-run the
/// WEXITSTATUS macro mentally.
#[cfg(target_vendor = "sie")]
fn describe_gobs(o: &GObs) -> String {
    if o.echild {
        return "echild".to_string();
    }
    let s = o.raw;
    if s < 0 {
        return format!("errno={}", -s);
    }
    let we = libc::WIFEXITED(s);
    let wes = libc::WEXITSTATUS(s);
    let ws = libc::WIFSIGNALED(s);
    let wts = libc::WTERMSIG(s);
    if we {
        format!("raw=0x{:x} exited={}", s, wes)
    } else if ws {
        format!("raw=0x{:x} signaled={}", s, wts)
    } else {
        format!("raw=0x{:x} other", s)
    }
}

/// Group identical observations across the N trials; prints a compact
/// summary line like `shape=raw=0x80 exited=0 n=20` per distinct
/// shape, so the host post-processor sees one row per observed cell
/// of the decode table.
#[cfg(target_vendor = "sie")]
fn emit_summary(label: &str, obs: &[GObs]) {
    let mut keys: Vec<String> = Vec::new();
    let mut counts: Vec<u32> = Vec::new();
    let mut min_ms: Vec<u64> = Vec::new();
    let mut max_ms: Vec<u64> = Vec::new();
    for o in obs {
        let k = describe_gobs(o);
        let mut hit: Option<usize> = None;
        for (i, existing) in keys.iter().enumerate() {
            if *existing == k {
                hit = Some(i);
                break;
            }
        }
        match hit {
            Some(i) => {
                counts[i] += 1;
                if o.elapsed_ms < min_ms[i] {
                    min_ms[i] = o.elapsed_ms;
                }
                if o.elapsed_ms > max_ms[i] {
                    max_ms[i] = o.elapsed_ms;
                }
            }
            None => {
                keys.push(k);
                counts.push(1);
                min_ms.push(o.elapsed_ms);
                max_ms.push(o.elapsed_ms);
            }
        }
    }
    for i in 0..keys.len() {
        platform::klog(&format!(
            "G: {} SHAPE {} n={} min_ms={} max_ms={}",
            label, keys[i], counts[i], min_ms[i], max_ms[i]
        ));
    }
}

/// Spawn `elf` with the given argv and reap it, returning one GObs.
/// `post_spawn` runs after procspawn returns Ok(pid) and before the
/// raw wait; used by the kill sub-rows to send a signal to the live
/// child. On a spawn error the GObs comes back as errno=-1 so the
/// summary can still see that as a distinct shape.
#[cfg(target_vendor = "sie")]
fn one_g_trial(
    elf: &[u8],
    argv: &[&str],
    post_spawn: Option<fn(libc::pid_t)>,
) -> GObs {
    let stdio = match StdioSet::dev_null_rw() {
        Ok(s) => s,
        Err(_) => {
            return GObs { echild: false, raw: -1, elapsed_ms: 0 };
        }
    };
    let proc_name = argv.first().copied().unwrap_or("");
    let pid = match procspawn::spawn(
        elf, argv, &[], "/", proc_name, stdio.child_stdio(),
    ) {
        Ok(p) => p,
        Err(_) => {
            return GObs { echild: false, raw: -2, elapsed_ms: 0 };
        }
    };
    drop(stdio);
    if let Some(f) = post_spawn {
        f(pid);
    }
    wait_child_raw(pid)
}

#[cfg(target_vendor = "sie")]
fn post_sigkill(pid: libc::pid_t) {
    // Give the child a brief moment to reach its nanosleep so the
    // kernel delivers the signal against the sleeping thread rather
    // than against the exec-stop setup. 200ms is well under the
    // payload's 5000ms sleep.
    std::thread::sleep(std::time::Duration::from_millis(200));
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

#[cfg(target_vendor = "sie")]
fn post_sigterm(pid: libc::pid_t) {
    std::thread::sleep(std::time::Duration::from_millis(200));
    unsafe { libc::kill(pid, libc::SIGTERM) };
}

#[cfg(target_vendor = "sie")]
fn case_g_exit_status_contract() -> Result<String, String> {
    // Six sub-rows: three sentinel-less payloads x N trials, plus
    // SIGKILL and SIGTERM on a sleeping child x N trials.
    type Row<'a> = (&'a str, &'a [u8], &'a [&'a str], Option<fn(libc::pid_t)>);
    let rows: [Row<'_>; 5] = [
        ("clean_ns",     CLEAN_NOSENTINEL_ELF, &["clean_nosentinel"],         None),
        ("exit7_ns",     EXIT7_NOSENTINEL_ELF, &["exit7_nosentinel"],         None),
        ("crash_ns",     CRASH_NOSENTINEL_ELF, &["crash_nosentinel"],         None),
        ("sigkill_ns",   SLEEP_NOSENTINEL_ELF, &["sleep_nosentinel", "5000"], Some(post_sigkill)),
        ("sigterm_ns",   SLEEP_NOSENTINEL_ELF, &["sleep_nosentinel", "5000"], Some(post_sigterm)),
    ];

    let mut total_shapes = 0u32;
    let wall_start = std::time::Instant::now();

    for (label, elf, argv, post) in rows {
        let mut obs: Vec<GObs> = Vec::with_capacity(G_TRIALS as usize);
        for trial in 0..G_TRIALS {
            let o = one_g_trial(elf, argv, post);
            // One per-trial line so a lost summary can be
            // reconstructed from raw klog.
            platform::klog(&format!(
                "G: {} TRIAL {} {} ms={}",
                label, trial, describe_gobs(&o), o.elapsed_ms
            ));
            obs.push(o);
        }
        emit_summary(label, &obs);
        total_shapes += 1;
    }

    let wall = wall_start.elapsed();
    Ok(format!(
        "rows={} trials_per_row={} wall={}ms",
        total_shapes, G_TRIALS, wall.as_millis()
    ))
}

// --- ITEM-048 #48.3: extra-descriptor probe (letter k) ------------------
//
// For each number in EXTRA_FD_NUMBERS, spawns FDWRITE_ELF with that
// number installed as an extra (child_fd, parent_fd) pair via
// `procspawn::spawn_with_extra_fds` (#48.3's new loader entry point),
// and records three independent observations per number:
//   - reached_main: did the payload's stderr sentinel ({0xA5, 0},
//     clean_exit.c's convention) arrive? A child that SIGILLs in the
//     vehicle's post-detach startup before main() (the known fd-3 case,
//     spec section 9.1.B) never writes it.
//   - marker: did the 0xC3 byte written to the extra fd arrive at the
//     parent's kept read end?
//   - status: the raw wait4 status (spec section 11 still applies: a
//     crash and a clean exit can both read 0x80 on this firmware --
//     `reached_main` is the real distinguisher, `status` is recorded
//     for the live write-up anyway).
//
// This is #48.3's OWN run of the probe (no console under test here --
// `procspawn::spawn` always fails with `RforkFailed` off the console,
// per `loader.rs`'s `do_spawn`), proving only that the driver and the
// new API compile and link together. #48.4 is the live run that makes
// any of these numbers meaningful; this function's own `RESULT: k`
// line reports the PROBE's health (every number produced a determinate
// wait4 outcome), never a per-number safety verdict -- a crash on a
// specific number is DATA for #48.4 to record, not a `RESULT: k`
// failure (ITEM-048.md 48.4's own DoD: "A child crash on some number
// is a result, not a failure of the row"). Per-number detail goes out
// as a separate `FDWRITE` token, never a `RESULT: k<n>` line: this
// repo's only `RESULT: <letter>` consumers (`run-34-3-timing.sh`'s
// `grep 'RESULT: j '`) assume a single letter with a trailing space,
// and case (g) already keeps per-trial/per-shape detail off `RESULT`
// for the same reason (its `G: <label> TRIAL ...` lines above).
#[cfg(target_vendor = "sie")]
fn extra_fd_probe() {
    let total = EXTRA_FD_NUMBERS.len() as u32;
    let mut observed = 0u32;
    for &fd in EXTRA_FD_NUMBERS {
        match extra_fd_probe_one(fd) {
            Ok((reached_main, marker, status)) => {
                observed += 1;
                platform::klog(&format!(
                    "FDWRITE n={} reached_main={} marker={} status=0x{:x}",
                    fd, reached_main, marker, status
                ));
            }
            Err(e) => {
                // ask-claude.sh --diff review, 2026-12-01: an install-time
                // Err (e.g. the loader's own rdup/dup2 refusing a very high
                // number like 1023) is itself a possible per-number finding
                // for #48.4, not evidence this PROBE malfunctioned -- it is
                // recorded here, not folded into `RESULT: k`'s own verdict
                // below, same reasoning as the doc comment above already
                // states but the counter below did not previously honor.
                observed += 1;
                platform::klog(&format!("FDWRITE n={} INSTALL_ERR {}", fd, e));
            }
        }
    }
    // `RESULT: k`'s own health is "did every number get attempted", never a
    // per-number verdict (case (g)'s same convention: its own `RESULT: g`
    // reports rows x trials run, not whether a given shape was itself a
    // crash). A genuinely broken probe (a panic, or a number silently
    // skipped) is the only thing this can still catch.
    if observed == total {
        platform::klog(&format!("RESULT: k PASS n={} observed={}", total, observed));
    } else {
        platform::klog(&format!("RESULT: k FAIL n={} observed={}", total, observed));
    }
}

/// One fd number's trial: spawn `FDWRITE_ELF fd_str` with `fd` installed
/// as an extra pair (parent keeps the pipe's read end), reap it through
/// the same `feed_and_drain` every other case uses, then read the extra
/// pipe's read end once -- the child is already reaped by that point
/// (its own fd table, including any dup'd copy of the write end, is
/// gone), so a single `read()` returns either the marker byte or an
/// immediate EOF, never blocks.
#[cfg(target_vendor = "sie")]
fn extra_fd_probe_one(fd: libc::c_int) -> Result<(bool, bool, libc::c_int), String> {
    let mut io = StdioSet::new()?;
    let (extra_r, extra_w) = make_pipe()?;
    let fd_str = fd.to_string();
    let pid = match procspawn::spawn_with_extra_fds(
        FDWRITE_ELF,
        &["fdwrite", &fd_str],
        &[],
        "/",
        "fdwrite",
        io.child_stdio(),
        &[(fd, extra_w)],
    ) {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(extra_r);
                libc::close(extra_w);
            }
            return Err(format!("spawn_with_extra_fds failed: {:?}", e));
        }
    };
    // Our copy of the child-side write end; the child has its own
    // (rdup'd) copy, installed by the loader before this returns.
    unsafe { libc::close(extra_w) };

    // ask-claude.sh --diff review, 2026-12-01: match instead of `?` so a
    // `feed_and_drain` error (e.g. wait_child's own bound expiring) still
    // closes extra_r before returning -- the original `?` leaked it on
    // that path.
    let (status, _out, err) = match feed_and_drain(&mut io, pid, &[]) {
        Ok(r) => r,
        Err(e) => {
            unsafe { libc::close(extra_r) };
            return Err(e);
        }
    };
    let reached_main = tail_sentinel(&err);
    let marker = read_one_marker(extra_r);
    unsafe { libc::close(extra_r) };

    Ok((reached_main, marker, status))
}

// --- ITEM-034 34.4c: target startup-cost probe --------------------------
//
// Decomposes `post_spawn_reap` (do_spawn has already returned, PT_DETACH'd,
// by the time its window starts -- 34.4b-live found it dominates at 68.8%
// of the per-spawn total and is entirely outside psshd's own loader code)
// into three parts: detach_to_ctor (whatever the child's own runtime does
// between PT_DETACH and its earliest `__attribute__((constructor))` mark),
// target_total (EXIT7_TIMED_ELF's own measured userspace cost, ctor through
// main() entry through right before `_exit(7)`), and exit_to_reap (the
// kernel's own `_exit` teardown plus `wait_child`'s poll latency, AFTER
// the measured window). The split uses `mono_ns()` (raw `clock_gettime`,
// not `Instant`) on BOTH sides: the parent reads it at the same two points
// `post_spawn_reap_us`'s own Instant-based timer starts/stops, so the three
// parts are directly comparable to each other and should sum to
// `post_spawn_reap_us` (ask-claude.sh --diff review, 34.4c: an earlier
// draft measured target_total alone and could not attribute post_spawn_reap
// at all, since an Instant-based duration from one process means nothing
// against a duration from another).
//
// Code path exercised: the same `procspawn::spawn` + `wait_child` pair
// case (d) uses, with EXIT7_TIMED_ELF (tools/spawn-accept/exit7_timed.c)
// in place of EXIT7_ELF and a real captured pipe (`StdioSet::new()`, not
// `dev_null_rw()`) so the child's 3 self-timed marks can be read back
// over stdout. Separate from case (d)'s own 200-iteration loop (which
// keeps using plain EXIT7_ELF, unchanged, so Decision 1's baseline and
// the historical "matrix N/N" count stay comparable); this is its own,
// smaller (N=30) run, called once after the matrix (see `fn main`).

/// Raw `CLOCK_MONOTONIC` nanoseconds, bypassing `std::time::Instant`
/// deliberately (ask-claude.sh --diff review, 34.4c): `Instant` exposes
/// no raw tick, so a parent-side `Instant` and the child's own
/// `clock_gettime` reads (exit7_timed.c) could not be compared. Calling
/// the same libc function on both sides, against the same system-wide
/// monotonic clock, makes the two processes' timestamps directly
/// subtractable -- unlike an `Instant`-based *duration*, which is only
/// ever compared to another duration from the SAME process, this is an
/// absolute cross-process instant.
#[cfg(target_vendor = "sie")]
fn mono_ns() -> i64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec * 1_000_000_000 + ts.tv_nsec
}

#[cfg(target_vendor = "sie")]
struct TargetStartupMetrics {
    /// Static-init cost: time from the earliest .init_array constructor
    /// to main() entry.
    ctor_to_main_ns: i64,
    /// This payload's own "run" cost: main() entry to right before
    /// `_exit(7)`. Expected near zero -- exit7_timed.c does no real
    /// work, so this is a floor on the measurable granularity, not a
    /// claim that real payloads cost nothing here.
    main_to_exit_ns: i64,
    /// ctor_to_main + main_to_exit: the target's own TOTAL measured
    /// userspace cost -- a LOWER bound on its true startup+run+exit
    /// cost (excludes whatever runs before the constructor fires and
    /// the kernel-side `_exit` teardown after the measured window).
    target_total_ns: i64,
    /// Same definition as case (d)'s own `post_spawn_reap` segment:
    /// wall time from right after the parent closes its copies of the
    /// child-side stdio fds to `wait_child` reaping the child.
    post_spawn_reap_us: u64,
    /// `ctor_ns - detach_observed_ns`: wall time from the parent's own
    /// `mono_ns()` read (taken at the SAME point `post_spawn_reap_us`'s
    /// timer starts, right after the stdio-fd closes) to the child's
    /// earliest constructor mark. Whatever the clean-room loader's own
    /// post-PT_DETACH/pre-ctor child runtime startup costs, if any, show
    /// up here -- not folded into `target_total_ns`.
    detach_to_ctor_ns: i64,
    /// `reap_observed_ns - pre_exit_ns`: wall time from the child's own
    /// pre-`_exit` mark to the parent's `mono_ns()` read taken at the
    /// SAME point `post_spawn_reap_us`'s timer stops (right after
    /// `wait_child` returns). This is the kernel's own `_exit` teardown
    /// (the `BUDGET_FD_FILE` warning fires in this window) PLUS
    /// `wait_child`'s own `WNOHANG` poll latency (25ms steps) -- outside
    /// the target's own code and outside anyone's `do_spawn`/
    /// `finish_spawn` code.
    ///
    /// By construction `detach_to_ctor_ns + target_total_ns +
    /// exit_to_reap_ns == reap_observed_ns - detach_observed_ns`, which
    /// is `post_spawn_reap_us` in nanoseconds (modulo the `mono_ns()`
    /// call's own negligible cost, unlike a klog write) -- a cross-check
    /// the live analysis should run, not an identity assumed here.
    exit_to_reap_ns: i64,
}

#[cfg(target_vendor = "sie")]
fn target_startup_cost_one(elf: &[u8], proc_name: &str) -> Result<TargetStartupMetrics, String> {
    let mut stdio = StdioSet::new()?;
    let pid = procspawn::spawn(elf, &[proc_name], &[], "/", proc_name, stdio.child_stdio())
        .map_err(|e| format!("target_startup_cost_one: spawn failed: {:?}", e))?;

    // Parent-side copies of the child-side fds are redundant once rdup
    // has copied them into the child (same close-after-spawn pattern as
    // `run_captured_with_stdin`). Close them, including the unused
    // stdin_w, BEFORE timing the reap below, so that window is the same
    // shape as case (d)'s own post_spawn_reap (stdio drop, then
    // wait_child alone) -- not inflated by this function's own fd
    // bookkeeping.
    for fd in [&mut stdio.stdin_r, &mut stdio.stdout_w, &mut stdio.stderr_w] {
        unsafe { libc::close(*fd) };
        *fd = -1;
    }
    unsafe { libc::close(stdio.stdin_w) };
    stdio.stdin_w = -1;

    let detach_observed_ns = mono_ns();
    let t2 = std::time::Instant::now();
    wait_child(pid)?;
    let post_spawn_reap_us = t2.elapsed().as_micros() as u64;
    let reap_observed_ns = mono_ns();

    // The 24-byte blob fits well within the pipe's kernel buffer, so the
    // child's single `write(1, marks, 24)` call never blocks on a reader
    // -- safe to drain AFTER the reap above, keeping the reap window
    // above free of any drain-loop cost.
    let mut deadline = DrainDeadline::new(pid);
    let out = drain_fd(stdio.stdout_r, &mut deadline);
    stdio.stdout_r = -1;
    let _ = drain_fd(stdio.stderr_r, &mut deadline);
    stdio.stderr_r = -1;

    if out.len() != 24 {
        return Err(format!(
            "target_startup_cost_one: expected 24 timing bytes on stdout, got {}",
            out.len()
        ));
    }
    // Native-endian: both ends run on the same x86_64 hardware, so no
    // cross-process byte-order translation is needed.
    let ctor_ns = i64::from_ne_bytes(out[0..8].try_into().unwrap());
    let main_ns = i64::from_ne_bytes(out[8..16].try_into().unwrap());
    let pre_exit_ns = i64::from_ne_bytes(out[16..24].try_into().unwrap());

    Ok(TargetStartupMetrics {
        ctor_to_main_ns: main_ns - ctor_ns,
        main_to_exit_ns: pre_exit_ns - main_ns,
        target_total_ns: pre_exit_ns - ctor_ns,
        post_spawn_reap_us,
        detach_to_ctor_ns: ctor_ns - detach_observed_ns,
        exit_to_reap_ns: reap_observed_ns - pre_exit_ns,
    })
}

#[cfg(target_vendor = "sie")]
fn target_startup_cost_probe(elf: &[u8], proc_name: &str, label: &str, result_letter: &str) {
    const N: u32 = 30;
    let mut ok = 0u32;
    let mut err = 0u32;
    let mut post_spawn_reap_sum_us: u128 = 0;
    let mut ctor_to_main_sum_ns: i128 = 0;
    let mut main_to_exit_sum_ns: i128 = 0;
    let mut target_total_sum_ns: i128 = 0;
    let mut detach_to_ctor_sum_ns: i128 = 0;
    let mut exit_to_reap_sum_ns: i128 = 0;

    platform::klog(&format!("{}_BEGIN n={}", label, N));
    for i in 0..N {
        match target_startup_cost_one(elf, proc_name) {
            Ok(m) => {
                ok += 1;
                post_spawn_reap_sum_us += m.post_spawn_reap_us as u128;
                ctor_to_main_sum_ns += m.ctor_to_main_ns as i128;
                main_to_exit_sum_ns += m.main_to_exit_ns as i128;
                target_total_sum_ns += m.target_total_ns as i128;
                detach_to_ctor_sum_ns += m.detach_to_ctor_ns as i128;
                exit_to_reap_sum_ns += m.exit_to_reap_ns as i128;
                // Cross-check (not asserted -- just logged for the live
                // analysis): the three parts should sum to
                // post_spawn_reap_us's own window, in nanoseconds.
                let parts_sum_us =
                    (m.detach_to_ctor_ns + m.target_total_ns + m.exit_to_reap_ns) / 1000;
                platform::klog(&format!(
                    "{} n={} detach_to_ctor_us={} ctor_to_main_us={} main_to_exit_us={} target_total_us={} exit_to_reap_us={} post_spawn_reap_us={} parts_sum_us={}",
                    label,
                    i,
                    m.detach_to_ctor_ns / 1000,
                    m.ctor_to_main_ns / 1000,
                    m.main_to_exit_ns / 1000,
                    m.target_total_ns / 1000,
                    m.exit_to_reap_ns / 1000,
                    m.post_spawn_reap_us,
                    parts_sum_us,
                ));
            }
            Err(e) => {
                err += 1;
                platform::klog(&format!("{} n={} FAIL {}", label, i, e));
            }
        }
    }
    platform::klog(&format!("{}_END n={} ok={} err={}", label, N, ok, err));

    if ok > 0 {
        platform::klog(&format!(
            "RESULT: {} PASS n={} ok={} avg_detach_to_ctor_us={:.1} avg_ctor_to_main_us={:.1} avg_main_to_exit_us={:.1} avg_target_total_us={:.1} avg_exit_to_reap_us={:.1} avg_post_spawn_reap_us={:.1}",
            result_letter,
            N,
            ok,
            detach_to_ctor_sum_ns as f64 / ok as f64 / 1000.0,
            ctor_to_main_sum_ns as f64 / ok as f64 / 1000.0,
            main_to_exit_sum_ns as f64 / ok as f64 / 1000.0,
            target_total_sum_ns as f64 / ok as f64 / 1000.0,
            exit_to_reap_sum_ns as f64 / ok as f64 / 1000.0,
            post_spawn_reap_sum_us as f64 / ok as f64,
        ));
    } else {
        platform::klog(&format!("RESULT: {} FAIL n={} ok=0 err={}", result_letter, N, err));
    }
}

// ITEM-034 34.5 (Decision 4, 2026-11-30): a REAL applet's spawn cost, not a
// synthetic C test payload. `sort` is one of the three coreutils applets D7
// (ITEM-065) excludes from the fork-safe set; every loader-spawned command
// (every bin-dir ELF outside the 14-applet fork set, per 34.1) pays
// whatever this measures. Spawns the REAL multicall `coreutils` binary
// (contrib/coreutils, built by the top-level `make` as build/coreutils.elf,
// the same workspace build as psshd/spawn-accept) with argv[0]="sort" --
// the uutils `sort` applet dispatches purely on basename(argv[0])
// (contrib/coreutils/src/main.rs), so no on-console rename/symlink is
// needed; the file can sit anywhere readable.
//
// The bytes are NOT embedded at build time: spawn-accept's build.rs only
// cross-compiles its own small C payloads, and embedding a sibling
// workspace member's own cargo-built binary would need that binary to
// already exist when spawn-accept's OWN build script runs, which `cargo
// build --workspace` does not guarantee (no dependency edge between the
// two crates). Instead the live run script
// (tools/fork-probe/run-34-3-timing.sh) sftps the ALREADY-built
// build/coreutils.elf to SORT_PROBE_PATH before sending this payload; this
// function reads it from disk once, like any other file this process
// might open, and spawns the bytes exactly as case (d) spawns its own
// embedded ELF. A missing file is a loud RESULT: i FAIL, not a silent skip.
//
// Token names below (`SORT_PROBE_*`, `sort_spawn_us=`, `sort_total_us=`)
// are deliberately NOT `SPAWN_BEGIN`/`SPAWN_END`/`spawn_to_running_us=`/
// `seg=`: `extract-34-3-segments.py`'s SCAN_RE matches those substrings
// anywhere in the capture with no case(d)-specific prefix check (by
// design -- its own header: "any seg= token... outside a bracket is
// ignored", which relies on ONLY case (d) ever emitting them). Reusing
// those names would feed this probe's own 30 iterations into case (d)'s
// 200-spawn bracket count and break the extractor's sequence check.
#[cfg(target_vendor = "sie")]
const SORT_PROBE_PATH: &str = "/data/psshd/sort-probe-34-5.elf";
#[cfg(target_vendor = "sie")]
const SORT_PROBE_STDIN: &[u8] = b"banana\napple\ncherry\n";
#[cfg(target_vendor = "sie")]
const SORT_PROBE_EXPECTED_STDOUT: &[u8] = b"apple\nbanana\ncherry\n";

#[cfg(target_vendor = "sie")]
fn sort_real_applet_probe() {
    const N: u32 = 30;

    let sort_elf = match std::fs::read(SORT_PROBE_PATH) {
        Ok(b) => b,
        Err(e) => {
            platform::klog(&format!(
                "RESULT: i FAIL n={} ok=0 missing={} ioerr={}",
                N, SORT_PROBE_PATH, e
            ));
            return;
        }
    };

    let mut okc = 0u32;
    let mut errc = 0u32;
    let mut spawn_us_values: Vec<u128> = Vec::with_capacity(N as usize);
    let mut total_us_sum: u128 = 0;
    // ITEM-034 34.5 (ask-claude.sh --diff review, then corrected after the
    // 2026-11-30 19:46 PST live run): case (d)'s own `post_spawn_reap` is
    // timed from right after the parent closes its copies of the child-
    // side fds to `wait_child` reaping the child alone (dev_null stdio --
    // no real I/O in that window, so the child has usually already run,
    // written nothing, and exited by the time `wait_child` is even
    // called). `sort` needs a real stdin write and a real stdout/stderr
    // drain; the FIRST version of this probe put only `wait_child`'s own
    // time in `reap_us` and assumed THAT was the comparable window -- but
    // `drain_fd` (below) blocks reading the child's stdout until EOF,
    // which only happens once the child has finished its own rtld-init +
    // processing and exited. So almost all of the detach-to-ctor-and-
    // beyond cost lands in `drain_us`, not `reap_us`: the live run showed
    // `sort_drain_us` ~340-355ms vs. `sort_reap_us` ~25.6-26.1ms (just the
    // residual `wait_child` poll after the child had already exited during
    // the drain). `post_spawn_wait_us_sum` is `drain_us + reap_us` --
    // THAT combination is the window actually comparable to case (d)'s
    // `post_spawn_reap` and the h/j-probes' `avg_post_spawn_reap_us`.
    // `sort_feed_us` (tiny, ~20-30us) is logged separately per-iteration.
    let mut post_spawn_wait_us_sum: u128 = 0;
    let wall_t0 = std::time::Instant::now();

    platform::klog(&format!("SORT_PROBE_BEGIN n={}", N));
    for i in 0..N {
        let iter_t0 = std::time::Instant::now();

        let mut io = match StdioSet::new() {
            Ok(s) => s,
            Err(e) => {
                errc += 1;
                platform::klog(&format!(
                    "SORT_PROBE n={} status=stdio_open_err sort_total_us={} err={}",
                    i,
                    iter_t0.elapsed().as_micros(),
                    e
                ));
                continue;
            }
        };

        let spawn_t0 = std::time::Instant::now();
        let spawn_result =
            procspawn::spawn(&sort_elf, &["sort"], &[], "/", "sort", io.child_stdio());
        let spawn_us = spawn_t0.elapsed().as_micros();

        let pid = match spawn_result {
            Ok(pid) => pid,
            Err(e) => {
                errc += 1;
                drop(io);
                platform::klog(&format!(
                    "SORT_PROBE n={} status=spawn_err sort_total_us={} err={:?}",
                    i,
                    iter_t0.elapsed().as_micros(),
                    e
                ));
                continue;
            }
        };

        // The child now holds (via rdup) copies of the three child-side
        // fds; close our copies, feed stdin, close it so the child's
        // `read()` returns 0 -- same shape as `feed_and_drain`, timed
        // separately here (see `reap_us_sum`'s comment above).
        let feed_t0 = std::time::Instant::now();
        for fd in [&mut io.stdin_r, &mut io.stdout_w, &mut io.stderr_w] {
            unsafe { libc::close(*fd) };
            *fd = -1;
        }
        {
            let mut off = 0usize;
            while off < SORT_PROBE_STDIN.len() {
                let n = unsafe {
                    libc::write(
                        io.stdin_w,
                        SORT_PROBE_STDIN[off..].as_ptr() as *const _,
                        SORT_PROBE_STDIN.len() - off,
                    )
                };
                if n <= 0 {
                    break;
                }
                off += n as usize;
            }
        }
        unsafe { libc::close(io.stdin_w) };
        io.stdin_w = -1;
        let feed_us = feed_t0.elapsed().as_micros();

        let drain_t0 = std::time::Instant::now();
        let mut deadline = DrainDeadline::new(pid);
        let out = drain_fd(io.stdout_r, &mut deadline);
        io.stdout_r = -1;
        let err = drain_fd(io.stderr_r, &mut deadline);
        io.stderr_r = -1;
        let drain_us = drain_t0.elapsed().as_micros();

        let reap_t0 = std::time::Instant::now();
        let reap_result = wait_child(pid);
        let reap_us = reap_t0.elapsed().as_micros();

        match reap_result {
            Ok(status) => {
                let total_us = iter_t0.elapsed().as_micros();
                // ITEM-034 34.5 (review): judge correctness on the exit
                // status too, not stdout alone -- a crash or non-zero exit
                // that happens to leave the right bytes already drained
                // must not count as "ok". 0x80 (not 0) is this firmware's
                // raw wait4 status for a clean exit(0) -- live-caught: case
                // (a)'s own `RESULT: a ... wait_status=0x780 exit_code=7`
                // and case (b)'s `clean_status=0x80` both confirm the shape
                // is `(exit_code << 8) | 0x80`, so exit(0) is 0x80, not 0.
                // The first live run (2026-11-30 19:46 PST) hit exactly
                // this: all 30/30 iterations produced the correct sorted
                // bytes with status=0x80 and were still misclassified
                // "mismatch" by a `status == 0` check -- confirmed from the
                // raw klog (every SORT_PROBE_MISMATCH line that run showed
                // status=0x80 and the expected output bytes).
                let correct = status == 0x80 && out == SORT_PROBE_EXPECTED_STDOUT;
                if correct {
                    okc += 1;
                    spawn_us_values.push(spawn_us);
                    total_us_sum += total_us;
                    // See `post_spawn_wait_us_sum`'s doc comment above: the
                    // comparable-to-case-(d) window is drain+reap, not reap
                    // alone, because `drain_fd` above already blocks until
                    // the child exits.
                    post_spawn_wait_us_sum += drain_us + reap_us;
                } else {
                    errc += 1;
                    platform::klog(&format!(
                        "SORT_PROBE_MISMATCH n={} status=0x{:x} out={:?} err={:?}",
                        i, status, out, err
                    ));
                }
                platform::klog(&format!(
                    "SORT_PROBE n={} status={} sort_spawn_us={} sort_feed_us={} sort_drain_us={} sort_reap_us={} sort_total_us={}",
                    i,
                    if correct { "ok" } else { "mismatch" },
                    spawn_us,
                    feed_us,
                    drain_us,
                    reap_us,
                    total_us
                ));
            }
            Err(e) => {
                errc += 1;
                platform::klog(&format!(
                    "SORT_PROBE n={} status=reap_err sort_total_us={} err={}",
                    i,
                    iter_t0.elapsed().as_micros(),
                    e
                ));
            }
        }
    }
    let wall = wall_t0.elapsed();
    platform::klog(&format!("SORT_PROBE_END n={} ok={} err={}", N, okc, errc));

    if okc > 0 {
        spawn_us_values.sort_unstable();
        let n = spawn_us_values.len();
        let median_us = if n % 2 == 0 {
            (spawn_us_values[n / 2 - 1] + spawn_us_values[n / 2]) as f64 / 2.0
        } else {
            spawn_us_values[n / 2] as f64
        };
        let avg_us: f64 = spawn_us_values.iter().sum::<u128>() as f64 / okc as f64;
        let end_to_end_avg_us = total_us_sum as f64 / okc as f64;
        let post_spawn_wait_avg_us = post_spawn_wait_us_sum as f64 / okc as f64;
        platform::klog(&format!(
            "RESULT: i PASS n={} ok={} err={} spawn_to_running_median_us={:.1} spawn_to_running_avg_us={:.1} sort_post_spawn_wait_avg_us={:.1} end_to_end_avg_us={:.1} wall={}ms",
            N, okc, errc, median_us, avg_us, post_spawn_wait_avg_us, end_to_end_avg_us, wall.as_millis()
        ));
    } else {
        platform::klog(&format!("RESULT: i FAIL n={} ok=0 err={}", N, errc));
    }
}

// --- Parent-side stdio plumbing -----------------------------------------
//
// Three pipes per spawn: one for the child's stdin (parent writes), one
// each for stdout and stderr (parent reads). After spawn's rdup+dup2
// into the child, the parent closes its copies of the child-side fds.

#[cfg(target_vendor = "sie")]
struct StdioSet {
    // Parent-side keep-ends (what the parent reads/writes).
    stdin_w: libc::c_int,
    stdout_r: libc::c_int,
    stderr_r: libc::c_int,
    // Child-side ends (handed to spawn as `[0,1,2]`).
    stdin_r: libc::c_int,
    stdout_w: libc::c_int,
    stderr_w: libc::c_int,
}

#[cfg(target_vendor = "sie")]
impl StdioSet {
    // Both constructors fill an all-`-1` set one fd at a time, so a
    // failure part-way returns early and `Drop` closes what was opened
    // (#41.3: no leaked pipe ends when the 2nd or 3rd open fails).
    fn empty() -> Self {
        StdioSet {
            stdin_w: -1,
            stdout_r: -1,
            stderr_r: -1,
            stdin_r: -1,
            stdout_w: -1,
            stderr_w: -1,
        }
    }

    fn new() -> Result<Self, String> {
        let mut set = StdioSet::empty();
        (set.stdin_r, set.stdin_w) = make_pipe()?;
        (set.stdout_r, set.stdout_w) = make_pipe()?;
        (set.stderr_r, set.stderr_w) = make_pipe()?;
        Ok(set)
    }

    /// A no-pipes stdio using `/dev/null` (R/W) for all three slots.
    /// Cheaper than six real pipes when the case doesn't need output.
    /// The "parent-keep" side stays -1 so Drop closes nothing twice;
    /// only the child-side ends carry fds.
    fn dev_null_rw() -> Result<Self, String> {
        let mut set = StdioSet::empty();
        set.stdin_r = open_devnull(libc::O_RDONLY)?;
        set.stdout_w = open_devnull(libc::O_WRONLY)?;
        set.stderr_w = open_devnull(libc::O_WRONLY)?;
        Ok(set)
    }

    fn child_stdio(&self) -> [libc::c_int; 3] {
        [self.stdin_r, self.stdout_w, self.stderr_w]
    }
}

#[cfg(target_vendor = "sie")]
impl Drop for StdioSet {
    fn drop(&mut self) {
        for fd in [
            self.stdin_w, self.stdout_r, self.stderr_r,
            self.stdin_r, self.stdout_w, self.stderr_w,
        ] {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
    }
}

#[cfg(target_vendor = "sie")]
fn make_pipe() -> Result<(libc::c_int, libc::c_int), String> {
    let mut p = [0i32; 2];
    let r = unsafe { libc::pipe(p.as_mut_ptr()) };
    if r != 0 {
        return Err(format!("pipe() failed errno={}", errno()));
    }
    Ok((p[0], p[1]))
}

#[cfg(target_vendor = "sie")]
fn open_devnull(flags: libc::c_int) -> Result<libc::c_int, String> {
    let path = b"/dev/null\0";
    let fd = unsafe { libc::open(path.as_ptr() as *const _, flags) };
    if fd < 0 {
        return Err(format!("open(/dev/null) failed errno={}", errno()));
    }
    Ok(fd)
}

#[cfg(target_vendor = "sie")]
fn errno() -> i32 {
    unsafe { *libc::__error() }
}

/// Spawn, drain stdout+stderr, reap. No stdin data is written.
#[cfg(target_vendor = "sie")]
fn run_captured(
    elf: &[u8],
    argv: &[&str],
    env: &[&str],
    cwd: &str,
) -> Result<(libc::c_int, Vec<u8>, Vec<u8>), String> {
    run_captured_with_stdin(elf, argv, env, cwd, &[])
}

/// Spawn, write `stdin_bytes` to the child's stdin, drain stdout and
/// stderr, reap. Returns `(wait4 status, stdout, stderr)`.
#[cfg(target_vendor = "sie")]
fn run_captured_with_stdin(
    elf: &[u8],
    argv: &[&str],
    env: &[&str],
    cwd: &str,
    stdin_bytes: &[u8],
) -> Result<(libc::c_int, Vec<u8>, Vec<u8>), String> {
    let mut io = StdioSet::new()?;
    let pid = procspawn::spawn(elf, argv, env, cwd, argv.first().copied().unwrap_or(""), io.child_stdio())
        .map_err(|e: SpawnError| format!("spawn failed: {:?}", e))?;
    feed_and_drain(&mut io, pid, stdin_bytes)
}

/// Close the parent's copies of the child-side fds, feed `stdin_bytes` to
/// the child then close its stdin so `read()` returns 0, drain stdout and
/// stderr to EOF (or the shared drain deadline), reap, and return `(wait4
/// status, stdout, stderr)`. Split out of `run_captured_with_stdin`
/// (ITEM-034 34.5) so `sort_real_applet_probe` can time `spawn_to_running`
/// on its own `Instant` pair around `procspawn::spawn` (case (d)'s own
/// pattern) while reusing this same post-spawn I/O handling, rather than
/// duplicating it.
#[cfg(target_vendor = "sie")]
fn feed_and_drain(
    io: &mut StdioSet,
    pid: libc::pid_t,
    stdin_bytes: &[u8],
) -> Result<(libc::c_int, Vec<u8>, Vec<u8>), String> {
    // The child now holds (via rdup) copies of the three child-side fds.
    // Close our copies so the child sees EOFs correctly.
    for fd in [&mut io.stdin_r, &mut io.stdout_w, &mut io.stderr_w] {
        unsafe { libc::close(*fd) };
        *fd = -1;
    }

    // Feed stdin then close so the child's `read()` returns 0.
    if !stdin_bytes.is_empty() {
        let mut off = 0usize;
        while off < stdin_bytes.len() {
            let n = unsafe {
                libc::write(
                    io.stdin_w,
                    stdin_bytes[off..].as_ptr() as *const _,
                    stdin_bytes.len() - off,
                )
            };
            if n <= 0 {
                break;
            }
            off += n as usize;
        }
    }
    unsafe { libc::close(io.stdin_w) };
    io.stdin_w = -1;

    // Drain stdout and stderr sequentially. The pipes are kernel-buffered;
    // small payloads fit without an interleaved drain (the matrix outputs
    // are all under a few hundred bytes). Both drains share one deadline
    // (#41.6 F9): a hung or trace-stopped child is SIGKILLed at
    // DRAIN_KILL_MS, and the drain gives up at DRAIN_HARD_MS even if a
    // write end stays open, so spawn-accept never pins the child and its
    // pipes. `wait_child` then reaps as before.
    let mut deadline = DrainDeadline::new(pid);
    let out = drain_fd(io.stdout_r, &mut deadline);
    io.stdout_r = -1;
    let err = drain_fd(io.stderr_r, &mut deadline);
    io.stderr_r = -1;

    let status = wait_child(pid)?;
    Ok((status, out, err))
}

/// The shared bound on one child's stdout+stderr drain (#41.6 F9).
#[cfg(target_vendor = "sie")]
struct DrainDeadline {
    pid: libc::pid_t,
    start: std::time::Instant,
    killed: bool,
}

#[cfg(target_vendor = "sie")]
impl DrainDeadline {
    /// Past this, the child is SIGKILLed (same bound as `wait_child`'s
    /// SOFT_MS); its write ends then close unless a grandchild holds them.
    const KILL_MS: u64 = 10_000;
    /// Past this, the drain gives up with the write end still open.
    const HARD_MS: u64 = 15_000;

    fn new(pid: libc::pid_t) -> Self {
        Self { pid, start: std::time::Instant::now(), killed: false }
    }

    /// `drain_until`'s stop test: SIGKILL once at KILL_MS, stop at HARD_MS.
    fn expired(&mut self) -> bool {
        let ms = self.start.elapsed().as_millis() as u64;
        if !self.killed && ms >= Self::KILL_MS {
            self.killed = true;
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            platform::klog(&format!(
                "drain_fd: pid={} output not closed after {}ms; SIGKILL sent",
                self.pid, ms
            ));
        }
        ms >= Self::HARD_MS
    }
}

/// Read up to one byte from `fd` and report whether it was the 0xC3
/// marker `fdwrite.c` writes. `O_NONBLOCK` is set on `fd` first (ask-
/// claude.sh --diff review, 2026-12-01: the caller's child is already
/// reaped by this point in the ordinary case, but `feed_and_drain`'s own
/// drain can give up at `DrainDeadline::HARD_MS` with a write end still
/// technically open -- e.g. a grandchild holding it -- so a plain
/// blocking `read` here was not actually guaranteed non-blocking, only
/// very likely so). `EAGAIN`/`EWOULDBLOCK` reads as "no marker", same as
/// an immediate EOF.
#[cfg(target_vendor = "sie")]
fn read_one_marker(fd: libc::c_int) -> bool {
    unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
    let mut buf = [0u8; 1];
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, 1) };
    n == 1 && buf[0] == 0xC3
}

/// Read `fd` to EOF (or until `deadline` expires), then close it.
#[cfg(target_vendor = "sie")]
fn drain_fd(fd: libc::c_int, deadline: &mut DrainDeadline) -> Vec<u8> {
    let mut buf = Vec::<u8>::new();
    let end = platform::process::drain_until(
        fd,
        std::time::Duration::from_millis(25),
        || deadline.expired(),
        |chunk| buf.extend_from_slice(chunk),
    );
    if !matches!(end, platform::process::DrainEnd::Eof) {
        platform::klog(&format!("drain_fd: fd={} ended {:?}", fd, end));
    }
    unsafe { libc::close(fd) };
    buf
}

/// Reap `pid` with a bounded WNOHANG poll.
///
/// Uses `libc::waitpid` (semantically `wait4(..., NULL)`) because the
/// versioned `wait4@FBSD_1.0` libc symbol is absent from the SDK's
/// `libkernel_web.sprx` on this target.
///
/// Firmware 13.60 quirk (observed on the ITEM-032 live run): when the
/// child dies from an unhandled SIGSEGV the console's Syscore coredump
/// handler intercepts the crash, spawns a `coredump.elf` helper to
/// read the process's memory, and then reaps the zombie itself, so the
/// parent's own blocking `waitpid` never returns. Spec section 11 (b)
/// says a crashed child reaches the parent as raw `wait4` status
/// `0x80` ("WIFEXITED, code 0 -- the firmware's WCOREFLAG quirk"); on
/// this run, where Syscore has already collected the zombie, the
/// `waitpid` call surfaces that outcome as `ECHILD` (no such child) or
/// `kill(pid, 0)` reports `ESRCH` (pid gone). Either observation is
/// treated as the spec's `0x80`, so the driver can continue the
/// matrix instead of hanging forever.
///
/// Timing budget: a normal exit is observed within milliseconds, so
/// the poll interval stays short. After `SOFT_MS` with no progress a
/// `SIGKILL` is sent so a trace-stopped child is torn down by the
/// kernel; after `HARD_MS` the function synthesizes `0x80` if the pid
/// is gone, or returns an error if the pid is somehow still present.
#[cfg(target_vendor = "sie")]
fn wait_child(pid: libc::pid_t) -> Result<libc::c_int, String> {
    const POLL_MS: u64 = 25;
    const SOFT_MS: u64 = 10_000;
    const HARD_MS: u64 = 30_000;

    let start = std::time::Instant::now();
    let mut kill_sent = false;
    loop {
        let mut status: libc::c_int = 0;
        let r = unsafe {
            libc::waitpid(pid, &mut status as *mut _, libc::WNOHANG)
        };
        if r == pid {
            return Ok(status);
        }
        if r < 0 {
            let e = errno();
            if e == libc::ECHILD {
                // Child has been reaped by someone else (Syscore on a
                // crashed child, typically). Per spec section 11 (b),
                // report this as the `0x80` observation.
                platform::klog(&format!(
                    "wait_child: pid={} already reaped (ECHILD); synth status=0x80",
                    pid
                ));
                return Ok(0x80);
            }
            return Err(format!("waitpid(pid={}) failed errno={}", pid, e));
        }
        // r == 0: pid still present, not yet collectable.
        std::thread::sleep(std::time::Duration::from_millis(POLL_MS));

        let elapsed_ms = start.elapsed().as_millis() as u64;
        if !kill_sent && elapsed_ms >= SOFT_MS {
            // The child has been stuck too long: Syscore may have
            // left it trace-stopped mid-coredump, or the payload is
            // in an infinite loop. SIGKILL so the kernel tears it
            // down; the next WNOHANG waitpid should then succeed.
            kill_sent = true;
            unsafe { libc::kill(pid, libc::SIGKILL) };
            platform::klog(&format!(
                "wait_child: pid={} still present after {}ms; SIGKILL sent",
                pid, elapsed_ms
            ));
        }
        if elapsed_ms >= HARD_MS {
            // Final fallback: is the pid actually gone? If yes,
            // treat the outcome as spec section 11 (b)'s 0x80
            // observation so the matrix can continue.
            let k = unsafe { libc::kill(pid, 0) };
            if k < 0 && errno() == libc::ESRCH {
                platform::klog(&format!(
                    "wait_child: pid={} gone (ESRCH) but unreapable; synth status=0x80",
                    pid
                ));
                return Ok(0x80);
            }
            return Err(format!(
                "waitpid(pid={}) timed out after {}ms (pid still present)",
                pid, elapsed_ms
            ));
        }
    }
}

/// True if the last two bytes of `buf` are the stderr status sentinel
/// (0xA5) followed by a status code (we only check the sentinel here).
#[cfg(target_vendor = "sie")]
fn tail_sentinel(buf: &[u8]) -> bool {
    buf.len() >= 2 && buf[buf.len() - 2] == 0xA5
}
