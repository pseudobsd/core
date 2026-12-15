// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! dynlib-probe -- ITEM-124.7 (shared by 124.2 and #118.4; runs before
//! either). Live probe of raw PS5 syscalls 591 (`sys_dynlib_dlsym`), 592
//! (`sys_dynlib_get_list`) and 593 (`sys_dynlib_get_info`), modelled on
//! `tools/syscall-probe`.
//!
//! Numbers and prototypes (**Checked**): `docs/clean-room/
//! import-resolution.md` section 2c cites a Wayback snapshot of
//! psdevwiki.com's PS4-era `ps4/Syscalls` page. The dev repo's own
//! private copy of the PS5 wiki's Syscalls page (not exported)
//! independently confirms the same three numbers for THIS console's
//! firmware range: table rows `0x24f`/`0x250`/`0x251` = decimal
//! 591/592/593 for `sys_dynlib_dlsym`/`sys_dynlib_get_list`/
//! `sys_dynlib_get_info`, and `0x257` = 599 for
//! `sys_dynlib_process_needed_and_relocate`, matching this project's
//! already-Checked 599 (`docs/spawn-mechanism.md` section 4.2) exactly.
//! 594 (`sys_dynlib_load_prx`, `0x252`) is excluded from this probe
//! entirely, per this row's own scope.
//!
//! **Expected finding, not a probe defect:** the PS5 wiki's
//! Vulnerabilities page, section "dlsym syscall removed" (10.16.1) says
//! the raw `sys_dynlib_dlsym` syscall has been disabled since PS5 System
//! Software 5.00; the sceKernelDlsym *wrapper* (reached through a
//! library's own linked call, not the bare syscall instruction) is said
//! to still work. This console (the PS5, firmware 13.60 -- `docs/
//! spawn-mechanism.md` line 154) is well past 5.00, so a clean
//! EPERM/ENOSYS (or any other failure) on every 591 case is itself the
//! answer this row asks for: "if 591 fails, 124.2 and #118.4 say so and
//! name what needs a new design" (ITEM-124.md row 124.7). This probe
//! never concludes "591 doesn't work" from one failure mode alone --
//! each case records the raw return/errno across every candidate handle,
//! so a handle problem (wrong handle) is distinguishable from a blanket
//! policy denial (same errno on every handle) or a missing symbol.
//!
//! **Handles** (**Checked**): `0x1` is this process's own main module
//! (`docs/records/exec-crash-52.md` lines 554-555); `0x2001` is
//! `libkernel_web.sprx`'s fallback handle (same lines;
//! `src/platform/procspawn/constants.rs::DYNLIB_HANDLE_FALLBACK`). Those
//! two alone do NOT reach `libSceLibcInternal` or `libSceNet` (that repo's
//! own live probe shows `libSceLibcInternal`'s `setenv` resolves only
//! through a per-library handle the GPL `kernel_dynlib_handle` helper
//! produces -- not available to this clean-room probe, and `594`/
//! `sys_dynlib_load_prx` is excluded here too). So this probe calls 592
//! first to discover every handle this process's own module list
//! actually holds, and tries 591 against ALL of them (plus the two
//! Checked constants) for each target symbol -- an empirical handle
//! search, not a guess.
//!
//! **Ground truth for the address comparison:** rather than risk a
//! second, less-reliable `dlopen`/`dlsym` round trip through the SDK's
//! own dlfcn in a standalone elfldr-launched payload (not proven
//! reliable outside this repo's own loader-parented launches), this
//! probe takes the address of its own already-linked `libc::{setenv,
//! socket, getdtablesize, malloc}` imports directly -- these are the
//! exact addresses the SDK's own rtld resolved for this ELF's `GLOB_DAT`
//! relocations at load time, which is "the SDK's answer" the row's DoD
//! asks for.
//!
//! **Target symbols** (one per library the row names, plus malloc):
//! `setenv` (`libSceLibcInternal`, live-proven exported: `docs/records/
//! exec-crash-52.md` line 263's `dlsym(libSceLibcInternal.sprx, setenv) =
//! Some(...)`), `socket` (`libSceNet`, per `docs/clean-room/
//! import-resolution.md` section 2a's own suggestion), `getdtablesize`
//! (`libkernel_web`, live-proven exported: `src/platform/fds.rs` lines
//! 11-13), `malloc` (library unspecified -- a former `crt1.o` libc
//! function per ITEM-124's Context).
//!
//! **593's raw bytes** are dumped unparsed for one module (handle
//! `0x1`): the real `SceDbgModuleInfo` layout is GPL/unconfirmed (`docs/
//! clean-room/import-resolution.md` section 2b), so this probe never
//! decodes a field -- only observes raw bytes, same discipline as that
//! doc's own "two-role method" (an observation, not a read of forbidden
//! source). The output buffer is one full `PAGE_SIZE` (`src/platform/
//! procspawn/constants.rs::PAGE_SIZE`, 0x4000); since it is genuinely
//! unknown whether offset 0 is a caller-filled size field the kernel
//! validates, this probe tries BOTH a zeroed buffer and one preset with
//! its own size in the first 8 bytes, and reports each attempt
//! separately, rather than betting on one guess and reading a resulting
//! EINVAL as "593 doesn't work." A cheaper pass (593, sized preset,
//! printable-ASCII strings only, no full dump) also runs over every
//! handle 592 discovered plus the two Checked fallbacks, purely so a
//! later reader can see which handle maps to which `.sprx` name -- the
//! per-symbol 591 cases below only report whichever handle resolved
//! first, not an identity for every handle tried.
//!
//! **Call order:** 592, then 593 (both the one-module dump and the
//! handle scan), THEN the 591 cases (per-symbol, then the negative
//! control). If a disabled raw `sys_dynlib_dlsym` traps the process
//! instead of cleanly erroring (a real possibility per 10.16.1 above),
//! this order means the 592/593 evidence is already flushed before any
//! 591 call runs, not lost with it.
//!
//! **Open design question this probe cannot settle alone:** whether raw
//! 591 accepts a bare NID the way `nid_of` computes it, or needs a
//! versioned `"<nid>#<libid>#<modid>"` form -- `docs/clean-room/
//! import-resolution.md` does not say, and a clean failure on every
//! handle in both name and bare-NID mode cannot distinguish "591 is
//! disabled on this firmware" from "the symbol-string form is wrong."
//! Recorded here rather than guessed at; see the row's own report for
//! how the live result reads on this.
//!
//! **Output:** stdout AND `/data/psshd/dynlib-probe-result.txt` (same tee
//! pattern as `tools/syscall-probe`). One klog line per CASE; a raw
//! per-handle/per-mode attempt is a `detail` line, written to the result
//! file and stdout only (never klog, to keep klog capture bounded --
//! there can be dozens of these). Because every line is written and
//! flushed immediately as each case runs, a crash partway through still
//! leaves a partial result file that pinpoints exactly which case it
//! died on -- itself diagnostic evidence if 591 turns out to trap rather
//! than cleanly error.
//!
//! Never injects a syscall into another process (that is #118.4's job,
//! not this probe's); never calls 594.

#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

use sha1::{Digest, Sha1};
use std::ffi::{c_int, c_void, CString};
use std::io::{self, Write};
use std::process::ExitCode;

/// PS5 syscall numbers (Checked; see module doc).
const SYS_DYNLIB_DLSYM: c_int = 591;
const SYS_DYNLIB_GET_LIST: c_int = 592;
const SYS_DYNLIB_GET_INFO: c_int = 593;

/// Guaranteed handles (Checked; see module doc). Every other handle this
/// probe tries comes from a live 592 call.
const HANDLE_MAIN: i32 = 0x1;
const HANDLE_FALLBACK: i32 = 0x2001;

/// Console page size (`src/platform/procspawn/constants.rs::PAGE_SIZE`,
/// spec section 3.3) -- used only as a generous upper bound for 593's
/// unknown-layout output buffer, never to assert a field layout.
const PAGE_SIZE: usize = 0x4000;

/// Cap on how many module handles 592 is asked to report. Real module
/// counts on this console are a few dozen at most; this is a generous
/// buffer size, not a value taken from any GPL-sourced struct.
const MAX_MODULES: usize = 128;

/// NID suffix (psdevwiki.com `ps4/Keys` "PS4 NID default_suffix", Wayback
/// snapshot cited in `docs/clean-room/import-resolution.md` section 2a).
const NID_SUFFIX: [u8; 16] = [
    0x51, 0x8D, 0x64, 0xA6, 0x35, 0xDE, 0xD8, 0xC1, 0xE6, 0xB0, 0x39, 0xB1, 0xC3, 0xE5, 0x52, 0x30,
];

/// Base64 alphabet used for NID encoding: standard `A-Za-z0-9+`, but
/// position 63 is `-` instead of `/` (`docs/clean-room/
/// import-resolution.md` section 2a step 5).
const NID_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-";

/// Computes an 11-character NID for `name`: SHA-1(name + suffix), the
/// first 8 digest bytes byte-reversed, then base64 (alt alphabet above)
/// with the trailing padding dropped. Algorithm per `docs/clean-room/
/// import-resolution.md` section 2a, reproduced there against four real
/// `libkernel` NIDs; this module's own test below reproduces the same
/// four, independently of that doc's Python reproduction.
fn nid_of(name: &str) -> String {
    let mut data = Vec::with_capacity(name.len() + NID_SUFFIX.len());
    data.extend_from_slice(name.as_bytes());
    data.extend_from_slice(&NID_SUFFIX);
    let digest = Sha1::digest(&data);
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&digest[..8]);
    first8.reverse();
    let mut out = String::with_capacity(11);
    push_b64_group(first8[0], first8[1], first8[2], 4, &mut out);
    push_b64_group(first8[3], first8[4], first8[5], 4, &mut out);
    push_b64_group(first8[6], first8[7], 0, 3, &mut out);
    out
}

/// Encodes up to 3 input bytes (a missing trailing byte counts as 0, same
/// as standard base64's zero-padded final partial group) into `chars`
/// base64 characters (3 or 4 of the normal 4; the `=` padding character
/// itself is never emitted).
fn push_b64_group(b0: u8, b1: u8, b2: u8, chars: usize, out: &mut String) {
    let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
    for i in 0..chars {
        let shift = 18 - 6 * i;
        out.push(NID_ALPHABET[((n >> shift) & 0x3F) as usize] as char);
    }
}

#[cfg(test)]
mod tests {
    use super::nid_of;

    // Reproduces docs/clean-room/import-resolution.md section 2a's four
    // known libkernel NIDs (src/platform/procspawn/constants.rs), from
    // this crate's own implementation -- independent of that doc's own
    // Python reproduction.
    #[test]
    fn known_nids_reproduce() {
        assert_eq!(nid_of("getpid"), "HoLVWNanBBc");
        assert_eq!(nid_of("pipe"), "-Jp7F+pXxNg");
        assert_eq!(nid_of("sceKernelGetProcParam"), "959qrazPIrg");
        assert_eq!(nid_of("environ"), "+2thxYZ4syk");
    }
}

/// Path the probe tees its full output to (`tools/syscall-probe`'s own
/// convention), so a standalone elfldr launch (whose stdout goes to
/// `/dev/deci_stdout`) can be read back over the maintenance shell.
const RESULT_PATH: &str = "/data/psshd/dynlib-probe-result.txt";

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
    "host-build (no console)".to_string()
}

fn errno_now() -> c_int {
    // FreeBSD libc: __error() returns a per-thread int*.
    unsafe { *libc::__error() }
}

/// One CASE result line: klog'd (one per case, kept bounded) and written
/// to stdout + the result file.
fn report(out: &mut impl Write, tag: &str, extra: &str) {
    let line = format!("dynlib-probe: {tag} {extra}");
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
    klog(&line);
}

/// One raw per-handle/per-mode attempt: stdout + the result file only,
/// never klog -- there can be dozens of these per case.
fn detail(out: &mut impl Write, line: &str) {
    let _ = writeln!(out, "dynlib-probe: detail {line}");
    let _ = out.flush();
}

/// Raw syscall 591: resolve `symbol` against `handle`. Returns
/// `(ret, errno, resolved address)`.
fn dynlib_dlsym(handle: i32, symbol: &CString) -> (i64, c_int, u64) {
    let mut addrp: *mut c_void = std::ptr::null_mut();
    // `as _` on the syscall number (not the variadic args after it) lets
    // this match whichever of `c_int`/`c_long` the target's own `libc::
    // syscall` declares for `num` -- same pattern as tools/syscall-probe.
    let ret = unsafe {
        libc::syscall(
            SYS_DYNLIB_DLSYM as _,
            handle as i64,
            symbol.as_ptr(),
            &mut addrp as *mut _,
        )
    } as i64;
    let errno = if ret != 0 { errno_now() } else { 0 };
    (ret, errno, addrp as u64)
}

/// Raw syscall 592: list this process's loaded module handles. Returns
/// `(ret, errno, handles found)` -- the handle vec is empty on any
/// failure (never trusts `pActualNum` when `ret != 0`).
fn dynlib_get_list() -> (i64, c_int, Vec<i32>) {
    let mut buf = vec![0i32; MAX_MODULES];
    let mut actual: usize = 0;
    let ret = unsafe {
        libc::syscall(
            SYS_DYNLIB_GET_LIST as _,
            buf.as_mut_ptr(),
            buf.len() as i64,
            &mut actual as *mut _,
        )
    } as i64;
    let errno = if ret != 0 { errno_now() } else { 0 };
    let n = if ret == 0 { actual.min(buf.len()) } else { 0 };
    buf.truncate(n);
    (ret, errno, buf)
}

/// Raw syscall 593: dump `handle`'s info into a generous, zeroed,
/// unknown-layout buffer -- never parsed as a struct (see module doc).
/// `preset_size8`: if `true`, the first 8 bytes are preset to the
/// buffer's own size before the call (some Orbis info structs lead with
/// a caller-filled size the kernel validates before copying out); if
/// `false`, the buffer stays all zero. Pi review of 124.7's diff flagged
/// that a wrong guess either way could produce a uniform EINVAL that
/// looks like "593 doesn't work" when only the size-field guess was
/// wrong -- this probe tries both presets and reports each separately
/// rather than betting on one.
/// Returns `(ret, errno, the full buffer)`.
fn dynlib_get_info(handle: i32, preset_size8: bool) -> (i64, c_int, Vec<u8>) {
    let mut buf = vec![0u8; PAGE_SIZE];
    if preset_size8 {
        buf[0..8].copy_from_slice(&(PAGE_SIZE as u64).to_le_bytes());
    }
    let ret = unsafe { libc::syscall(SYS_DYNLIB_GET_INFO as _, handle as i64, buf.as_mut_ptr()) } as i64;
    let errno = if ret != 0 { errno_now() } else { 0 };
    (ret, errno, buf)
}

/// One (symbol, expected-library, SDK-bound-address) case: try 591 by
/// plain name and by NID against every candidate handle, and compare the
/// first resolved address against `sdk_addr`. Every handle is tried (the
/// loop never stops early on a hit) so a disagreement between handles is
/// still visible in the detail lines and in this case's own distinct-
/// address tally, not just the first hit.
fn case_dlsym_symbol(
    out: &mut impl Write,
    tag: &str,
    symbol: &str,
    library_label: &str,
    sdk_addr: u64,
    handles: &[i32],
) {
    let name_c = CString::new(symbol).expect("symbol has no interior NUL");
    let nid = nid_of(symbol);
    let nid_c = CString::new(nid.clone()).expect("nid has no interior NUL");

    let mut hits: Vec<(i32, &'static str, i64, c_int, u64)> = Vec::new();
    let mut last: (i64, c_int) = (0, 0);
    for &h in handles {
        let (ret, errno, addr) = dynlib_dlsym(h, &name_c);
        detail(
            out,
            &format!(
                "{tag} handle=0x{h:x} mode=name sym={symbol} ret={ret} errno={errno} addr=0x{addr:x}"
            ),
        );
        if ret == 0 && addr != 0 {
            hits.push((h, "name", ret, errno, addr));
        }

        let (ret2, errno2, addr2) = dynlib_dlsym(h, &nid_c);
        detail(
            out,
            &format!(
                "{tag} handle=0x{h:x} mode=nid nid={nid} ret={ret2} errno={errno2} addr=0x{addr2:x}"
            ),
        );
        last = (ret2, errno2);
        if ret2 == 0 && addr2 != 0 {
            hits.push((h, "nid", ret2, errno2, addr2));
        }
    }

    let mut distinct_addrs: Vec<u64> = hits.iter().map(|h| h.4).collect();
    distinct_addrs.sort_unstable();
    distinct_addrs.dedup();

    match hits.first() {
        Some(&(h, mode, ret, errno, addr)) => {
            let verdict = if addr == sdk_addr {
                "verdict=match"
            } else {
                "verdict=resolved-but-address-differs(NOTE: sdk_addr is this ELF's own already-linked import address, which could itself be a PLT/trampoline stub rather than the library's real export -- a mismatch alone does not prove 591 resolved wrong)"
            };
            report(
                out,
                tag,
                &format!(
                    "symbol={symbol} library={library_label} handle=0x{h:x} mode={mode} ret={ret} errno={errno} addr=0x{addr:x} sdk_addr=0x{sdk_addr:x} hits={} distinct_addrs={} {verdict}",
                    hits.len(),
                    distinct_addrs.len()
                ),
            );
        }
        None => {
            report(
                out,
                tag,
                &format!(
                    "symbol={symbol} library={library_label} ret={} errno={} addr=0x0 sdk_addr=0x{sdk_addr:x} verdict=no-handle-resolved(tried {} handles via name+NID; see detail lines; expected per the PS5 wiki's Vulnerabilities page 10.16.1 if 591 is disabled on this firmware, OR the bare name/NID form is wrong -- docs/clean-room/import-resolution.md does not confirm whether raw 591 wants a plain NID or a versioned \"NID#libid#modid\" form; this probe cannot distinguish the two from a clean failure alone)",
                    last.0,
                    last.1,
                    handles.len()
                ),
            );
        }
    }
}

/// Negative control: a symbol name that cannot exist anywhere.
fn case_dlsym_missing(out: &mut impl Write, handles: &[i32]) {
    const TAG: &str = "case5_dlsym_missing_591";
    let symbol = "psshd_dynlib_probe_no_such_symbol_zzz9";
    let name_c = CString::new(symbol).expect("literal has no interior NUL");
    let mut any_success = false;
    let mut last: (i64, c_int) = (0, 0);
    for &h in handles {
        let (ret, errno, addr) = dynlib_dlsym(h, &name_c);
        detail(
            out,
            &format!("{TAG} handle=0x{h:x} mode=name sym={symbol} ret={ret} errno={errno} addr=0x{addr:x}"),
        );
        last = (ret, errno);
        if ret == 0 && addr != 0 {
            any_success = true;
        }
    }
    let verdict = if any_success {
        "verdict=UNEXPECTED-resolved(negative control should fail)"
    } else {
        "verdict=control-ok(correctly-failed)"
    };
    report(out, TAG, &format!("symbol={symbol} ret={} errno={} {verdict}", last.0, last.1));
}

/// Case 6: 592 `sys_dynlib_get_list`. Returns the discovered handles so
/// the dlsym cases above can try all of them.
fn case_get_list(out: &mut impl Write) -> Vec<i32> {
    const TAG: &str = "case6_get_list_592";
    let (ret, errno, handles) = dynlib_get_list();
    let list_str = handles.iter().map(|h| format!("0x{h:x}")).collect::<Vec<_>>().join(",");
    let verdict = if ret == 0 { "verdict=got-list" } else { "verdict=call-failed" };
    report(
        out,
        TAG,
        &format!("ret={ret} errno={errno} count={} handles=[{list_str}] {verdict}", handles.len()),
    );
    handles
}

/// Extracts printable-ASCII runs of at least `min_len` bytes from `buf` --
/// an observation of raw bytes (e.g. a `.sprx` basename that happens to be
/// visible), never a claim about where in the struct it lives.
fn extract_strings(buf: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in buf {
        if b.is_ascii_graphic() || b == b' ' {
            cur.push(b as char);
        } else {
            if cur.len() >= min_len {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        out.push(cur);
    }
    out
}

/// Case 7: 593 `sys_dynlib_get_info` for one module (`handle`, per this
/// row's own DoD: "dumped for one module"). Tries BOTH a zero buffer and
/// a buffer preset with its own size in the first 8 bytes (module doc:
/// a wrong guess either way could read as a uniform EINVAL), dumps the
/// first 256 raw bytes of whichever call(s) succeed as hex, never parsed
/// as a struct (see module doc).
fn case_get_info(out: &mut impl Write, handle: i32) {
    for (tag, preset) in [("case7a_get_info_593_zero", false), ("case7b_get_info_593_sized", true)] {
        let (ret, errno, buf) = dynlib_get_info(handle, preset);
        let dumped = buf.len().min(256);
        let nonzero = buf.iter().filter(|&&b| b != 0).count();
        report(
            out,
            tag,
            &format!(
                "handle=0x{handle:x} preset_size8={preset} ret={ret} errno={errno} buflen={} nonzero_bytes={nonzero}",
                buf.len()
            ),
        );
        if ret == 0 {
            for chunk_start in (0..dumped).step_by(16) {
                let end = (chunk_start + 16).min(dumped);
                let hex: Vec<String> = buf[chunk_start..end].iter().map(|b| format!("{b:02x}")).collect();
                detail(out, &format!("{tag} +0x{chunk_start:04x}: {}", hex.join(" ")));
            }
            let strings = extract_strings(&buf, 4);
            detail(out, &format!("{tag} strings={strings:?}"));
        }
    }
}

/// Case 7c: a lightweight pass of 593 (sized preset) over EVERY candidate
/// handle, printable-ASCII strings only (no full hex dump -- this row's
/// DoD asks for a full raw dump of only one module; every other handle
/// gets this cheaper scan). This is what actually lets a later reader
/// tell which handle is which library -- the per-symbol 591 cases below
/// only report whichever handle resolved first, not what each handle IS.
fn case_get_info_handle_scan(out: &mut impl Write, handles: &[i32]) {
    const TAG: &str = "case7c_get_info_593_handle_scan";
    for &h in handles {
        let (ret, errno, buf) = dynlib_get_info(h, true);
        let strings = if ret == 0 { extract_strings(&buf, 4) } else { Vec::new() };
        detail(out, &format!("{TAG} handle=0x{h:x} ret={ret} errno={errno} strings={strings:?}"));
    }
}

fn run_probe(out: &mut impl Write) {
    let fw = fw_version_hex();
    let pid = unsafe { libc::getpid() };
    let _ = writeln!(out, "dynlib-probe: start pid={pid} fw={fw}");
    let _ = out.flush();
    klog(&format!("dynlib-probe: start pid={pid} fw={fw}"));

    // 592 first: discover this process's real module handles, then add
    // the two Checked fallbacks (deduplicated) so every dlsym case tries
    // the live-discovered set AND the two known constants.
    let discovered = case_get_list(out);
    let mut handles: Vec<i32> = Vec::with_capacity(discovered.len() + 2);
    handles.push(HANDLE_MAIN);
    handles.push(HANDLE_FALLBACK);
    for h in discovered {
        if !handles.contains(&h) {
            handles.push(h);
        }
    }

    // 593 next, BEFORE any 591 case: pi review of this row's diff flagged
    // that a disabled-since-5.00 raw dlsym (module doc) might trap the
    // process rather than cleanly error -- running 593 first means that
    // evidence (and the handle-to-library strings scan, which is what
    // actually lets a reader confirm the discovery design found
    // libSceLibcInternal/libSceNet/libkernel_web's real handles) is
    // already flushed to the result file even if a later 591 call kills
    // the process outright.
    case_get_info(out, HANDLE_MAIN);
    case_get_info_handle_scan(out, &handles);

    case_dlsym_symbol(
        out,
        "case1_dlsym_setenv_591",
        "setenv",
        "libSceLibcInternal",
        libc::setenv as *const () as usize as u64,
        &handles,
    );
    case_dlsym_symbol(
        out,
        "case2_dlsym_socket_591",
        "socket",
        "libSceNet",
        libc::socket as *const () as usize as u64,
        &handles,
    );
    case_dlsym_symbol(
        out,
        "case3_dlsym_getdtablesize_591",
        "getdtablesize",
        "libkernel_web",
        libc::getdtablesize as *const () as usize as u64,
        &handles,
    );
    case_dlsym_symbol(
        out,
        "case4_dlsym_malloc_591",
        "malloc",
        "(unspecified -- former crt1.o libc function)",
        libc::malloc as *const () as usize as u64,
        &handles,
    );
    case_dlsym_missing(out, &handles);

    let _ = writeln!(out, "dynlib-probe: done");
    let _ = out.flush();
    klog("dynlib-probe: done");
}

fn main() -> ExitCode {
    let stdout = std::io::stdout();
    // Defensive only: every other probe in this family (e.g.
    // tools/syscall-probe) writes directly under /data/psshd/ with no
    // mkdir of its own, so the directory is expected to already exist on
    // a normal boot; this just removes any doubt rather than changing
    // behavior when it does.
    let _ = std::fs::create_dir_all("/data/psshd");
    match std::fs::File::create(RESULT_PATH) {
        Ok(f) => {
            let mut out = Tee { a: stdout.lock(), b: f };
            run_probe(&mut out);
        }
        Err(e) => {
            let mut out = stdout.lock();
            let _ = writeln!(
                out,
                "dynlib-probe: cannot create {RESULT_PATH}: {e} -- stdout-only"
            );
            run_probe(&mut out);
        }
    }
    ExitCode::SUCCESS
}
