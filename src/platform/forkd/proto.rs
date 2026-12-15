// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! The fork-server wire format, shared by the spawn-library client and
//! `sh --forkd`.
//!
//! Two channels (both `AF_UNIX` `SOCK_STREAM`, the socketpair of Decision
//! D1 -- path sockets are dead on the console, `bind` EOPNOTSUPP):
//!
//! - The control channel (one socketpair per calling process; the server
//!   gets one end as its fd 0). It carries exactly one message shape,
//!   client -> server: `Run { path, argv, env, cwd, extra_fds }` (ITEM-105)
//!   plus four fds by SCM_RIGHTS, in order: stdin (read end), stdout
//!   (write end), stderr (write end), one end of a fresh per-command
//!   socketpair, and then `extra_fds.len()` more extra fds (at most
//!   `MAX_EXTRA_FDS`), in the order `extra_fds` names their child numbers.
//!   Concurrent callers share the control channel only for the send (under
//!   a mutex in `client`) and need no demultiplexer: every reply comes back
//!   on the per-command socket, never on the control channel.
//!
//! - The per-command socket (a fresh socketpair per command). Server ->
//!   client: `Started { pid }`, `SpawnFailed { errno }`, and
//!   `Exited { raw wait status, status byte or none }`. Client -> server:
//!   `Kill { sig }`.
//!
//! Frames are length-prefixed (u32 LE byte count, then the body) with a
//! size cap, `MAX_FRAME_LEN`. Sends use `MSG_NOSIGNAL`, so a peer that
//! closed its end gives an `EPIPE` error instead of raising SIGPIPE, and
//! a peer gone mid-frame surfaces as a read error (never a hang).
//!
//! Portable: it names only `libc` and `crate::platform::process`, so
//! host-tests compile and exercise it on the dev Mac. No tokio, no SSH.

use std::ffi::c_int;
use std::io;

use crate::platform::process::ExitStatus;

/// The largest frame body this protocol accepts (64 KiB). A longer body
/// is rejected before it is buffered, and a length prefix naming more than
/// this is an oversize error.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// The largest argv or env entry count a frame may declare. Beyond this a
/// frame is rejected as malformed rather than trusted to allocate.
pub const MAX_ENTRIES: usize = 4096;

/// How many fds a `Run` carries by SCM_RIGHTS.
pub const RUN_FD_COUNT: usize = 4;

/// The largest number of extra fds a `Run` may carry beyond the four
/// stdio/cmd-sock fds (ITEM-105): the size of `process::Command::extra_fds`.
pub const MAX_EXTRA_FDS: usize = 8;

/// `Run` fd slot indexes (see the module doc for the order).
pub const FD_STDIN: usize = 0;
pub const FD_STDOUT: usize = 1;
pub const FD_STDERR: usize = 2;
pub const FD_CMD_SOCK: usize = 3;

// Message tags. The control channel uses the `0x0*` range, the
// per-command socket the `0x1*` (server -> client) and `0x2*`
// (client -> server) ranges.
const TAG_RUN: u8 = 0x01;
const TAG_STARTED: u8 = 0x11;
const TAG_SPAWN_FAILED: u8 = 0x12;
const TAG_EXITED: u8 = 0x13;
const TAG_KILL: u8 = 0x21;

/// A command request on the control channel. `path` is the on-disk
/// payload ELF to run (`PREFIX/bin/ls`); the fork server consults it
/// to loader-spawn externals (for the forked `sh` case it is carried but
/// not used). `argv[0]` is the program name (`sh`, `ls`); `argv`, `env`
/// and `cwd` are raw bytes (validation happens in `plan`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub path: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
    pub cwd: Option<Vec<u8>>,
    /// Child fd numbers for the extra fds carried by SCM_RIGHTS after the
    /// four stdio/cmd-sock fds, in the order their fds follow (ITEM-105).
    /// At most `MAX_EXTRA_FDS`. Always encoded (even when empty), so a
    /// client and a server of different builds fail as a `FrameError`,
    /// never as a misread frame.
    pub extra_fds: Vec<c_int>,
}

/// A server -> client message on the per-command socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMsg {
    /// The fork happened; this is the child's pid (for `Kill` by pid).
    Started(i32),
    /// The fork or the child setup failed; this is the errno.
    SpawnFailed(i32),
    /// The child was reaped: its raw `waitpid` status and the status byte,
    /// if the child wrote one before `_exit`.
    Exited { raw: i32, byte: Option<u8> },
}

/// A client -> server message on the per-command socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMsg {
    /// Signal only this command's child with `sig`.
    Kill(i32),
}

/// Why a frame or message could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The frame ended before the message was complete.
    Truncated,
    /// The declared length exceeds `MAX_FRAME_LEN`.
    Oversize,
    /// A message declared more argv/env entries than `MAX_ENTRIES`.
    TooManyEntries,
    /// The first byte is not a tag this channel understands.
    BadTag(u8),
    /// The body had trailing bytes after the message.
    TrailingBytes,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Truncated => write!(f, "frame truncated"),
            FrameError::Oversize => write!(f, "frame exceeds the size cap"),
            FrameError::TooManyEntries => write!(f, "too many argv/env entries"),
            FrameError::BadTag(t) => write!(f, "unknown message tag 0x{t:02x}"),
            FrameError::TrailingBytes => write!(f, "trailing bytes after message"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<FrameError> for io::Error {
    fn from(e: FrameError) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }
}

/// Decode a raw `waitpid` status plus the status byte into the spawn
/// library's `ExitStatus`. The status byte is authoritative when present;
/// its absence means the child did not reach the byte write (crash or
/// kill), so the raw wait status tells the rest -- mirroring
/// `process::decode`'s crash rule exactly (raw 0 -> Crashed, the
/// console's Syscore coredump-and-reap shape).
pub fn decode_status(raw: c_int, byte: Option<u8>) -> ExitStatus {
    if let Some(b) = byte {
        return ExitStatus::Exited(b);
    }
    if raw == 0 {
        return ExitStatus::Crashed;
    }
    let low = raw & 0x7f;
    if low == 0 {
        return ExitStatus::Exited(((raw >> 8) & 0xff) as u8);
    }
    if low != 0x7f {
        return ExitStatus::Signaled(low);
    }
    // WIFSTOPPED: forkd reports an external's console stop this way (#224).
    ExitStatus::Stopped((raw >> 8) & 0xff)
}

/// Fixed on-wire length of a forked applet child's rlimit snapshot
/// (ITEM-065 residue instrument, 2026-11-22). Five rlimits, each with
/// `rlim_cur` + `rlim_max` as little-endian `u64` -- in the order
/// `RLIMIT_AS`, `RLIMIT_DATA`, `RLIMIT_NPROC`, `RLIMIT_NOFILE`,
/// `RLIMIT_STACK`. Portable so host tests exercise the decoder.
pub const RLIMITS_SNAPSHOT_LEN: usize = 5 * 2 * 8;

/// How many rlimits one snapshot carries.
pub const RLIMITS_COUNT: usize = 5;

/// Human labels for the rlimits in the snapshot, in wire order.
pub const RLIMITS_LABELS: [&str; RLIMITS_COUNT] =
    ["AS", "DATA", "NPROC", "NOFILE", "STACK"];

/// Decode one rlimit snapshot into `[(rlim_cur, rlim_max); 5]`. Pure
/// byte-level decode: no libc, no I/O, so host tests cover it.
pub fn decode_rlimits_snapshot(buf: &[u8; RLIMITS_SNAPSHOT_LEN]) -> [(u64, u64); RLIMITS_COUNT] {
    let mut out = [(0u64, 0u64); RLIMITS_COUNT];
    let mut i = 0;
    while i < RLIMITS_COUNT {
        let off = i * 16;
        let mut c = [0u8; 8];
        let mut m = [0u8; 8];
        c.copy_from_slice(&buf[off..off + 8]);
        m.copy_from_slice(&buf[off + 8..off + 16]);
        out[i] = (u64::from_le_bytes(c), u64::from_le_bytes(m));
        i += 1;
    }
    out
}

/// Format a decoded snapshot as "AS=cur/max DATA=cur/max ...". Used by
/// the server's reap klog and by the self-test's result file; kept
/// portable so a host test can compare against a known buffer.
pub fn format_rlimits(pairs: &[(u64, u64); RLIMITS_COUNT]) -> String {
    let mut s = String::with_capacity(96);
    let mut i = 0;
    while i < RLIMITS_COUNT {
        if i > 0 {
            s.push(' ');
        }
        let (c, m) = pairs[i];
        s.push_str(RLIMITS_LABELS[i]);
        s.push('=');
        s.push_str(&c.to_string());
        s.push('/');
        s.push_str(&m.to_string());
        i += 1;
    }
    s
}

/// Fixed on-wire length of a forked applet child's rusage snapshot
/// (ITEM-065 residue instrument, 2026-11-22, row 65.15). Five u64
/// fields in little-endian: `ru_maxrss`, `ru_minflt`, `ru_majflt`,
/// `ru_nvcsw`, `ru_nivcsw` -- the rusage fields pi's "concrete fix row
/// proposal" named (from the "Residue isolation" section) as the
/// next-window after rlimits refuted #1. Portable so host tests
/// exercise the decoder.
pub const RUSAGE_SNAPSHOT_LEN: usize = 5 * 8;

/// How many u64 fields one rusage snapshot carries.
pub const RUSAGE_COUNT: usize = 5;

/// Human labels for the rusage fields in the snapshot, in wire order.
pub const RUSAGE_LABELS: [&str; RUSAGE_COUNT] =
    ["maxrss", "minflt", "majflt", "nvcsw", "nivcsw"];

/// Decode one rusage snapshot into `[u64; 5]`. Pure byte-level decode:
/// no libc, no I/O, so host tests cover it.
pub fn decode_rusage_snapshot(buf: &[u8; RUSAGE_SNAPSHOT_LEN]) -> [u64; RUSAGE_COUNT] {
    let mut out = [0u64; RUSAGE_COUNT];
    let mut i = 0;
    while i < RUSAGE_COUNT {
        let off = i * 8;
        let mut v = [0u8; 8];
        v.copy_from_slice(&buf[off..off + 8]);
        out[i] = u64::from_le_bytes(v);
        i += 1;
    }
    out
}

/// Format a decoded rusage snapshot as "maxrss=N minflt=N majflt=N
/// nvcsw=N nivcsw=N". Same portable shape as `format_rlimits` so the
/// residue reader greps a predictable line.
pub fn format_rusage(values: &[u64; RUSAGE_COUNT]) -> String {
    let mut s = String::with_capacity(96);
    let mut i = 0;
    while i < RUSAGE_COUNT {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(RUSAGE_LABELS[i]);
        s.push('=');
        s.push_str(&values[i].to_string());
        i += 1;
    }
    s
}

/// Fixed on-wire length of a forked child's fmem/budget snapshot
/// (ITEM-066 row 66.5, 2026-11-22; widened from the 16-byte 66.1
/// shape after the 66.2 probe returned -1 everywhere because the
/// wrappers passed no args). Layout (all little-endian, 8-byte
/// aligned):
///
/// ```text
/// offset  size  field
/// 0       4     budget_rc (i32)        syscall return from budget_get
/// 4       4     budget_errno (i32)     *__error() when rc<0, else 0
/// 8       4     budget_count (i32)     entries the kernel populated
/// 12      4     _pad                   alignment for the 24-byte entries
/// 16      24    dmem_entry             BudgetInfo for resource_id=1,
///                                        zero-filled if absent
/// 40      24    vmem_entry             BudgetInfo for resource_id=2
/// 64      24    fmem_entry             BudgetInfo for resource_id=3
/// 88      4     resident_rc (i32)      syscall return from
///                                        get_resident_fmem_count
/// 92      4     resident_errno (i32)
/// 96      8     resident (u64)         16 KiB pages held resident
/// 104     8     mapped (u64)           16 KiB pages mapped (FMEM max)
/// ```
///
/// Total 136 bytes (112 for the fmem/budget fields, 24 more for the
/// 66.7 vm_map stats appended at offset 112). Portable, so host
/// tests exercise the decoder without the PS5 syscalls; the host
/// stub leaves every field zero except rc=-1 on the three syscalls.
pub const FMEM_SNAPSHOT_LEN: usize = 136;

/// Byte offsets of the fields in [`FMEM_SNAPSHOT_LEN`]. Kept as named
/// constants so the writer, the decoder, and the host tests all agree
/// on one layout definition.
pub const FMEM_OFF_BUDGET_RC: usize = 0;
pub const FMEM_OFF_BUDGET_ERRNO: usize = 4;
pub const FMEM_OFF_BUDGET_COUNT: usize = 8;
pub const FMEM_OFF_DMEM: usize = 16;
pub const FMEM_OFF_VMEM: usize = 40;
pub const FMEM_OFF_FMEM: usize = 64;
pub const FMEM_OFF_RESIDENT_RC: usize = 88;
pub const FMEM_OFF_RESIDENT_ERRNO: usize = 92;
pub const FMEM_OFF_RESIDENT: usize = 96;
pub const FMEM_OFF_MAPPED: usize = 104;
/// ITEM-066 66.7: vm_map stats from `__sysctl(KERN_PROC_VMMAP, pid)`
/// (`sys/sysctl.h` KERN_PROC_VMMAP = 32). Laid out as the vm reading's
/// `(rc, errno, entries, pad, mapped)` quintuple so entries fits the
/// 32-bit `vm_map.nentries` and the 8-byte `mapped` stays aligned.
pub const FMEM_OFF_VM_RC: usize = 112;
pub const FMEM_OFF_VM_ERRNO: usize = 116;
pub const FMEM_OFF_VM_ENTRIES: usize = 120;
// Four bytes of alignment padding at offset 124; the writer leaves
// it zero and the decoder skips it.
pub const FMEM_OFF_VM_MAPPED: usize = 128;

/// Size of one `BudgetInfo` entry on the wire. Must match
/// `platform::budget::BudgetInfo` (24 bytes, rpcsx `Budget.hpp`).
pub const FMEM_BUDGET_ENTRY_LEN: usize = 24;

/// Decoded view of one `BudgetInfo` entry. Separate from
/// `platform::budget::BudgetInfo` so this module stays independent of
/// the `budget` module (and of the PS5 `libc` dependencies the
/// `budget` module pulls in via its syscall numbers).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetEntry {
    pub resource_id: u32,
    pub flags: u32,
    pub total: u64,
    pub used: u64,
}

/// Decoded view of one fmem/budget snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FmemSnapshot {
    /// `sys_budget_get` return value (0 on success, negative on
    /// failure).
    pub budget_rc: i32,
    /// `*__error()` read when `budget_rc < 0`; 0 otherwise.
    pub budget_errno: i32,
    /// Entries the kernel wrote into the 10-slot out-array; capped at
    /// 10 for a process-type budget.
    pub budget_count: i32,
    /// `BudgetInfo` slot for `BUDGET_RESOURCE_DMEM` (resource_id==1).
    /// A zero-filled entry (resource_id==0) means the writer did not
    /// find a Dmem entry in the kernel's reply.
    pub dmem: BudgetEntry,
    /// `BudgetInfo` slot for `BUDGET_RESOURCE_VMEM` (resource_id==2).
    pub vmem: BudgetEntry,
    /// `BudgetInfo` slot for `BUDGET_RESOURCE_FMEM` (resource_id==3).
    pub fmem: BudgetEntry,
    /// `sys_get_resident_fmem_count` return value.
    pub resident_rc: i32,
    /// `*__error()` read when `resident_rc < 0`.
    pub resident_errno: i32,
    /// Pages held resident (16 KiB each).
    pub resident: u64,
    /// Pages mapped (16 KiB each); SceShellCore's per-process FMEM max.
    pub mapped: u64,
    /// ITEM-066 66.7: `__sysctl(KERN_PROC_VMMAP, pid)` return value.
    /// 0 on success, negative on failure (EPERM / EFAULT / ENOMEM).
    pub vm_rc: i32,
    /// `*__error()` read when `vm_rc < 0`; 0 otherwise.
    pub vm_errno: i32,
    /// vm_map entry count the sysctl walk counted (0 on `vm_rc < 0`).
    /// This is the per-process `vm_map.nentries` the ITEM-065 65.14
    /// read of FreeBSD `vm_map.h` named.
    pub vm_entries: u32,
    /// Total mapped bytes = sum of `kve_end - kve_start` across every
    /// `kinfo_vmentry` the kernel returned. 0 on `vm_rc < 0`.
    pub vm_mapped: u64,
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[off..off + 4]);
    u32::from_le_bytes(b)
}

fn read_i32_le(buf: &[u8], off: usize) -> i32 {
    read_u32_le(buf, off) as i32
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

fn decode_budget_entry(buf: &[u8], off: usize) -> BudgetEntry {
    BudgetEntry {
        resource_id: read_u32_le(buf, off),
        flags: read_u32_le(buf, off + 4),
        total: read_u64_le(buf, off + 8),
        used: read_u64_le(buf, off + 16),
    }
}

/// Decode one fmem/budget snapshot. Pure byte-level: no libc, no I/O,
/// so host tests cover it on the dev Mac.
pub fn decode_fmem_snapshot(buf: &[u8; FMEM_SNAPSHOT_LEN]) -> FmemSnapshot {
    FmemSnapshot {
        budget_rc: read_i32_le(buf, FMEM_OFF_BUDGET_RC),
        budget_errno: read_i32_le(buf, FMEM_OFF_BUDGET_ERRNO),
        budget_count: read_i32_le(buf, FMEM_OFF_BUDGET_COUNT),
        dmem: decode_budget_entry(buf, FMEM_OFF_DMEM),
        vmem: decode_budget_entry(buf, FMEM_OFF_VMEM),
        fmem: decode_budget_entry(buf, FMEM_OFF_FMEM),
        resident_rc: read_i32_le(buf, FMEM_OFF_RESIDENT_RC),
        resident_errno: read_i32_le(buf, FMEM_OFF_RESIDENT_ERRNO),
        resident: read_u64_le(buf, FMEM_OFF_RESIDENT),
        mapped: read_u64_le(buf, FMEM_OFF_MAPPED),
        vm_rc: read_i32_le(buf, FMEM_OFF_VM_RC),
        vm_errno: read_i32_le(buf, FMEM_OFF_VM_ERRNO),
        vm_entries: read_u32_le(buf, FMEM_OFF_VM_ENTRIES),
        vm_mapped: read_u64_le(buf, FMEM_OFF_VM_MAPPED),
    }
}

fn push_entry(out: &mut String, label: &str, e: &BudgetEntry) {
    out.push(' ');
    out.push_str(label);
    out.push('=');
    if e.resource_id == 0 {
        // Writer did not find this resource in the kernel's reply, or
        // the slot was never populated. Distinguished from a real 0/0
        // entry so a reader does not mistake "absent" for "zeroed".
        out.push_str("absent");
    } else {
        out.push_str(&e.total.to_string());
        out.push('/');
        out.push_str(&e.used.to_string());
        if e.flags != 0 {
            // 0x81000000 = "total exceeds process-type budget";
            // 0x82000000 = "invalid resource id" (should not reach
            // here -- a writer only stores a matched entry). Any
            // non-zero value is worth seeing.
            out.push_str(" flags=");
            out.push_str(&format!("{:#x}", e.flags));
        }
    }
}

/// Format a decoded fmem/budget snapshot as a greppable one-liner.
/// Shape (space-separated `key=value`, labels stable across callers):
///
/// ```text
/// budget_rc=N budget_errno=N count=N dmem=T/U [flags=0x..] \
/// vmem=T/U fmem=T/U resident_rc=N resident_errno=N \
/// resident=N mapped=N
/// ```
///
/// An entry the writer did not find prints `<label>=absent`. A reader
/// greps for `fmem=` to pick the Fmem entry's total/used.
pub fn format_fmem(snap: FmemSnapshot) -> String {
    let mut s = String::with_capacity(160);
    s.push_str("budget_rc=");
    s.push_str(&snap.budget_rc.to_string());
    s.push_str(" budget_errno=");
    s.push_str(&snap.budget_errno.to_string());
    s.push_str(" count=");
    s.push_str(&snap.budget_count.to_string());
    push_entry(&mut s, "dmem", &snap.dmem);
    push_entry(&mut s, "vmem", &snap.vmem);
    push_entry(&mut s, "fmem", &snap.fmem);
    s.push_str(" resident_rc=");
    s.push_str(&snap.resident_rc.to_string());
    s.push_str(" resident_errno=");
    s.push_str(&snap.resident_errno.to_string());
    s.push_str(" resident=");
    s.push_str(&snap.resident.to_string());
    s.push_str(" mapped=");
    s.push_str(&snap.mapped.to_string());
    // ITEM-066 66.7: vm_map stats, appended after the fmem/budget
    // reading so a reader greps the one line for `vm_entries=` /
    // `vm_mapped=` next to `fmem=`.
    s.push_str(" vm_rc=");
    s.push_str(&snap.vm_rc.to_string());
    s.push_str(" vm_errno=");
    s.push_str(&snap.vm_errno.to_string());
    s.push_str(" vm_entries=");
    s.push_str(&snap.vm_entries.to_string());
    s.push_str(" vm_mapped=");
    s.push_str(&snap.vm_mapped.to_string());
    s
}

// -------------------------------------------------------------------
// Encode / decode
// -------------------------------------------------------------------

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

/// Encode a `Run` body (the tag byte plus the message, no length prefix).
pub fn encode_run(run: &Run) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.push(TAG_RUN);
    push_u32(&mut out, run.argv.len() as u32);
    for a in &run.argv {
        push_bytes(&mut out, a);
    }
    push_u32(&mut out, run.env.len() as u32);
    for e in &run.env {
        push_bytes(&mut out, e);
    }
    match &run.cwd {
        Some(c) => {
            out.push(1);
            push_bytes(&mut out, c);
        }
        None => out.push(0),
    }
    push_bytes(&mut out, &run.path);
    push_u32(&mut out, run.extra_fds.len() as u32);
    for fd in &run.extra_fds {
        push_u32(&mut out, *fd as u32);
    }
    out
}

/// Encode a `ServerMsg` body (tag byte plus message, no length prefix).
pub fn encode_server_msg(msg: &ServerMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    match msg {
        ServerMsg::Started(pid) => {
            out.push(TAG_STARTED);
            push_u32(&mut out, *pid as u32);
        }
        ServerMsg::SpawnFailed(errno) => {
            out.push(TAG_SPAWN_FAILED);
            push_u32(&mut out, *errno as u32);
        }
        ServerMsg::Exited { raw, byte } => {
            out.push(TAG_EXITED);
            push_u32(&mut out, *raw as u32);
            match byte {
                Some(b) => {
                    out.push(1);
                    out.push(*b);
                }
                None => out.push(0),
            }
        }
    }
    out
}

/// Encode a `ClientMsg` body (tag byte plus message, no length prefix).
pub fn encode_client_msg(msg: &ClientMsg) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    match msg {
        ClientMsg::Kill(sig) => {
            out.push(TAG_KILL);
            push_u32(&mut out, *sig as u32);
        }
    }
    out
}

/// A read cursor over a frame body.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        let end = self.pos.checked_add(n).ok_or(FrameError::Truncated)?;
        if end > self.buf.len() {
            return Err(FrameError::Truncated);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, FrameError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, FrameError> {
        let n = self.u32()? as usize;
        if n > MAX_FRAME_LEN {
            return Err(FrameError::Oversize);
        }
        Ok(self.take(n)?.to_vec())
    }

    fn bytes_vec(&mut self) -> Result<Vec<Vec<u8>>, FrameError> {
        let count = self.u32()? as usize;
        if count > MAX_ENTRIES {
            return Err(FrameError::TooManyEntries);
        }
        let mut v = Vec::with_capacity(count);
        for _ in 0..count {
            v.push(self.bytes()?);
        }
        Ok(v)
    }

    fn done(self) -> Result<(), FrameError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(FrameError::TrailingBytes)
        }
    }
}

/// Decode a `Run` body. Errors on a truncated, oversize or malformed frame.
pub fn decode_run(body: &[u8]) -> Result<Run, FrameError> {
    let mut c = Cursor::new(body);
    if c.u8()? != TAG_RUN {
        return Err(FrameError::BadTag(body.first().copied().unwrap_or(0)));
    }
    let argv = c.bytes_vec()?;
    let env = c.bytes_vec()?;
    let cwd = match c.u8()? {
        0 => None,
        1 => Some(c.bytes()?),
        other => {
            // Any non-zero value is "present"; only 0 means none.
            if other == 1 {
                unreachable!()
            }
            return Err(FrameError::BadTag(other));
        }
    };
    let path = c.bytes()?;
    let extra_count = c.u32()? as usize;
    if extra_count > MAX_EXTRA_FDS {
        return Err(FrameError::TooManyEntries);
    }
    let mut extra_fds = Vec::with_capacity(extra_count);
    for _ in 0..extra_count {
        extra_fds.push(c.u32()? as c_int);
    }
    c.done()?;
    Ok(Run { path, argv, env, cwd, extra_fds })
}

/// Decode a `ServerMsg` body.
pub fn decode_server_msg(body: &[u8]) -> Result<ServerMsg, FrameError> {
    let mut c = Cursor::new(body);
    match c.u8()? {
        TAG_STARTED => {
            let pid = c.u32()? as i32;
            c.done()?;
            Ok(ServerMsg::Started(pid))
        }
        TAG_SPAWN_FAILED => {
            let errno = c.u32()? as i32;
            c.done()?;
            Ok(ServerMsg::SpawnFailed(errno))
        }
        TAG_EXITED => {
            let raw = c.u32()? as i32;
            let byte = match c.u8()? {
                0 => None,
                1 => Some(c.u8()?),
                other => return Err(FrameError::BadTag(other)),
            };
            c.done()?;
            Ok(ServerMsg::Exited { raw, byte })
        }
        other => Err(FrameError::BadTag(other)),
    }
}

/// Decode a `ClientMsg` body.
pub fn decode_client_msg(body: &[u8]) -> Result<ClientMsg, FrameError> {
    let mut c = Cursor::new(body);
    match c.u8()? {
        TAG_KILL => {
            let sig = c.u32()? as i32;
            c.done()?;
            Ok(ClientMsg::Kill(sig))
        }
        other => Err(FrameError::BadTag(other)),
    }
}

// -------------------------------------------------------------------
// Frame-level send / recv
// -------------------------------------------------------------------

/// Create an unnamed `AF_UNIX` `SOCK_STREAM` socketpair (the Decision D1
/// channel shape, checked live 2026-11-21: `socketpair` works on the
/// console where path sockets do not). Returns `(a, b)`.
pub fn socketpair_stream() -> io::Result<(c_int, c_int)> {
    let mut fds = [0i32; 2];
    // SAFETY: two-int out-array.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

/// How many control bytes one cmsg header occupies (aligned).
fn cmsg_header_len() -> usize {
    // SAFETY: CMSG_LEN(0) is a pure size computation.
    unsafe { libc::CMSG_LEN(0) as usize }
}

/// Send one length-prefixed frame over `fd`, optionally attaching `fds`
/// by SCM_RIGHTS (the fds travel with the first byte of the frame). Uses
/// `MSG_NOSIGNAL` so a closed peer is an `EPIPE` error, never SIGPIPE.
/// Loops over partial writes; the fds are attached only to the first
/// write (the kernel delivers SCM_RIGHTS exactly once, with the leading
/// bytes).
pub fn send_frame(fd: c_int, body: &[u8], fds: &[c_int]) -> io::Result<()> {
    if body.len() > MAX_FRAME_LEN {
        return Err(FrameError::Oversize.into());
    }
    let len = (body.len() as u32).to_le_bytes();

    // One flat buffer: length prefix then body. The fds attach at byte 0
    // of this buffer (the leading length-prefix byte), so the receiver's
    // first recvmsg (the length prefix) collects them.
    let mut flat = Vec::with_capacity(4 + body.len());
    flat.extend_from_slice(&len);
    flat.extend_from_slice(body);

    let mut off = 0usize;
    let mut first = true;
    while off < flat.len() {
        let this_fds = if first && !fds.is_empty() { Some(fds) } else { None };
        let iov = [libc::iovec {
            iov_base: flat[off..].as_ptr() as *mut std::ffi::c_void,
            iov_len: flat.len() - off,
        }];
        let n = send_once(fd, &iov, this_fds)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "sendmsg returned 0"));
        }
        off += n;
        first = false;
    }
    Ok(())
}

/// One `sendmsg` over `fd` with the given iov and optional SCM_RIGHTS.
/// Returns the byte count written (or an error). Handles EINTR.
fn send_once(
    fd: c_int,
    iov: &[libc::iovec],
    fds: Option<&[c_int]>,
) -> io::Result<usize> {
    let cspace = match fds {
        Some(fds) if !fds.is_empty() => {
            (unsafe { libc::CMSG_SPACE(std::mem::size_of_val(fds) as libc::c_uint) })
                as usize
        }
        _ => 0,
    };
    let mut cbuf = if cspace > 0 { vec![0u8; cspace] } else { Vec::new() };

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_ptr() as *mut libc::iovec;
    msg.msg_iovlen = iov.len() as _;
    if cspace > 0 {
        msg.msg_control = cbuf.as_mut_ptr() as *mut std::ffi::c_void;
        msg.msg_controllen = cspace as libc::socklen_t;
        // SAFETY: CMSG_FIRSTHDR reads msg_control/msg_controllen set above.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR: no space"));
        }
        // SAFETY: cmsg points into cbuf (cspace bytes).
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(
                std::mem::size_of_val(fds.unwrap()) as libc::c_uint,
            ) as libc::socklen_t;
            let data = libc::CMSG_DATA(cmsg) as *mut c_int;
            std::ptr::copy_nonoverlapping(fds.unwrap().as_ptr(), data, fds.unwrap().len());
            msg.msg_controllen = (*cmsg).cmsg_len;
        }
    }

    loop {
        // SAFETY: iov/cbuf are live through the call; msg is populated.
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(e);
    }
}

/// Receive one length-prefixed frame body from `fd`, collecting any
/// SCM_RIGHTS fds into `fds_out`. Errors (never hangs) on a peer gone
/// mid-frame; rejects an oversize length prefix before buffering it.
pub fn recv_frame(fd: c_int, fds_out: &mut Vec<c_int>) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    recv_into(fd, &mut len_buf, fds_out)?;
    let n = u32::from_le_bytes(len_buf) as usize;
    if n > MAX_FRAME_LEN {
        return Err(FrameError::Oversize.into());
    }
    let mut body = vec![0u8; n];
    recv_into(fd, &mut body, fds_out)?;
    Ok(body)
}

/// Fill `buf` exactly from `fd` using `recvmsg` (so SCM_RIGHTS fds riding
/// the frame are collected into `fds_out`), looping over partial reads.
/// Returns an error on EOF or a read error (a peer gone mid-frame).
fn recv_into(fd: c_int, buf: &mut [u8], fds_out: &mut Vec<c_int>) -> io::Result<()> {
    // Wide enough for the four stdio/cmd-sock fds plus the largest extra-fd
    // count a `Run` may carry (ITEM-105); before this widening a fifth fd
    // was cut off by MSG_CTRUNC and silently lost.
    let cspace = unsafe {
        libc::CMSG_SPACE(((RUN_FD_COUNT + MAX_EXTRA_FDS) * std::mem::size_of::<c_int>()) as libc::c_uint)
    } as usize;
    let mut off = 0usize;
    while off < buf.len() {
        let mut iov = libc::iovec {
            iov_base: buf[off..].as_mut_ptr() as *mut std::ffi::c_void,
            iov_len: buf.len() - off,
        };
        let mut cbuf = vec![0u8; cspace];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr() as *mut std::ffi::c_void;
        msg.msg_controllen = cspace as libc::socklen_t;

        // SAFETY: msg is populated; iov/cbuf are live through the call.
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed mid-frame",
            ));
        }
        collect_fds(&msg, fds_out);
        off += n as usize;
    }
    Ok(())
}

/// Extract every SCM_RIGHTS fd from `msg` into `fds_out` (without closing
/// them).
fn collect_fds(msg: &libc::msghdr, fds_out: &mut Vec<c_int>) {
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        // SAFETY: cmsg walks msg_control/msg_controllen.
        let (level, ctype, clen) = unsafe {
            ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len)
        };
        if level == libc::SOL_SOCKET && ctype == libc::SCM_RIGHTS {
            let ndata = clen as usize - cmsg_header_len();
            let nfds = ndata / std::mem::size_of::<c_int>();
            let data = unsafe { libc::CMSG_DATA(cmsg) as *const c_int };
            for i in 0..nfds {
                fds_out.push(unsafe { *data.add(i) });
            }
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
}

// -------------------------------------------------------------------
// Tests (host only)
// -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Run {
        Run {
            path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
            argv: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            env: vec![concat!("PATH=", crate::pseudobsd_prefix!(), "/bin").as_bytes().to_vec()],
            cwd: Some(concat!(crate::pseudobsd_prefix!(), "/home").as_bytes().to_vec()),
            extra_fds: Vec::new(),
        }
    }

    // ----- encode/decode round trips -----

    #[test]
    fn run_round_trips() {
        let r = run(&["sh", "-c", "echo hi"]);
        let dec = decode_run(&encode_run(&r)).unwrap();
        assert_eq!(dec, r);

        let no_cwd = Run {
            path: b"sh".to_vec(),
            argv: vec![b"sh".to_vec()],
            env: vec![],
            cwd: None,
            extra_fds: Vec::new(),
        };
        assert_eq!(decode_run(&encode_run(&no_cwd)).unwrap(), no_cwd);
    }

    #[test]
    fn server_msg_round_trips() {
        let cases = [
            ServerMsg::Started(1234),
            ServerMsg::SpawnFailed(libc::ENOMEM),
            ServerMsg::Exited { raw: 0x80, byte: Some(0) },
            ServerMsg::Exited { raw: 0, byte: None },
        ];
        for m in cases {
            assert_eq!(decode_server_msg(&encode_server_msg(&m)).unwrap(), m, "{m:?}");
        }
    }

    #[test]
    fn client_msg_round_trips() {
        assert_eq!(
            decode_client_msg(&encode_client_msg(&ClientMsg::Kill(libc::SIGKILL))).unwrap(),
            ClientMsg::Kill(libc::SIGKILL)
        );
    }

    // ----- rejection -----

    #[test]
    fn run_rejects_truncation() {
        let enc = encode_run(&run(&["sh", "-c", "echo hi"]));
        for cut in 1..enc.len() {
            assert_eq!(decode_run(&enc[..cut]), Err(FrameError::Truncated), "cut {cut}");
        }
    }

    #[test]
    fn run_rejects_bad_tag() {
        assert_eq!(decode_run(&[]), Err(FrameError::Truncated));
        assert_eq!(decode_run(&[TAG_EXITED]), Err(FrameError::BadTag(TAG_EXITED)));
        let enc = encode_run(&run(&["sh"]));
        assert_eq!(decode_run(&enc[..enc.len() - 1]), Err(FrameError::Truncated));
    }

    #[test]
    fn run_rejects_trailing_bytes() {
        let mut enc = encode_run(&run(&["sh"]));
        enc.push(0);
        assert_eq!(decode_run(&enc), Err(FrameError::TrailingBytes));
    }

    #[test]
    fn run_rejects_too_many_entries() {
        let mut out = vec![TAG_RUN];
        push_u32(&mut out, (MAX_ENTRIES as u32) + 1);
        assert_eq!(decode_run(&out), Err(FrameError::TooManyEntries));
    }

    #[test]
    fn server_msg_rejects_oversize_entry() {
        let mut out = vec![TAG_STARTED];
        push_u32(&mut out, 1);
        out.extend_from_slice(&[0xff; 8]);
        assert_eq!(decode_server_msg(&out), Err(FrameError::TrailingBytes));
    }

    // ----- status decode -----

    #[test]
    fn status_byte_wins_when_present() {
        assert_eq!(decode_status(0x80, Some(0)), ExitStatus::Exited(0));
        assert_eq!(decode_status(0x780, Some(7)), ExitStatus::Exited(7));
        assert_eq!(decode_status(0, Some(0)), ExitStatus::Exited(0));
    }

    #[test]
    fn no_byte_crash_and_kill() {
        assert_eq!(decode_status(0, None), ExitStatus::Crashed);
        assert_eq!(decode_status(9, None), ExitStatus::Signaled(9));
        // #224: a stopped external (forkd sends the raw stop status).
        assert_eq!(decode_status(0x117f, None), ExitStatus::Stopped(17));
        assert_eq!(decode_status(0x100, None), ExitStatus::Exited(1));
    }

    #[test]
    fn decode_matches_process_decode_crash_rule() {
        // The forkd decode and process::decode(raw, false) agree on every
        // no-byte shape the console produces.
        use crate::platform::process::decode;
        for raw in [0, 0x80, 0x780, 9, 0x0f, 0x7f, 0x100] {
            assert_eq!(decode_status(raw, None), decode(raw, false), "raw 0x{raw:x}");
        }
    }

    // ----- rlimit snapshot (ITEM-065 residue instrument) -----

    #[test]
    fn rlimit_snapshot_len_is_80() {
        // Five (cur, max) pairs of u64 LE = 80 bytes. The on-wire length
        // is fixed; a reader can detect a short write by comparing.
        assert_eq!(RLIMITS_SNAPSHOT_LEN, 80);
        assert_eq!(RLIMITS_COUNT, RLIMITS_LABELS.len());
    }

    #[test]
    fn rlimit_snapshot_decode_roundtrip() {
        // Encode five known pairs LE, decode, compare.
        let pairs: [(u64, u64); RLIMITS_COUNT] = [
            (1, 2),
            (0x1122_3344, 0x5566_7788),
            (u64::MAX, u64::MAX / 2),
            (0, 0),
            (42, u64::MAX - 1),
        ];
        let mut buf = [0u8; RLIMITS_SNAPSHOT_LEN];
        for (i, (c, m)) in pairs.iter().enumerate() {
            let off = i * 16;
            buf[off..off + 8].copy_from_slice(&c.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&m.to_le_bytes());
        }
        let got = decode_rlimits_snapshot(&buf);
        assert_eq!(got, pairs);
    }

    #[test]
    fn rlimit_format_labels_and_order() {
        // The formatter writes labels in wire order, cur before max. A
        // residue reader greps "RLIMIT=cur/max"; if labels or order
        // drift the live residue snapshots stop lining up.
        let pairs: [(u64, u64); RLIMITS_COUNT] =
            [(1, 2), (3, 4), (5, 6), (7, 8), (9, 10)];
        let s = format_rlimits(&pairs);
        assert_eq!(
            s,
            "AS=1/2 DATA=3/4 NPROC=5/6 NOFILE=7/8 STACK=9/10"
        );
    }

    // ----- rusage snapshot (ITEM-065 residue instrument, row 65.15) -----

    #[test]
    fn rusage_snapshot_len_is_40() {
        // Five u64 LE fields = 40 bytes. The on-wire length is fixed;
        // a reader can detect a short write by comparing.
        assert_eq!(RUSAGE_SNAPSHOT_LEN, 40);
        assert_eq!(RUSAGE_COUNT, RUSAGE_LABELS.len());
    }

    #[test]
    fn rusage_snapshot_decode_roundtrip() {
        // Encode five known values LE, decode, compare.
        let values: [u64; RUSAGE_COUNT] = [
            30064,
            0x1122_3344,
            u64::MAX,
            0,
            u64::MAX / 2,
        ];
        let mut buf = [0u8; RUSAGE_SNAPSHOT_LEN];
        for (i, v) in values.iter().enumerate() {
            let off = i * 8;
            buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        let got = decode_rusage_snapshot(&buf);
        assert_eq!(got, values);
    }

    #[test]
    fn rusage_format_labels_and_order() {
        // The formatter writes labels in wire order: maxrss / minflt /
        // majflt / nvcsw / nivcsw. A residue reader greps these; if
        // labels or order drift the live residue snapshots stop lining
        // up with pi's rank-1 prediction (page-fault counters diverge).
        let values: [u64; RUSAGE_COUNT] = [1, 2, 3, 4, 5];
        let s = format_rusage(&values);
        assert_eq!(s, "maxrss=1 minflt=2 majflt=3 nvcsw=4 nivcsw=5");
    }

    // ----- fmem snapshot (ITEM-066 row 66.5 residue instrument) -----

    fn write_entry(buf: &mut [u8], off: usize, e: &BudgetEntry) {
        buf[off..off + 4].copy_from_slice(&e.resource_id.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&e.flags.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&e.total.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&e.used.to_le_bytes());
    }

    #[test]
    fn fmem_snapshot_len_is_136() {
        // Widened wire format (row 66.5): 16-byte header + three
        // 24-byte BudgetInfo slots (dmem/vmem/fmem) + 24-byte
        // resident/mapped trailer + 24-byte vm_map stats trailer
        // (ITEM-066 66.7: vm_rc / vm_errno / vm_entries / pad /
        // vm_mapped) = 136 bytes. A short write on the wire shows up
        // as `fmem=short` at the reader.
        assert_eq!(FMEM_SNAPSHOT_LEN, 136);
        // The named offsets must agree with the writer's layout.
        assert_eq!(FMEM_OFF_BUDGET_RC, 0);
        assert_eq!(FMEM_OFF_BUDGET_ERRNO, 4);
        assert_eq!(FMEM_OFF_BUDGET_COUNT, 8);
        assert_eq!(FMEM_OFF_DMEM, 16);
        assert_eq!(FMEM_OFF_VMEM, 40);
        assert_eq!(FMEM_OFF_FMEM, 64);
        assert_eq!(FMEM_OFF_RESIDENT_RC, 88);
        assert_eq!(FMEM_OFF_RESIDENT_ERRNO, 92);
        assert_eq!(FMEM_OFF_RESIDENT, 96);
        assert_eq!(FMEM_OFF_MAPPED, 104);
        assert_eq!(FMEM_OFF_VM_RC, 112);
        assert_eq!(FMEM_OFF_VM_ERRNO, 116);
        assert_eq!(FMEM_OFF_VM_ENTRIES, 120);
        assert_eq!(FMEM_OFF_VM_MAPPED, 128);
        assert_eq!(FMEM_BUDGET_ENTRY_LEN, 24);
        assert_eq!(FMEM_OFF_VMEM - FMEM_OFF_DMEM, FMEM_BUDGET_ENTRY_LEN);
    }

    #[test]
    fn fmem_snapshot_decode_roundtrip() {
        // Encode a full snapshot (budget rc/errno/count + three
        // BudgetInfo slots + resident rc/errno + two u64 counts) in
        // the on-wire layout, decode, compare field-for-field. If the
        // writer and the decoder drift, a residue read misattributes
        // every value.
        let snap = FmemSnapshot {
            budget_rc: 0,
            budget_errno: 0,
            budget_count: 3,
            dmem: BudgetEntry {
                resource_id: 1,
                flags: 0,
                total: 1_024_000,
                used: 512_000,
            },
            vmem: BudgetEntry {
                resource_id: 2,
                flags: 0x8100_0000,
                total: 2_048_000,
                used: 2_048_001, // over budget: flags set
            },
            fmem: BudgetEntry {
                resource_id: 3,
                flags: 0,
                total: 4_096_000,
                used: 1_024_000,
            },
            resident_rc: 0,
            resident_errno: 0,
            resident: 0x1234_5678_9abc_def0,
            mapped: 0x0fed_cba9_8765_4321,
            vm_rc: 0,
            vm_errno: 0,
            vm_entries: 237,
            vm_mapped: 0x0000_1234_5678_9abc,
        };
        let mut buf = [0u8; FMEM_SNAPSHOT_LEN];
        buf[FMEM_OFF_BUDGET_RC..FMEM_OFF_BUDGET_RC + 4]
            .copy_from_slice(&snap.budget_rc.to_le_bytes());
        buf[FMEM_OFF_BUDGET_ERRNO..FMEM_OFF_BUDGET_ERRNO + 4]
            .copy_from_slice(&snap.budget_errno.to_le_bytes());
        buf[FMEM_OFF_BUDGET_COUNT..FMEM_OFF_BUDGET_COUNT + 4]
            .copy_from_slice(&snap.budget_count.to_le_bytes());
        write_entry(&mut buf, FMEM_OFF_DMEM, &snap.dmem);
        write_entry(&mut buf, FMEM_OFF_VMEM, &snap.vmem);
        write_entry(&mut buf, FMEM_OFF_FMEM, &snap.fmem);
        buf[FMEM_OFF_RESIDENT_RC..FMEM_OFF_RESIDENT_RC + 4]
            .copy_from_slice(&snap.resident_rc.to_le_bytes());
        buf[FMEM_OFF_RESIDENT_ERRNO..FMEM_OFF_RESIDENT_ERRNO + 4]
            .copy_from_slice(&snap.resident_errno.to_le_bytes());
        buf[FMEM_OFF_RESIDENT..FMEM_OFF_RESIDENT + 8]
            .copy_from_slice(&snap.resident.to_le_bytes());
        buf[FMEM_OFF_MAPPED..FMEM_OFF_MAPPED + 8]
            .copy_from_slice(&snap.mapped.to_le_bytes());
        buf[FMEM_OFF_VM_RC..FMEM_OFF_VM_RC + 4].copy_from_slice(&snap.vm_rc.to_le_bytes());
        buf[FMEM_OFF_VM_ERRNO..FMEM_OFF_VM_ERRNO + 4]
            .copy_from_slice(&snap.vm_errno.to_le_bytes());
        buf[FMEM_OFF_VM_ENTRIES..FMEM_OFF_VM_ENTRIES + 4]
            .copy_from_slice(&snap.vm_entries.to_le_bytes());
        buf[FMEM_OFF_VM_MAPPED..FMEM_OFF_VM_MAPPED + 8]
            .copy_from_slice(&snap.vm_mapped.to_le_bytes());
        assert_eq!(decode_fmem_snapshot(&buf), snap);
    }

    #[test]
    fn fmem_snapshot_decode_handles_failure_shape() {
        // Host stub shape: every syscall rc = -1, every other field
        // 0 / absent. The formatter must still produce the greppable
        // line without panicking, and the 66.7 vm_rc stays visible so
        // a reader distinguishes a failed vm_map read from an empty
        // table.
        let mut buf = [0u8; FMEM_SNAPSHOT_LEN];
        buf[FMEM_OFF_BUDGET_RC..FMEM_OFF_BUDGET_RC + 4]
            .copy_from_slice(&(-1i32).to_le_bytes());
        buf[FMEM_OFF_RESIDENT_RC..FMEM_OFF_RESIDENT_RC + 4]
            .copy_from_slice(&(-1i32).to_le_bytes());
        buf[FMEM_OFF_VM_RC..FMEM_OFF_VM_RC + 4].copy_from_slice(&(-1i32).to_le_bytes());
        let snap = decode_fmem_snapshot(&buf);
        assert_eq!(snap.budget_rc, -1);
        assert_eq!(snap.budget_count, 0);
        assert_eq!(snap.dmem, BudgetEntry::default());
        assert_eq!(snap.fmem, BudgetEntry::default());
        assert_eq!(snap.resident_rc, -1);
        assert_eq!(snap.resident, 0);
        assert_eq!(snap.vm_rc, -1);
        assert_eq!(snap.vm_entries, 0);
        assert_eq!(snap.vm_mapped, 0);
        let s = format_fmem(snap);
        // Every absent slot renders as `<label>=absent`, and every
        // rc field is preserved so a reader can tell the probe
        // failure apart from a zero-but-valid reading.
        assert!(s.contains("budget_rc=-1"), "got: {s}");
        assert!(s.contains("resident_rc=-1"), "got: {s}");
        assert!(s.contains("vm_rc=-1"), "got: {s}");
        assert!(s.contains("dmem=absent"), "got: {s}");
        assert!(s.contains("fmem=absent"), "got: {s}");
        assert!(s.contains("vm_entries=0"), "got: {s}");
        assert!(s.contains("vm_mapped=0"), "got: {s}");
    }

    #[test]
    fn fmem_format_labels_and_order() {
        // Formatter shape: labels in a fixed order so residue readers
        // can grep. `dmem=T/U` comes before `vmem=T/U` before
        // `fmem=T/U`, and any entry with non-zero flags carries a
        // `flags=0x..` suffix inside its value.
        let snap = FmemSnapshot {
            budget_rc: 0,
            budget_errno: 0,
            budget_count: 3,
            dmem: BudgetEntry {
                resource_id: 1,
                flags: 0,
                total: 1000,
                used: 200,
            },
            vmem: BudgetEntry {
                resource_id: 2,
                flags: 0x8100_0000,
                total: 2000,
                used: 2001,
            },
            fmem: BudgetEntry {
                resource_id: 3,
                flags: 0,
                total: 3000,
                used: 500,
            },
            resident_rc: 0,
            resident_errno: 0,
            resident: 42,
            mapped: 84,
            vm_rc: 0,
            vm_errno: 0,
            vm_entries: 200,
            vm_mapped: 65_536,
        };
        let s = format_fmem(snap);
        assert_eq!(
            s,
            "budget_rc=0 budget_errno=0 count=3 dmem=1000/200 vmem=2000/2001 flags=0x81000000 \
             fmem=3000/500 resident_rc=0 resident_errno=0 resident=42 mapped=84 \
             vm_rc=0 vm_errno=0 vm_entries=200 vm_mapped=65536"
        );
    }

    #[test]
    fn fmem_absent_entry_renders_as_absent() {
        // A slot the writer could not fill (no matching
        // `resource_id` in the kernel's reply) stays zero-filled on
        // the wire; the formatter must render `<label>=absent`, never
        // misread it as a legitimate 0/0 entry.
        let snap = FmemSnapshot {
            budget_rc: 0,
            budget_errno: 0,
            budget_count: 1,
            dmem: BudgetEntry::default(),
            vmem: BudgetEntry::default(),
            fmem: BudgetEntry {
                resource_id: 3,
                flags: 0,
                total: 100,
                used: 50,
            },
            resident_rc: 0,
            resident_errno: 0,
            resident: 7,
            mapped: 9,
            vm_rc: 0,
            vm_errno: 0,
            vm_entries: 11,
            vm_mapped: 4096,
        };
        let s = format_fmem(snap);
        assert!(s.contains("dmem=absent"), "got: {s}");
        assert!(s.contains("vmem=absent"), "got: {s}");
        assert!(s.contains("fmem=100/50"), "got: {s}");
        assert!(s.contains("resident=7 mapped=9"), "got: {s}");
        assert!(s.contains("vm_entries=11 vm_mapped=4096"), "got: {s}");
    }

    #[test]
    fn rusage_format_u64_max_is_representable() {
        // FreeBSD rusage fields are i64/long; the wire casts to u64,
        // so the extreme value stays representable without panic.
        let values: [u64; RUSAGE_COUNT] = [u64::MAX, 0, u64::MAX, 0, u64::MAX];
        let s = format_rusage(&values);
        assert!(s.contains(&u64::MAX.to_string()), "formatted: {s}");
    }

    #[test]
    fn rlimit_format_rlim_infinity_is_u64_max() {
        // FreeBSD `rlim_t` is signed 64-bit and `RLIM_INFINITY` is
        // `0x7fff_ffff_ffff_ffff` (i64::MAX); the wire protocol casts
        // to u64, so the on-wire value for an unbounded limit stays
        // representable. This test exercises the extreme value the
        // formatter must still handle without panic or clamp.
        let pairs: [(u64, u64); RLIMITS_COUNT] = [
            (u64::MAX, u64::MAX),
            (0, u64::MAX),
            (u64::MAX, 0),
            (u64::MAX - 1, u64::MAX - 2),
            (0, 0),
        ];
        let s = format_rlimits(&pairs);
        assert!(s.contains(&u64::MAX.to_string()), "formatted: {s}");
    }

    // ----- frame send/recv over a real socketpair -----

    #[test]
    fn frame_round_trip_over_socketpair() {
        let (a, b) = socketpair_stream().unwrap();
        let body = encode_run(&run(&["sh", "-c", "echo hi"]));
        send_frame(a, &body, &[]).unwrap();
        let mut fds = Vec::new();
        let got = recv_frame(b, &mut fds).unwrap();
        assert_eq!(got, body);
        assert!(fds.is_empty());
        unsafe {
            libc::close(a);
            libc::close(b);
        }
    }

    #[test]
    fn scm_rights_round_trip_four_fds() {
        let (a, b) = socketpair_stream().unwrap();
        // Four real fds: three pipe ends + one socketpair end.
        let mut p1 = [0i32; 2];
        let mut p2 = [0i32; 2];
        let mut p3 = [0i32; 2];
        let (ca, cb) = socketpair_stream().unwrap();
        assert_eq!(unsafe { libc::pipe(p1.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(p2.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(p3.as_mut_ptr()) }, 0);
        let sent = [p1[0], p2[1], p3[1], ca];
        send_frame(a, b"x", &sent).unwrap();
        // Close the sent ends on this side so the received copies are the
        // only ones left (and are distinct, non -1).
        for f in sent {
            unsafe { libc::close(f) };
        }
        let mut got = Vec::new();
        let body = recv_frame(b, &mut got).unwrap();
        assert_eq!(body, b"x");
        assert_eq!(got.len(), 4, "expected four fds, got {got:?}");
        // The received fds are live: a write through the received stdout
        // end arrives on the read end we kept.
        let marker = [0x5au8];
        assert_eq!(
            unsafe { libc::write(got[FD_STDOUT], marker.as_ptr() as *const _, 1) },
            1
        );
        let mut rb = [0u8; 1];
        assert_eq!(unsafe { libc::read(p2[0], rb.as_mut_ptr() as *mut _, 1) }, 1);
        assert_eq!(rb, marker);
        for f in got {
            unsafe { libc::close(f) };
        }
        unsafe {
            libc::close(p1[1]);
            libc::close(p2[0]);
            libc::close(p3[0]);
            libc::close(cb);
            libc::close(b);
        }
    }

    #[test]
    fn peer_gone_mid_frame_is_an_error_not_a_hang() {
        let (a, b) = socketpair_stream().unwrap();
        // Close the far end: a recv sees EOF (an error, not a hang).
        unsafe { libc::close(b) };
        let mut fds = Vec::new();
        let e = recv_frame(a, &mut fds).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        // A send to a closed peer is EPIPE, not SIGPIPE (MSG_NOSIGNAL).
        // The test process ignores SIGPIPE anyway; MSG_NOSIGNAL makes the
        // write return EPIPE instead of relying on that.
        let e = send_frame(a, b"hello", &[]).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EPIPE));
        unsafe { libc::close(a) };
    }

    // ----- extra fds (ITEM-105 105.1) -----

    fn run_with_extras(extra_fds: Vec<c_int>) -> Run {
        Run {
            path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
            argv: vec![b"sh".to_vec(), b"-c".to_vec(), b"echo hi".to_vec()],
            env: vec![],
            cwd: None,
            extra_fds,
        }
    }

    #[test]
    fn run_round_trips_with_extra_fds() {
        for extras in [vec![], vec![10], (3..11).collect::<Vec<c_int>>()] {
            assert!(extras.len() <= MAX_EXTRA_FDS, "test case within cap");
            let r = run_with_extras(extras.clone());
            let dec = decode_run(&encode_run(&r)).unwrap();
            assert_eq!(dec.extra_fds, extras);
            assert_eq!(dec, r);
        }
    }

    #[test]
    fn run_rejects_too_many_extra_fds() {
        let mut out = encode_run(&run_with_extras(Vec::new()));
        // Overwrite the trailing extra_fds count (last 4 bytes of the
        // zero-extras encoding) with MAX_EXTRA_FDS + 1.
        let len = out.len();
        out[len - 4..].copy_from_slice(&((MAX_EXTRA_FDS as u32) + 1).to_le_bytes());
        assert_eq!(decode_run(&out), Err(FrameError::TooManyEntries));
    }

    #[test]
    fn run_rejects_truncated_extra_fds_count() {
        let enc = encode_run(&run_with_extras(vec![10, 11]));
        // Cut off partway through the extra_fds section (after the count,
        // before the second fd value): Truncated, not a misread frame.
        assert_eq!(decode_run(&enc[..enc.len() - 4]), Err(FrameError::Truncated));
    }

    #[test]
    fn scm_rights_round_trip_four_plus_eight_fds() {
        // The cmsg-widening check: a real socketpair send of 4 + 8 fds,
        // and recv_frame returns all 12 (pre-105.1 widening, the fifth
        // and later fds were cut off by MSG_CTRUNC and silently lost).
        let (a, b) = socketpair_stream().unwrap();
        let mut pipes = [[0i32; 2]; 12];
        for p in &mut pipes {
            assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        }
        let sent: Vec<c_int> = pipes.iter().map(|p| p[1]).collect();
        assert_eq!(sent.len(), RUN_FD_COUNT + MAX_EXTRA_FDS);
        send_frame(a, b"y", &sent).unwrap();
        for f in &sent {
            unsafe { libc::close(*f) };
        }
        let mut got = Vec::new();
        let body = recv_frame(b, &mut got).unwrap();
        assert_eq!(body, b"y");
        assert_eq!(got.len(), 12, "expected all twelve fds, got {got:?}");
        for f in got {
            unsafe { libc::close(f) };
        }
        for p in &pipes {
            unsafe { libc::close(p[0]) };
        }
        unsafe {
            libc::close(a);
            libc::close(b);
        }
    }

    #[test]
    fn oversize_length_prefix_is_rejected() {
        let (a, b) = socketpair_stream().unwrap();
        // Send a frame whose length prefix exceeds the cap.
        let len = ((MAX_FRAME_LEN + 1) as u32).to_le_bytes();
        let mut w = [0u8; 4];
        w.copy_from_slice(&len);
        assert_eq!(
            unsafe { libc::write(a, w.as_ptr() as *const _, w.len()) },
            4
        );
        let mut fds = Vec::new();
        let e = recv_frame(b, &mut fds).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        unsafe {
            libc::close(a);
            libc::close(b);
        }
    }
}
