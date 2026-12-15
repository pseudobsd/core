// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! forkd-client -- ITEM-064 probe driver (64.2): connects to the
//! forkd-probe server, sends a command (argv + three fresh pipes by
//! SCM_RIGHTS), times request-to-exit, and writes one result line per
//! command to /data/psshd/forkd-probe-result.txt (read back over zsshd;
//! klog on 3232 is down, #62). The mode comes from
//! /data/psshd/forkd-probe.mode, since reactor sends no argv:
//!
//!   handoff   sh -c 'echo hi'; echo hi; ls /data/psshd; 20 x true
//!   ratchet N N x true (the #41 pipe ratchet, three fresh pipes each)
//!   crash     true; sh -c 'exit 7'; crash; spin (SIGKILL by pid)
//!
//! The client is NOT the fork point: it may use std freely (it is a
//! separate loader-started payload, one of the counts in the ratchet).

// Link the std runtime glue on the PS5 target (see Cargo.toml).
#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

use fork_probe::proto;
use std::ffi::c_int;
use std::io::Write as _;

#[cfg(target_vendor = "sie")]
fn klog(line: &str) {
    ps5::klog::log(line);
}

#[cfg(not(target_vendor = "sie"))]
fn klog(line: &str) {
    eprintln!("{line}");
}

#[cfg(target_vendor = "sie")]
fn main() {
    run();
}

#[cfg(not(target_vendor = "sie"))]
fn main() {
    eprintln!("forkd-client: host build; no console available, exiting 0");
}

#[derive(Debug)]
enum Mode {
    Handoff,
    Ratchet(usize),
    Crash,
}

#[cfg(target_vendor = "sie")]
fn run() {
    let mode = read_mode();
    klog(&format!("forkd-client: mode={mode:?}"));

    let mut result = match std::fs::File::create(proto::RESULT_PATH) {
        Ok(f) => f,
        Err(e) => {
            klog(&format!("forkd-client: cannot create {}: {e}", proto::RESULT_PATH));
            std::process::exit(1);
        }
    };
    let _ = writeln!(result, "forkd-probe: transcript mode={mode:?} (client pid {})", unsafe {
        libc::getpid()
    });

    let mut timings: Vec<u64> = Vec::new();
    match mode {
        Mode::Handoff => {
            for argv in [
                vec!["sh".to_string(), "-c".to_string(), "echo hi".to_string()],
                vec!["echo".to_string(), "hi".to_string()],
                vec!["ls".to_string(), "/data/psshd".to_string()],
            ] {
                let r = run_command(&argv, false, &mut result);
                timings.push(r.ms);
            }
            for _ in 0..20 {
                let r = run_command(&["true".to_string()], false, &mut result);
                timings.push(r.ms);
            }
        }
        Mode::Ratchet(n) => {
            for _ in 0..n {
                let r = run_command(&["true".to_string()], false, &mut result);
                timings.push(r.ms);
            }
        }
        Mode::Crash => {
            for (argv, kill) in [
                (vec!["true".to_string()], false),
                (vec!["sh".to_string(), "-c".to_string(), "exit 7".to_string()], false),
                (vec!["crash".to_string()], false),
                (vec!["spin".to_string()], true),
            ] {
                let r = run_command(&argv, kill, &mut result);
                timings.push(r.ms);
            }
        }
    }

    let summary = format!(
        "forkd-probe: summary commands={} ms(min={} median={} mean={} max={})",
        timings.len(),
        timings.iter().copied().min().unwrap_or(0),
        median(&mut timings),
        mean(&timings),
        timings.iter().copied().max().unwrap_or(0)
    );
    let _ = writeln!(result, "{summary}");
    let _ = result.flush();
    klog(&summary);
    klog("forkd-client: done");
}

/// The outcome of one command, for the result line.
struct Outcome {
    argv: Vec<String>,
    pid: i32,
    raw: c_int,
    byte: Option<u8>,
    status: proto::Status,
    ms: u64,
    out: Vec<u8>,
    err: Vec<u8>,
}

/// Run one command: three fresh pipes, connect, send the far ends, read
/// `STARTED`, optionally SIGKILL the pid (for `spin`), read `DONE`, drain
/// stdout/stderr, and write one result line.
#[cfg(target_vendor = "sie")]
fn run_command(argv: &[String], kill_pid: bool, result: &mut std::fs::File) -> Outcome {
    let t0 = std::time::Instant::now();

    // Three fresh pipes: stdin, stdout, stderr. The far ends (the child's)
    // are sent; the near ends stay here.
    let stdin = pipe().expect("stdin pipe");
    let stdout = pipe().expect("stdout pipe");
    let stderr = pipe().expect("stderr pipe");

    let client = match proto::connect_sock(proto::SOCK_PATH) {
        Ok(fd) => fd,
        Err(e) => {
            let o = Outcome {
                argv: argv.to_vec(),
                pid: -1,
                raw: 0,
                byte: None,
                status: proto::Status::Crashed,
                ms: t0.elapsed().as_millis() as u64,
                out: Vec::new(),
                err: format!("connect: {e}").into_bytes(),
            };
            write_outcome(result, &o);
            return o;
        }
    };

    // Send [stdin read end, stdout write end, stderr write end].
    let sent = [stdin.0, stdout.1, stderr.1];
    if let Err(e) = proto::send_request(client, argv, sent) {
        let _ = writeln!(result, "forkd-probe: send failed for {argv:?}: {e}");
    }

    // Close the client's copies of the sent ends, and the stdin write end
    // (the probe sends no stdin, so the child's read(0) sees EOF).
    for f in [stdin.0, stdin.1, stdout.1, stderr.1] {
        unsafe { libc::close(f) };
    }

    // STARTED <pid>
    let started = proto::read_line(client);
    let pid = started
        .strip_prefix("STARTED ")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);

    if kill_pid && pid > 0 {
        // SAFETY: kill the busy-loop child; the server reaps it.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    // DONE pid=<pid> wait=0x<hex> byte=<none|N> status=...
    let done = proto::read_line(client);
    let (raw, byte) = parse_done(&done);

    // Drain stdout/stderr now that the child has exited (small output, so
    // it is already buffered in the pipes).
    let out = proto::read_all(stdout.0);
    let err = proto::read_all(stderr.0);
    for f in [stdout.0, stderr.0] {
        unsafe { libc::close(f) };
    }
    unsafe { libc::close(client) };

    let status = proto::decode_status(raw, byte);
    let o = Outcome {
        argv: argv.to_vec(),
        pid,
        raw,
        byte,
        status,
        ms: t0.elapsed().as_millis() as u64,
        out,
        err,
    };
    write_outcome(result, &o);
    klog(&format!(
        "forkd-client: {:?} pid={} wait=0x{raw:x} byte={} status={status} ms={}",
        argv,
        pid,
        byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string()),
        o.ms
    ));
    o
}

/// Parse the `DONE` line into (raw_status, status_byte).
fn parse_done(line: &str) -> (c_int, Option<u8>) {
    let mut raw = 0i32;
    let mut byte = None;
    for tok in line.split_whitespace() {
        if let Some(v) = tok.strip_prefix("wait=0x") {
            raw = i32::from_str_radix(v, 16).unwrap_or(0);
        } else if let Some(v) = tok.strip_prefix("byte=") {
            byte = match v {
                "none" => None,
                n => n.parse::<u8>().ok(),
            };
        }
    }
    (raw, byte)
}

fn write_outcome(result: &mut std::fs::File, o: &Outcome) {
    let b = match o.byte {
        Some(v) => v.to_string(),
        None => "none".to_string(),
    };
    let argv_repr = o
        .argv
        .iter()
        .map(|a| format!("{a:?}"))
        .collect::<Vec<_>>()
        .join(" ");
    let _ = writeln!(
        result,
        "cmd {argv_repr} pid={} wait=0x{:x} byte={b} status={} ms={} out={} err={}",
        o.pid,
        o.raw,
        o.status,
        o.ms,
        escape(&o.out),
        escape(&o.err)
    );
}

/// A one-line, lossily-escaped rendering of a byte buffer (newlines and
/// control bytes as `\n` / `\xNN`).
fn escape(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            b'"' => s.push_str("\\\""),
            0x20..=0x7e => s.push(c as char),
            other => s.push_str(&format!("\\x{other:02x}")),
        }
    }
    s
}

fn pipe() -> std::io::Result<(c_int, c_int)> {
    let mut fds = [0i32; 2];
    // SAFETY: fds is live for the call.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

#[cfg(target_vendor = "sie")]
fn read_mode() -> Mode {
    let s = std::fs::read_to_string(proto::MODE_PATH).unwrap_or_default();
    let mut it = s.split_whitespace();
    match it.next() {
        Some("handoff") => Mode::Handoff,
        Some("ratchet") => Mode::Ratchet(it.next().and_then(|n| n.parse().ok()).unwrap_or(0)),
        Some("crash") => Mode::Crash,
        _ => {
            klog("forkd-client: no mode file; defaulting to handoff");
            Mode::Handoff
        }
    }
}

fn mean(xs: &[u64]) -> u64 {
    if xs.is_empty() {
        0
    } else {
        xs.iter().sum::<u64>() / xs.len() as u64
    }
}

fn median(xs: &mut [u64]) -> u64 {
    if xs.is_empty() {
        return 0;
    }
    xs.sort_unstable();
    xs[xs.len() / 2]
}
