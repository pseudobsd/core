// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `id` applet: numeric ids only (the console has no user or group database,
//! and the SDK libc lacks `getgrouplist`, docs/records/pseudobsd-applets-165.md
//! "165.2"). No flag: `uid=U gid=G euid=E egid=F groups=a,b`; `-u` / `-g`
//! print the effective user / group id alone.

use std::ffi::OsString;

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    // SAFETY: these libc calls take no arguments and cannot fail.
    let (uid, gid, euid, egid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid(), libc::getegid()) };
    let rest: Vec<OsString> = args.skip(1).collect();
    match rest.as_slice() {
        [] => {
            // SAFETY: a zero-length query returns the count and writes nothing.
            let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) }.max(0) as usize;
            let mut gs = vec![0 as libc::gid_t; n];
            // SAFETY: `gs` holds `n` writable gid_t.
            let got = unsafe { libc::getgroups(n as libc::c_int, gs.as_mut_ptr()) }.max(0) as usize;
            gs.truncate(got);
            let list: Vec<String> = gs.iter().map(|g| g.to_string()).collect();
            println!("uid={uid} gid={gid} euid={euid} egid={egid} groups={}", list.join(","));
        }
        [f] if f == "-u" => println!("{euid}"),
        [f] if f == "-g" => println!("{egid}"),
        _ => {
            eprintln!("usage: id [-u | -g]   (numeric ids only)");
            return 1;
        }
    }
    0
}
