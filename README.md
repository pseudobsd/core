# PseudoBSD

PseudoBSD is a small base system for a jailbroken PlayStation 5, written mostly in Rust. You log in
over ssh and get a shell and a POSIX-like userland.

- **psshd**: an SSH server (built on [russh](https://crates.io/crates/russh)) with SFTP (`sftp` and `scp`
  moved files up to 134217735 B both ways with equal sha256s on the console; `docs/sftp.md`,
  `docs/records/sftp-25.md`) and a set of rescue builtins it falls back to when no shell file is installed:
  `ls cat cp rm mkdir ps kill reboot echo` were run on the console in psshd itself
  (`docs/records/rescue-and-exec-live-37-38.md`); `rmdir mv uptime df` are built in
  (`src/platform/builtins/mod.rs`) and were run on the console only in the separate maintenance-shell
  build, not in psshd's no-shell fallback (`docs/records/maint-shell-161.md`, Stage A).
- **init**: a supervisor that starts psshd and restarts it.
- **A spawn library**: a clean-room program loader and `Command`/`spawn` API for the console
  (`docs/spawn-mechanism.md`).
- **sh**: [brush](https://github.com/reubeno/brush) built as the shell (`contrib/sh`).
- **Userland**: [uutils](https://github.com/uutils/coreutils) coreutils as one multicall program
  (`contrib/coreutils`), plus `wget`, the network commands `ifconfig`, `nc`, `ping`, `scp` and `sntp`,
  and diffutils. `docs/commands.md` lists every command in this tree.

Editors, the package tool and other ports live in their own repositories and build against this one
through `tools/package-kit/`.

PseudoBSD started from [zsshd](https://github.com/jinxcase000/zsshd) as its initial base and is now its
own base system. The server is written new; a few commands are still built from zsshd's C sources
(`contrib/net/zsshd/`, `contrib/zsshd-cmds/`).

Note on references: paths such as `docs/records/...` and numbers such as `#169` name files and
backlog items of the private development repository this tree is exported from. They are provenance for
each claim, and not all of them exist in this repository.

## What you need

- A PS5 that you can already run payloads on (a jailbroken console with a payload loader). This
  project does not jailbreak the console and does not ship an exploit.
- To build from source: the PS5 payload SDK v0.45 (`PS5_PAYLOAD_SDK` in the `Makefile`; the zip's sha256
  is `PS5_SDK_SHA256` in `.gitea/workflows/release.yml`).
- A Mac or Linux machine with `ssh` to log in from.

## Firmware

| Console | Firmware | Status |
|---|---|---|
| PS5 | 13.60 | The only PS5 firmware psshd has been run on. Read from the console: `fw=0x13600007` (`docs/records/dynlib-probe-124-7.md`, "Raw evidence", line 59), and psshd's own start line `psshd: firmware 0x13600007 (13.60)` (2026-12-15, `docs/records/firmware-check-258.md` "Live check"). |
| PS5 | any other | Not checked. Do not assume it works. The spawn loader uses a fixed breakpoint offset of 58 (`src/platform/procspawn/constants.rs`); whether that or anything else differs on other PS5 firmware is untested. |
| PS4 | any | Not supported. The PS4 is a separate console and firmware line; process spawn is broken there (`docs/planning/ps4-work.md`). |

psshd reads the firmware at start and writes it to klog, with a warning on any release other than
PS5 13.60; it keeps running either way (`src/platform/firmware.rs`). On a PS5 13.60 start (2026-12-15)
klog read `psshd: firmware 0x13600007 (13.60)` and no warning line (`docs/records/firmware-check-258.md`
"Live check"). The warning itself is host-tested only: no other firmware has been run.

## Install, first login and autostart

**What has run on a console (2026-12-15, PS5 13.60):** steps 1-5 with the default build of this
public tree (prefix `/data/pseudobsd`, port 22) into an empty `/data/pseudobsd`: unpack, psshd on
port 22, first login with the generated password, and the package install of step 5; a second send
then found step 7's lock (`docs/records/rc-run-step6.md`). Earlier, steps 1-4 and the end of the
notification after the first login ran with a test build (`docs/records/installer-257.md` "257.14").
**Not yet run on a console:** step 6 (your loader's job) and step 7's upgrade itself. In the
default-build run the password was read from the console's file system, not off the screen, and the
notification was not seen on screen. Where a detail is not checked on the console, the step says so.

No ELFs are published (see License posture), so you build the bundled `init` ELF yourself:
`make fetch-bundle bundle`, with the same SDK settings as `make` and `zstd` on your PATH.
`fetch-bundle` clones the package tool, nano and vi at the commits `contrib/bundle.lock` pins (from
`https://github.com/pseudobsd/`; `BUNDLE_GIT_BASE=<url prefix ending in />` fetches them from a
mirror instead), builds them and checks each result's sha256 against the lock (an arm64 host: the
hashes hold for one host architecture). `bundle` then writes `build/init-bundle.elf`. Those GitHub
repos are not populated yet; until they are, this works only with `BUNDLE_GIT_BASE` pointing at a mirror.

What you need: a PS5 already running an ELF loader that listens on port 9021, a way to send it a file,
and the bundled ELF (`build/init-bundle.elf`, about 11.9 MB, carrying every program compressed).
Send the **bundled** ELF, not the plain `build/init.elf`: the plain one carries no archive and only
supervises `/data/pseudobsd/bin/psshd`, which does not exist on a fresh console
(`docs/install.md` "What you need").

1. **Send the bundled init ELF** to the loader on port 9021 with your usual tool
   (`docs/install.md` step 1).
2. **Wait for the first start to unpack.** Before it starts psshd, init unpacks the archive into
   `/data/pseudobsd`: each file is written under a temporary name, read back, checked against its
   sha256 and renamed; a marker (`var/bundle.installed`) is written last, so a later start of the same
   bundle skips the work. On PS5 13.60 the first start (284 files) took about 10 seconds from the send
   to psshd listening (`docs/install.md` step 2; `init/src/unpack.rs`). It fails closed: psshd is not started and the klog line reads
   `init: BUNDLE UNPACK FAILED, psshd not started: <reason>`; send the ELF again to retry
   (`docs/install.md` "If the unpack fails").
3. **Read the user and password off the console.** With no password file and no `authorized_keys`,
   psshd generates a password and shows a notification with the user (`psbsd`), the password (two
   groups of five characters) and `<console IP>:22`; if it cannot find the IP the last line reads
   `port 22 (console IP not found)`. The notification repeats every 6 seconds for 5 minutes, then every
   60 seconds, until the first accepted login, and a pending marker survives a restart
   (`docs/install.md` step 3 and "If you missed the notification"; `docs/records/installer-257.md`
   257.3-257.6). On PS5 13.60 it showed as a toast titled `Debug:` with those four lines (257.14).
   How long one toast stays visible is not measured. If you lose the password before a first login
   there is no recovery step.
4. **Log in:** `ssh -p 22 psbsd@<console IP>` and type the password; port 22 is what the shipped
   `pseudobsd.conf` sets (`docs/install.md` step 4). After the first accepted login the notification
   stops (seen on PS5 13.60, on the test build's port 2222).
5. **nano and vi arrive a little later.** Alongside psshd, init installs the package tool, nano and
   vi from the bundle on a background thread: once per bundle (a marker records success; a new bundle
   installs them again), retried by the next init start if it failed, and given up on after 300 s without delaying psshd or your login. A first login
   can find them missing for a while. On PS5 13.60 the install finished in under 30 seconds after the
   send (`docs/records/rc-run-step6.md`; `docs/install.md` step 6;
   `docs/records/installer-257.md` 257.10, 257.18; `init/src/main.rs`, `init/src/unpack.rs`).
6. **Autostart.** PseudoBSD has no boot hook of its own and `/` is read-only: add the same bundled init
   ELF to your loader's autoload list, or send it again after every boot. That is your loader's job
   (`docs/install.md` step 7).
7. **Upgrade.** Stop the running init first: a second bundled init finds the single-instance lock
   (`/data/pseudobsd/run/init.lock`), logs `init: another init holds ...` and exits 1, changing
   nothing. How to stop it is not documented and not checked. An upgrade never overwrites existing
   files under `etc/psshd/` (password file, `authorized_keys`, host key, `pseudobsd.conf`)
   (`docs/install.md` "Upgrading").

**Maintainer install, not for users.** `tools/pseudobsd-install.sh` puts a build's files into
`/data/pseudobsd` on the maintainer's own console from a development machine and uploads the plain
`init.elf` to the maintainer's loader tooling. It targets the maintainer's setup (its own user and
hosts), so it is not an install path for anyone else, and it is not described further here
(header of `tools/pseudobsd-install.sh`, read 2026-12-15).

## Known limits

Each limit below names the doc or item that states it.

- **Some commands cannot start other commands.** `xargs`, `find -exec`, awk `system()` and
  `env <cmd>` fail on the console, because they start their command with a plain `execve`, which the
  console refuses for a payload ELF. awk `system()` runs nothing: `awk 'BEGIN{system("echo hi"); print "after"}'` printed only `after`,
  and the awk process exited 0 (that is all that was observed; it is not known what `system()` itself
  returned). Run the command from `sh` instead. Item #169;
  `docs/pseudobsd.md` D11; `docs/records/pseudobsd-applets-165.md` "165.9". That `find -exec` and
  `env <cmd>` fail is inferred from the same cause; only `xargs` and awk were run.
- **Ctrl-C does not stop a builtin-only loop.** `sh` ignores SIGINT and forwards it only while an
  external command runs, so `while :; do :; done` cannot be interrupted, Ctrl-C at the prompt does not
  clear the line, `trap '...' INT` never runs, and a background job gets the forwarded SIGINT.
  Item #221; `docs/records/sh-sigint-213.md` "(d) Left out".
- **Third-party programs leak 16 KiB of kernel pipe space per start.** Programs outside the fork
  server's fork set (third-party ELFs, and `sort`, `env` and `tail`) are started by the loader, and
  each start leaks one 16 KiB pipe buffer until the console is rebooted. `docs/pseudobsd.md` D6;
  `docs/pipe-space.md`.
- **No kernel PTY.** The console has none for a payload, so psshd plays the line discipline itself
  (an emulated PTY). Full-screen programs work to the extent that emulation does. `docs/terminal.md`.
- **No port forwarding.** `ssh -L`, `-D` and `-R` are refused. Item #200.
- **No session reattach.** When the ssh connection drops, the shell and what it was running are
  killed; there is no detach and no reattach. Item #199.
- **A latent crash in the forked `sh` is held off, not fixed.** A stale pointer in the forked shell
  (brush and tokio) is hidden by an allocator quarantine; the root cause is not found, so a change to
  allocation order could bring it back. Item #84; `contrib/sh/src/fork_quarantine.rs`.

## License

The code in this repository is **GPL-3.0-or-later**, because psshd links
[ps5-rust](https://github.com/neokuze/ps5-rust) (GPL-3.0-or-later) and GPL parts of the PS5 payload
SDK. [`LICENSE`](LICENSE) is the license text. Relicensing to MIT OR Apache-2.0 is planned for
when no GPL code is linked; it has not happened and is on hold.

**License posture.** Until that relicense, build locally: no tagged release and no published ELFs
exist, because a build distributed under GPL-3 stays GPL-3 for whoever received it, and publishing one
while GPL code is linked would lock the project into GPL. Anyone who builds from this tree owns a
GPL-3.0-or-later binary; the source it was built from is described below. (This paragraph states the
current posture and is changed only by the project's maintainer when that posture changes.)

Each program under `contrib/` keeps its own license. Read from the tree:

| Program | License | Where |
|---|---|---|
| `sh` (the `contrib/sh` wrapper) | GPL-3.0-or-later | `contrib/sh/Cargo.toml` |
| `sysutils` | GPL-3.0-or-later | `contrib/sysutils/Cargo.toml` |
| `wget` (`mwget`) | GPL-3.0-only | `contrib/wget/Cargo.toml`; `contrib/wget/LICENSE` |
| `brush-core` | MIT | `contrib/brush-core-fbd1eb3/LICENSE` |
| `uucore`, `uu_du` | MIT | `contrib/uucore-0.13.0/LICENSE`, `contrib/uu_du-0.13.0/LICENSE` |
| `diffutils` | MIT OR Apache-2.0 | `contrib/diffutils-0.6.0/LICENSE-MIT`, `LICENSE-APACHE` |
| `coreutils` (the multicall), `hello`, `heap-probe` | GPL-3.0-or-later | their `Cargo.toml`; their `LICENSE` |
| `net` (`ifconfig`, `nc`, `ping`, `sntp`) | MIT | `contrib/net/net_main.c`; `contrib/net/zsshd/LICENSE.zftpd` |
| `zsshd-cmds` | MIT | `contrib/zsshd-cmds/main.c` |

## Source for a build

The corresponding source of a build of this tree is:

1. this repository at the commit you built from, and
2. [ps5-rust](https://github.com/neokuze/ps5-rust) at the commit the `Makefile` pins
   (`PS5_RUST_REV`; `make` clones it into `vendor/ps5-rust`), together with the PS5 payload SDK
   v0.45 named above.

The Makefile and `docs/rust.md` "Deterministic builds" describe how to rebuild the same ELFs.
