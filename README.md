# PseudoBSD

PseudoBSD is a small base system for a [liberated](https://youtu.be/lOIBaInUXIc) PlayStation 5, written mostly in Rust. You log in
over ssh and get a shell and a POSIX-like userland.

- **psshd**: an SSH server (built on [russh](https://crates.io/crates/russh)) with SFTP and `scp`
  (tested with files of up to 128 MiB). When no shell is installed it falls back to a small set of
  builtins (`ls`, `cat`, `cp`, `rm`, `mkdir`, `ps`, `kill`, `reboot`, `echo` and a few more).
- **init**: a supervisor that starts psshd and restarts it.
- **A spawn library**: its own program loader and `Command`/`spawn` API for the console.
- **sh**: [brush](https://github.com/reubeno/brush), a "bash/POSIX-compatible shell implemented in Rust"
  (its author's description), built as the shell (`contrib/sh`).
- **Userland**: [uutils](https://github.com/uutils/coreutils) coreutils as one multicall program
  (`contrib/coreutils`), the network commands `ifconfig`, `nc`, `ping`, `scp` and `sntp`, and diffutils.
  `wget` comes with the bundle as a package, from its own repository (`wget-rust`).

Editors, the package tool and other ports live in their own repositories and build against this one
through `tools/package-kit/`.

PseudoBSD started from [zsshd](https://github.com/jinxcase000/zsshd) as its initial base and is now its
own base system. The server is written new; a few commands are still built from zsshd's C sources
(`contrib/net/zsshd/`, `contrib/zsshd-cmds/`).

**Status:** early, with one maintainer. Issues are welcome; outside contributions are not being
taken yet.

## What you need

- A PS5 that you can already run payloads on: a liberated console with an ELF loader listening on
  port 9021, and a way to send it a file. This project does not liberate the console.
- To build from source only (not to install a release): the PS5 payload SDK v0.45 (`PS5_PAYLOAD_SDK` in the `Makefile`; the zip's sha256 is
  `PS5_SDK_SHA256` in `.gitea/workflows/release.yml`), and `zstd` on your PATH.
- Any machine with a working ssh client to log in from (macOS, Linux, the BSDs, Windows' built-in
  OpenSSH, ...).

## Firmware

Tested on **PS5 firmware 13.60** only. Other PS5 firmware is untested: do not assume it works. psshd
writes the firmware it finds to klog at start, with a warning on anything other than 13.60, and keeps
running either way.

## Install from a release

Each tagged release of `pseudobsd/core` (on GitHub or GitLab) carries the bundled `init` ELF and the
files that go with it. Download `init-bundle.elf` and `SHA256SUMS` from the release page into one
directory and check the ELF:

```
shasum -a 256 -c SHA256SUMS
```

(or `sha256sum -c SHA256SUMS` where `shasum` is missing). It must print `init-bundle.elf: OK`; this
catches a damaged download, not a forged one. Then go on at "Install and first login" below. The release's other
files are `THIRD-PARTY-NOTICES`, `LICENSE`, the `LICENSE` of each contrib and bundled program, and
`SOURCE-COMMITS` (see "Source for a build").

## Build from source

The alternative to a release: build the bundled `init` ELF yourself:

```
make fetch-bundle bundle
```

with the same SDK settings as `make`. `fetch-bundle` fetches the package tool and the nano and vi
clones at the commits `contrib/bundle.lock` pins (from `https://github.com/pseudobsd/`;
`BUNDLE_GIT_BASE=<url prefix ending in />` fetches them from a mirror instead), builds them and checks
each result's sha256 against the lock. The pinned hashes are for an arm64 build host. The four
package repos (pkg, nano-rust, vi-rust, wget-rust) are public at `https://github.com/pseudobsd/<name>`
and `https://gitlab.com/pseudobsd/<name>`; `BUNDLE_GIT_BASE=https://gitlab.com/pseudobsd/` fetches
them from GitLab.

The result is `build/init-bundle.elf` (about 12 MB), which carries every program compressed. Send
that one, not the plain `build/init.elf`: the plain one carries no programs and only supervises a
psshd that a fresh console does not have.

## Install and first login

1. **Send `init-bundle.elf`** (the release download, or `build/init-bundle.elf` from your own build) to your loader on port 9021 with your usual tool.
2. **Wait about 10 seconds.** On its first start init unpacks everything into `/data/pseudobsd`,
   checking every file, then starts psshd. A later start of the same bundle skips the unpack. If the
   unpack fails, psshd is not started and klog reads
   `init: BUNDLE UNPACK FAILED, psshd not started: <reason>`; send the ELF again to retry.
3. **Read the user and password off the screen.** With no password file and no `authorized_keys`,
   psshd makes a password and shows a notification (a toast titled `Debug:`) with the user (`psbsd`),
   the password (two groups of five characters) and `<console IP>:22`. If it cannot find the IP, the
   last line reads `port 22 (console IP not found)`. The notification repeats every 6 seconds for 5
   minutes, then every 60 seconds, until the first login, including across a restart. If you lose the
   password before logging in, there is no way to recover it.
4. **Log in:** `ssh psbsd@<console IP>` and type the password. The notification then stops.
5. **The nano and vi clones arrive a little later.** In the background, init installs the package
   tool and the nano and vi clones from the bundle, usually within about 30 seconds. If you log in
   very quickly they may not be there yet. A failed install is retried on the next start.
6. **Autostart.** PseudoBSD has no boot hook of its own and `/` is read-only: add the same
   `init-bundle.elf` to your loader's autoload list, or send it again after every boot.

**Upgrading:** a second init refuses to run while one is already running (it logs
`init: another init holds ...` and exits, changing nothing), and there is no documented way yet to
stop the running one. An upgrade never overwrites files under `/data/pseudobsd/etc/psshd/` (the
password file, `authorized_keys`, the host key and `pseudobsd.conf`).

## After you log in

- **Where things are:** everything lives under `/data/pseudobsd`: programs in `bin/`, psshd's
  settings and credentials in `etc/psshd/`, the package database in `var/db/pkg`.
- **Settings:** `/data/pseudobsd/etc/psshd/pseudobsd.conf`, one `key = value` per line. `port` (22 as
  shipped) is the ssh port. psshd reads it at start.
- **Key login:** put your public key, one `<algorithm> <base64> [comment]` line per key (for example
  `ssh-ed25519 AAAA... me@laptop`), in `/data/pseudobsd/etc/psshd/authorized_keys` and log in as the
  same user (`psbsd`). psshd reads the file only at start, so a new key works after the next start
  (reboot and send the ELF again).
- **Packages:** `pkg` installs packages in FreeBSD's pkg file format from a local file:
  `pkg install <file>.pkg`, `pkg info` (all installed) or `pkg info <name>`, `pkg remove <name>`. No
  package repository is served yet.

## Known limits

- **Some commands cannot start other commands.** `xargs`, `find -exec`, awk `system()` and
  `env <cmd>` fail, because they start their command with a plain `execve`, which the console refuses
  for a payload ELF (awk's `system()` silently runs nothing). Run the command from `sh` instead.
- **Ctrl-C does not stop a builtin-only loop.** `sh` ignores SIGINT and forwards it only while an
  external command runs, so `while :; do :; done` cannot be interrupted, Ctrl-C at the prompt does not
  clear the line, `trap '...' INT` never runs, and a background job gets the forwarded SIGINT.
- **Third-party programs leak 16 KiB of kernel pipe space per start.** psshd starts a command one
  of two ways. Its own common commands (`ls`, `cat`, `cp`, `mv`, `rm` and the rest of the fork set)
  are forked inside an already-running process and cost nothing. Everything else (any third-party
  ELF, and `sort`, `env` and `tail`) is started as a new payload by psshd's loader, and every
  payload built with the PS5 payload SDK runs the SDK's start-up code. That code gets kernel memory
  access by taking over one pipe the loader hands it and pointing the pipe's buffer at kernel
  memory; the pipe's original 16 KiB buffer is then referenced by nothing, so the kernel never
  frees it. The space is global and fixed at boot: when it runs out, every new pipe fails, and psshd
  reports `pipe space exhausted (ENOMEM on ...)` when it cannot start a command. A reboot
  clears it.
  - Measured on PS5 13.60, clean boot: about 2150 pipes could be created; 200 forked `ls` left that
    number unchanged, and 10 loader-started `sort` lowered it by exactly 10. So roughly 2000
    loader starts fit in one boot, fewer while other programs hold pipes open.
  - The fix is psshd's own start-up code in place of the SDK's; it is planned, not done.
- **No kernel PTY.** The console has none for a payload, so psshd plays the line discipline itself
  (an emulated PTY). Full-screen programs work to the extent that emulation does.
- **No port forwarding.** `ssh -L`, `-D` and `-R` are refused.
- **No session reattach.** When the ssh connection drops, the shell and what it was running are
  killed; there is no detach and no reattach.
- **A latent crash in the forked `sh` is held off, not fixed.** A stale pointer in the forked shell
  is hidden by a workaround; its root cause is not found yet.

## License

The code in this repository is **GPL-3.0-or-later**, because psshd links
[ps5-rust](https://github.com/neokuze/ps5-rust) (GPL-3.0-or-later) and GPL parts of the PS5 payload
SDK. [`LICENSE`](LICENSE) is the license text. Relicensing to MIT OR Apache-2.0 is planned for
when no GPL code is linked; it has not happened and is on hold.

**License posture.** The only ELFs that go out are tagged releases, each GPL-3.0-or-later, each with
`THIRD-PARTY-NOTICES` and `SOURCE-COMMITS` (the exact source commits it was built from). No other ELFs
are published; anything else you run, you build from this tree yourself. No outside contributions are
being solicited until the relicense question is settled.

Each program under `contrib/` keeps its own license, and so does each program the bundle installs:

| Program | License | Where |
|---|---|---|
| `sh` (the `contrib/sh` wrapper) | GPL-3.0-or-later | `contrib/sh/Cargo.toml` |
| `sysutils` | GPL-3.0-or-later | `contrib/sysutils/Cargo.toml` |
| `brush-core` | MIT | `contrib/brush-core-fbd1eb3/LICENSE` |
| `uucore`, `uu_du` | MIT | `contrib/uucore-0.13.0/LICENSE`, `contrib/uu_du-0.13.0/LICENSE` |
| `diffutils` | MIT OR Apache-2.0 | `contrib/diffutils-0.6.0/LICENSE-MIT`, `LICENSE-APACHE` |
| `coreutils` (the multicall), `hello`, `heap-probe` | GPL-3.0-or-later | their `Cargo.toml`; their `LICENSE` |
| `net` (`ifconfig`, `nc`, `ping`, `sntp`) | MIT | `contrib/net/net_main.c`; `contrib/net/zsshd/LICENSE.zftpd` |
| `zsshd-cmds` | MIT | `contrib/zsshd-cmds/main.c` |
| `pkg` (the package tool, bundled) | MIT OR Apache-2.0 | its own repository, `pseudobsd/pkg` |
| the nano and vi clones (bundled) | MIT | their own repositories, `pseudobsd/nano-rust`, `pseudobsd/vi-rust` |
| `wget`, the wget clone (bundled) | GPL-3.0-only | its own repository, `pseudobsd/wget-rust` |

## Source for a build

The corresponding source of a release is the `SOURCE-COMMITS` file in the release: it names the commit
of this repository the release was built from, the platform library and its pinned commit, each bundled
package repository and its commit, and the PS5 payload SDK version and zip sha256. `THIRD-PARTY-NOTICES`
in the release lists the third-party code in it and its licenses.

For a build you make yourself, the corresponding source is:

1. this repository at the commit you built from, and
2. [ps5-rust](https://github.com/neokuze/ps5-rust) at the commit the `Makefile` pins
   (`PS5_RUST_REV`; `make` clones it into `vendor/ps5-rust`), together with the PS5 payload SDK
   v0.45 named above.

The Makefile describes how to rebuild the same ELFs.
