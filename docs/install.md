# Installing PseudoBSD on a PS5

Status (2026-12-15): **run on a console twice.** #257.14 (PS5 13.60,
[`records/installer-257.md`](records/installer-257.md) "257.14") ran steps 1-5 below with a
`FEATURES=psshd/test-prefix` bundle (prefix `/data/pseudobsd-test`, port 2222): unpack, notification,
password login, notification off, marker removed. The release-candidate run (PS5 13.60,
[`records/rc-run-step6.md`](records/rc-run-step6.md)) installed the public repo's default build into an
empty `/data/pseudobsd` on port 22: unpack, first-login password login, nano, vi and pkg installed,
the user-session checks passed. Both sent the ELF through the maintainer's loader tooling (reactor),
not the stock elfldr. **Not yet run on a console:** step 7 (autostart), the lost-password re-send, and
the upgrade and failure paths below. Where a claim is not checked on the
console, the text says so. The bundled `init.elf` is built with `make fetch-bundle bundle`, in this
repo and in the public one (#259.16: the public `contrib/bundle.lock` names the packages' public repos;
`BUNDLE_GIT_BASE` in `contrib/bundle.mk` fetches them from a mirror). Nothing here is a release;
there are no published ELFs while psshd is GPL-3.

## What you need

- A PS5 that already runs an ELF loader listening on port 9021 (the same kind of loader you use for
  other payloads), and a way to send it a file.
- The bundled init ELF: `build/init-bundle.elf`, from `make fetch-bundle bundle` (about 11.9 MB; 11,997,328
  bytes in the 257.14 build). It carries every program, compressed, and unpacks itself on the
  console; there is no PC-side tooling beyond the send.
- Send the **bundled** ELF, not the plain `build/init.elf`. The plain one carries no archive and does
  not unpack anything: it only supervises `/data/pseudobsd/bin/psshd` (read from `init/src/main.rs`
  and `init/src/supervise.rs`, not run on a console). It is what the operator install
  (`tools/pseudobsd-install.sh`) puts files beside; on a fresh console that file does not exist, so
  init's spawn of it fails and, going by the supervise code, init gives up after five failures. Do not
  use it for a first install.

## Steps

1. **Send the bundled init ELF** to the loader on port 9021 with your usual tool.
2. **Wait for the first start to unpack.** Before it starts psshd, init unpacks the archive into
   `/data/pseudobsd`: each file is written under a temporary name, read back and checked against its
   sha256, then renamed. A marker (`var/bundle.installed`) is written last, so a later start of the
   same bundle checks the marker and skips the work. On PS5 13.60 (257.14) the first start wrote
   284 files and psshd was listening about 10 s after the send (unpack plus psshd start).
3. **Read the user and password off the console.** On a start with no password file and no
   `authorized_keys`, psshd generates a password and shows a notification:

       psshd first login
       user: psbsd
       password: xxxxx-xxxxx
       <console IP>:22

   The user is always `psbsd`. The password is two groups of five characters (digits 2-9 and lowercase
   letters except i, l, o, so nothing looks like another). If psshd cannot find the console's IP, the
   last line reads `port 22 (console IP not found)` and you read the IP from your router or the
   console's network settings. On PS5 13.60 (257.14) it showed as a toast titled `Debug:` with
   these four lines (the last one `<console IP>:2222` on the test build).
4. **Log in:** `ssh -p 22 psbsd@<console IP>` and type the password. Port 22 is what the shipped
   `pseudobsd.conf` sets.
5. **After your first accepted login** the notification stops and the pending marker is removed
   (both seen on PS5 13.60, 257.14: no toast 28 s after the login, no `first-login-pending` file).
6. **nano and vi arrive a little later.** Right after the unpack, init installs pkg, nano and vi from
   the bundle on a thread of its own, alongside psshd, which starts at the same time (once per
   bundle: a marker records success for that bundle, so a new bundle installs them again, and a
   failed or killed install is retried by the next init start). A first login can therefore find nano and vi
   missing for a while; a slow or hung pkg does not delay psshd or your login (init gives up on pkg
   after 300 s). The package install on the console is **not checked yet**: the Mac host tests used
   the real pinned pkg, and 257.14 ran only a read-only pkg check (test prefix: `pkg help` exit 0
   with its usage line), not the install.
7. **Make it start on boot.** PseudoBSD has no boot hook of its own; `/` is read-only. Add the same
   bundled init ELF to your loader's autoload list, or send it again after every boot. This is your
   loader's job, not something this repo installs. **Log in once before you reboot:** until the first
   login, every new start of the bundled ELF (a re-send, or the autoload after a reboot) shows a new
   password and the old one stops working (see the next section).

## If you missed the notification

The notification is sent again every 6 seconds for the first 5 minutes after start, then every 60
seconds, until the first accepted login. The pending marker (`etc/psshd/first-login-pending`) is
kept on disk, so if psshd restarts under the same init before anyone logs in, the repeat resumes with
the same password. So wait for the next one, or look at the screen after the next send. How long one toast stays visible, and
whether repeats stack or replace each other, are **not checked** on the PS5 (257.14 saw a toast before the login and none after it, nothing more). There is no
other way to read the password. **If it is lost before a first login, send the bundled ELF again**
(after a reboot, or once the running init is gone: a second init exits while the first holds its lock,
see "Upgrading"). Every new start of the bundled ELF while the first login is still pending (a re-send
or a boot autoload) removes the old `psbsd` password file before psshd starts, so psshd makes and shows
a **new** password and the old one no longer works. It keeps the old file when `authorized_keys`
already holds a key. After the first login nothing under `etc/psshd/` is touched. Built and
host-tested only; **not checked** on a console (257.20).

## Upgrading

Every init, bundled or plain, takes a single-instance lock (`/data/pseudobsd/run/init.lock`). If you
send a new init while the old one is still running, the new one logs `init: another init holds ...,
exiting (no unpack, no psshd)` and exits with status 1; nothing is changed. **Stop the running init
first.** How a user stops it (the loader's own tools, or a reboot) is not documented in the records and
**not checked**; the lock is released when init exits.

What an upgrade does and does not touch: files under `etc/psshd/` that already exist are never
overwritten (the password file, `authorized_keys`, the host key, `pseudobsd.conf`), and every other file
whose size and sha256 already match is left alone. If any file is rewritten, a `VERSION` file left by
the operator install is removed (it names the operator install's ELF hashes and is stale then).

Sending the same bundle again does not repair a file damaged after a successful unpack: its marker
(`var/bundle.installed`) matches, so every file is skipped without being read. To make the next
start re-check and rewrite every file, remove `/data/pseudobsd/var/bundle.installed` (from a login
shell) and send the bundle again. That marker covers the unpacked files only: the packages have
their own (`var/bundle.pkgs-installed`); remove it too to make the next start run pkg again.

## If the unpack fails

The unpack fails closed: psshd is not started, init removes its run marker and exits 1. The klog line
reads `init: BUNDLE UNPACK FAILED, psshd not started: <reason>`, naming paths or hashes. Nothing
was renamed over a good file unless its read-back matched. To retry, send the bundled ELF again (init has already exited, so the lock is free); the next run
repeats the unpack. A package-install failure is
different: it is logged (`init: BUNDLE PACKAGE INSTALL FAILED, psshd starts anyway ...`), psshd is
already running, and the next init start retries it. Reading klog needs a console shell or
tool you already have; this repo does not provide one to a new user.

## Where this comes from

All in [`records/installer-257.md`](records/installer-257.md) unless noted; its "Decisions (final)"
has every decision with its reason (ITEM-257 itself was deleted on close, see git history).

- Which file to send, size, `make bundle`: 257.8; payload size limits (a 17 MB payload loads, a 42 MB
  one is refused): 257.2; decision 2 (one bundled init, compressed archive).
- Plain init's behaviour with no psshd file: `init/src/supervise.rs` (read, not run on a console).
- Unpack, marker, never overwriting `etc/psshd/`, fail-closed lines: 257.9.
- Single-instance lock and the exit on a re-send: 257.9 "Hardening"; plain init takes it too: 257.21.
- A lost first-login password regenerated on re-send: 257.20 (decision 16).
- Stale `VERSION` removal, psshd before pkg, the pkg thread: 257.18.
- Package install, once-marker, fail-open: 257.10; read-only probe in a test-prefix init: 257.17;
  the operator install over a bundled prefix: 257.11.
- The notification text, user `psbsd`, the repeat schedule, the console IP method: 257.3, 257.4, 257.6.
- The password format and when it is generated: 257.5.
- Autostart is the loader's job: decision 4 (`docs/pseudobsd.md` "init and reactor").
