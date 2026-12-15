// psshd library crate: exposes `platform` so the `psshd` binary and the
// tools/spawn-accept workspace member share one copy of the PS5 runtime
// pieces. The vendored PS5 crates are still named only under src/platform/
// (and Cargo.toml scaffolding); see the platform-boundary section of CLAUDE.md.

pub mod platform;

// psshd's exec policy over the spawn library (ITEM-037 #37.1): shell
// resolution, `$SHELL -c` argv/env, ExitStatus -> SSH mapping. Pure
// functions, host-tested through host-tests/src/lib.rs.
pub mod exec;

// The PREFIX directory tree psshd creates at start (ITEM-027 #27.6).
pub mod layout;

// psshd's run-time settings: port, control port, thread name, state
// directory (ITEM-155). Portable; host-tested through host-tests/src/lib.rs.
pub mod config;

// psshd-side terminal (ITEM-024 #24.2): the line discipline psshd plays for
// a pty-req, since the console has no kernel PTY. Pure, no I/O;
// host-tested through host-tests/src/lib.rs.
pub mod terminal;

// Framed-message codec for the PTY control descriptor (ITEM-107 #107.5),
// shared by psshd (the master side, #131) and the runtime shim (#132).
// Pure, no I/O, no allocation on the decode path; host-tested through
// host-tests/src/lib.rs.
pub mod ptyctl;

// Portable SFTP backend (ITEM-025 #25.2): a russh-sftp Handler over std::fs.
// No PS5-specific calls; host-tested through host-tests/src/lib.rs.
pub mod sftp;

// psshd's accept loop with a self-rebuilding listener (ITEM-160): a dead
// tcp/2222 listener after a wake from rest is dropped and bound again in
// this process. std + tokio only; host-tested through host-tests/src/lib.rs.
pub mod listen;

// #214: late-resize SIGWINCH claim after the control loop stops (host-tested).
pub mod resize;

// #257.6: the first-login password on the console until the first login
// (std only; host-tested through host-tests/src/lib.rs).
pub mod first_login;
