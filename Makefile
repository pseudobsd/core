# Build psshd as a PS5 std payload.
#
# One command:    make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
#
# What this does:
#   - Stages a local checkout of ps5-rust (GPL-3.0-or-later; same license
#     as psshd until #21) into ./vendor/ps5-rust at the commit
#     docs/rust.md pins (PS5_RUST_REV below). The clone is .gitignored;
#     ps5-rust source never lands in the psshd tree. The spike's
#     verdict is GO (docs/decisions/0001-spike-verdict.md), so
#     backlog item #21 replaces the vendor clone with a bespoke runtime
#     under src/platform/ and swaps the license to dual MIT OR Apache-2.0.
#   - Builds with the nightly rustup toolchain (see rust-toolchain.toml)
#     through prospero-clang (CARGO_TARGET_X86_64_SIE_PS5_STD_LINKER).
#   - Embedded absolute paths (std sources in the toolchain sysroot, registry
#     crates in CARGO_HOME, this checkout, target/) are trimmed by cargo's
#     release-profile `trim-paths = "all"`, passed below as `--config` on the
#     PS5 cargo line only (#168.1, docs/records/build-reuse-168.md), so a
#     rebuild of one commit gives the same ELF bytes in every worktree of one
#     host. Not in Cargo.toml: a cargo older than 1.101 (e.g. brew's stable
#     cargo) refuses the key and could not even parse the manifest. The Intel MBP and Apple
#     Silicon MBA still differ: cargo hashes the host triple into crate
#     metadata (ITEM-044).
#   - Strips with prospero-strip (what ps5-rust's own `make std` does)
#     to produce ./build/psshd.elf -- the payload to send.
#
# Requires:
#   - rustup with nightly-<host> installed (rust-toolchain.toml will
#     install it on first `cargo` if rustup is on PATH; a brewed stable
#     cargo ignores rust-toolchain.toml -- see zsshd docs/rust.md
#     "Pitfalls").
#   - Homebrew llvm + lld (or equivalent) on PATH.
#   - PS5_PAYLOAD_SDK pointing at a ps5-payload-sdk v0.45 extraction
#     whose zip sha256 equals PS5_SDK_SHA256 in
#     .gitea/workflows/release.yml.
#   - Network access the first time (to clone ps5-rust); then offline.

PS5_RUST_REPO ?= https://github.com/neokuze/ps5-rust.git
PS5_RUST_REV  ?= 19a6ac0
PS5_RUST_DIR  := vendor/ps5-rust

# clean / clean-all do not need the SDK (ITEM-009): only enforce it when
# some other goal is requested.
ifneq ($(filter-out clean clean-all,$(or $(MAKECMDGOALS),all)),)
ifeq ($(PS5_PAYLOAD_SDK),)
$(error PS5_PAYLOAD_SDK is unset; point it at a ps5-payload-sdk v0.45 extraction)
endif
endif

ELF := build/psshd.elf
UNSTRIPPED := target/x86_64-sie-ps5-std/release/psshd

# ITEM-029 #29.4: the clean-room acceptance driver. Lives at
# tools/spawn-accept/ as a workspace member; cargo build --release
# produces the unstripped binary alongside psshd's.
ACCEPT_ELF := build/spawn-accept.elf
ACCEPT_UNSTRIPPED := target/x86_64-sie-ps5-std/release/spawn-accept

# ITEM-037 #37.3: hello-world contrib ELF (contrib/hello, a workspace
# member built by the same cargo invocation).
HELLO_ELF := build/hello.elf
HELLO_UNSTRIPPED := target/x86_64-sie-ps5-std/release/hello

# ITEM-027 #27.2: uutils multicall contrib ELF (contrib/coreutils, a
# workspace member built by the same cargo invocation).
COREUTILS_ELF := build/coreutils.elf
COREUTILS_UNSTRIPPED := target/x86_64-sie-ps5-std/release/coreutils

# ITEM-027 #27.3: brush as the sh contrib ELF (contrib/sh, a workspace
# member built by the same cargo invocation).
SH_ELF := build/sh.elf
SH_UNSTRIPPED := target/x86_64-sie-ps5-std/release/sh

# #167.1: net, the zsshd network commands (ifconfig nc ping sntp scp) as one C multicall ELF,
# zsshd's own sources compiled unchanged plus glue (contrib/net). Plain prospero-clang, no cargo.
NET_ELF := build/net.elf
NET_SRCS := $(shell find contrib/net -type f \( -name '*.c' -o -name '*.h' \) 2>/dev/null)

# ITEM-166: sysutils, the multicall binary for the zsshd session commands no
# crate provides (contrib/sysutils, a workspace member built by the same cargo
# invocation).
SYSUTILS_ELF := build/sysutils.elf
SYSUTILS_UNSTRIPPED := target/x86_64-sie-ps5-std/release/sysutils

# ITEM-202: mwget, the contrib ELF behind the `wget` command (contrib/wget, a workspace member
# built by the same cargo invocation; third-party, its own license, README.md there).
MWGET_ELF := build/mwget.elf
MWGET_UNSTRIPPED := target/x86_64-sie-ps5-std/release/mwget

# ITEM-057: heap-probe, a Rust std payload that reports its own libc
# heap ceiling (contrib/heap-probe, a workspace member built by the
# same cargo invocation).
HEAP_PROBE_ELF := build/heap-probe.elf
HEAP_PROBE_UNSTRIPPED := target/x86_64-sie-ps5-std/release/heap-probe

# ITEM-046: init, the psshd supervisor (init/, a workspace member built by
# the same cargo invocation).
INIT_ELF := build/init.elf
INIT_UNSTRIPPED := target/x86_64-sie-ps5-std/release/init

# ITEM-064: the fork-server probe payloads (tools/fork-probe, two bins of
# the one workspace member built by the same cargo invocation).
FORKD_PROBE_ELF := build/forkd-probe.elf
FORKD_PROBE_UNSTRIPPED := target/x86_64-sie-ps5-std/release/forkd-probe
FORKD_CLIENT_ELF := build/forkd-client.elf
FORKD_CLIENT_UNSTRIPPED := target/x86_64-sie-ps5-std/release/forkd-client

# ITEM-091: syscall-probe -- raw-syscall probe of the wiki's claimed
# FreeBSD 11-addition numbers on the PS5 kernel (wait6 677, pipe2 687,
# procctl 689, ppoll 690, plus pipe 42 / wait4 7 controls).
SYSCALL_PROBE_ELF := build/syscall-probe.elf
SYSCALL_PROBE_UNSTRIPPED := target/x86_64-sie-ps5-std/release/syscall-probe

# ITEM-124.7 (shared by 124.2 and #118.4): dynlib-probe -- raw-syscall
# probe of 591 (sys_dynlib_dlsym), 592 (sys_dynlib_get_list) and 593
# (sys_dynlib_get_info).
DYNLIB_PROBE_ELF := build/dynlib-probe.elf
DYNLIB_PROBE_UNSTRIPPED := target/x86_64-sie-ps5-std/release/dynlib-probe

# ITEM-133 #133.1: the emulated-PTY acceptance program (tools/pty-accept,
# a workspace member built by the same cargo invocation).
PTY_ACCEPT_ELF := build/pty-accept.elf
PTY_ACCEPT_UNSTRIPPED := target/x86_64-sie-ps5-std/release/pty-accept

# Extra cargo --features for the workspace build. Live probe/acceptance
# builds pass `FEATURES=sh/forkd-test` (ITEM-065 D4: the pipecount applet
# and applet self-test). Off by default.
FEATURES ?=

# #178.2: the PS5 rustflags reach rustc through CARGO_ENCODED_RUSTFLAGS (set in CARGO_PS5 below),
# never through .cargo/config.toml. Cargo reads config files from the build's cwd and every
# parent folder and joins their arrays, so a worktree under the main checkout
# (.claude/worktrees/...) used to get the rustflags twice: a different -C extra-filename and 4 of
# 13 ELFs with other bytes than the same build outside the checkout (docs/records/build-reuse-168.md,
# #171 section). The env var replaces every config rustflags (target-scoped env and --config
# would merge), and with build.target set it reaches only target units, not build scripts
# (Checked 2026-12-09 on the pinned cargo). .cargo/config.toml keeps the same flags for a bare
# cargo run. --build-id=none: no random .note.gnu.build-id (zsshd #100.2).
# ITEM-079 #79.20: with `alloc-trace` in FEATURES, frame pointers too, so the alloc_trace
# module's `[rbp+8]` caller-capture walk is reliable (Rust omits them on x86_64 by default).
PS5_RUSTFLAGS := -C link-arg=-Wl,--build-id=none
ifneq (,$(findstring alloc-trace,$(FEATURES)))
PS5_RUSTFLAGS += -C force-frame-pointers=yes
endif
unit_sep := $(shell printf '\037')
empty :=
space := $(empty) $(empty)
PS5_ENCODED_RUSTFLAGS := $(subst $(space),$(unit_sep),$(strip $(PS5_RUSTFLAGS)))

# ITEM-148 #148.3: the prefix the build bakes in (src/layout.rs). contrib/etc/profile
# carries the default prefix literally; `profile` writes build/profile with the active one.
# ITEM-161: the maintenance build (psshd/maint) is never a test-prefix build (src/config.rs
# compile_error!; failing here says so before cargo starts).
ifneq (,$(findstring test-prefix,$(FEATURES)))
ifneq (,$(findstring psshd/maint,$(FEATURES)))
$(error FEATURES psshd/maint and psshd/test-prefix exclude each other (ITEM-161))
endif
PSEUDOBSD_PREFIX := /data/pseudobsd-test
else
PSEUDOBSD_PREFIX := /data/pseudobsd
endif
PROFILE := build/profile

# ITEM-166 #166.2: zsshd's own C commands (dmesg load rest sha256) as one program, built
# from the zsshd checkout at the commit contrib/zsshd-cmds/Makefile pins (ZSSHD_DIR,
# default ~/code/zsshd). Its own target, not in `all`/ELF_LIST: the default build (and
# release.yml's CI `make`) needs no zsshd checkout. Gated by check-sdk-stubs like the rest.
ZSSHD_CMDS_ELF := build/zsshd-cmds.elf
ZSSHD_CMDS_UNSTRIPPED := build/zsshd-cmds.unstripped

# ITEM-257 #257.1: big-payload-probe, a throwaway payload padded with BIG_PROBE_BLOB_BYTES of blob
# (sized for the planned bundled init.elf; see the note on BIG_PROBE_BLOB_BYTES below and
# docs/records/installer-257.md) that writes its blob's length and sha256 to klog. Its own
# target, not in `all`/ELF_LIST: the default workspace build compiles the crate with a 64-byte
# stand-in blob (tools/big-payload-probe/build.rs), so only `make $(BIG_PROBE_ELF)` (or
# `make big-payload-probe`) pays for the blob. The blob is the AES-256-CTR keystream of a
# fixed key and IV (openssl enc): deterministic on every host, incompressible. The target also
# writes $(BIG_PROBE_EXPECT), the line tools/fork-probe/run-257-1-big-payload.sh must find in klog.
BIG_PROBE_ELF := build/big-payload-probe.elf
BIG_PROBE_UNSTRIPPED := target/x86_64-sie-ps5-std/release/big-payload-probe
BIG_PROBE_BLOB := build/big-payload-probe.blob
BIG_PROBE_EXPECT := build/big-payload-probe.expect
# 16 MiB for #257.2's run 2: the run-1 40 MiB probe (41943040) was refused by reactor's hardened
# loader, `ELF too large (max 33554432 bytes)` (docs/records/installer-257.md "257.2"); a compressed
# bundle is 7-13.5 MB, so 16 MiB stands in for it. Override on the make line to re-run 40 MiB.
BIG_PROBE_BLOB_BYTES := 16777216
BIG_PROBE_KEY := 3235372e3120626967207061796c6f61642070726f6265206b65792030303031
BIG_PROBE_IV := 3235372e312069762030303030303031

.PHONY: all vendor clean clean-all check-sdk-stubs profile zsshd-cmds gpl-link-audit gpl-link-audit-relink big-payload-probe

# ITEM-092 PS5 numbering gate: run tools/check-sdk-stubs.sh on every ELF the
# `all:` target produces. Add a new ELF here (not only in `all:`) so #91's
# probe ELF and any future workspace member are gated too.
ELF_LIST := $(ELF) $(ACCEPT_ELF) $(HELLO_ELF) $(COREUTILS_ELF) $(SH_ELF) $(SYSUTILS_ELF) $(MWGET_ELF) $(HEAP_PROBE_ELF) $(INIT_ELF) $(FORKD_PROBE_ELF) $(FORKD_CLIENT_ELF) $(SYSCALL_PROBE_ELF) $(DYNLIB_PROBE_ELF) $(PTY_ACCEPT_ELF) $(NET_ELF)

all: $(ELF_LIST) check-sdk-stubs profile

# #113.4: every cargo-built ELF's link map lands here too (a stable, hash-free name keyed by
# the final ELF's own basename -- tools/ps5-link-wrapper.sh's own doc comment has why).
# net.elf is C-only, no cargo involved, so its own recipe writes straight here.
LINK_MAPS_DIR := build/.link-maps

# The unstripped link output for each ELF_LIST member, same order (tools/gpl-link-audit.sh
# must read the unstripped link, never the stripped build/*.elf deploy copy -- a stripped
# ELF has no symbol table, which silently zeroed out its check 2 in the first draft:
# orchestrator review 2026-12-13 caught build/psshd.elf + a one-line junk map printing a
# false "0 hit(s)", rc 0).
UNSTRIPPED_LIST := $(UNSTRIPPED) $(ACCEPT_UNSTRIPPED) $(HELLO_UNSTRIPPED) $(COREUTILS_UNSTRIPPED) $(SH_UNSTRIPPED) $(SYSUTILS_UNSTRIPPED) $(MWGET_UNSTRIPPED) $(HEAP_PROBE_UNSTRIPPED) $(INIT_UNSTRIPPED) $(FORKD_PROBE_UNSTRIPPED) $(FORKD_CLIENT_UNSTRIPPED) $(SYSCALL_PROBE_UNSTRIPPED) $(DYNLIB_PROBE_UNSTRIPPED) $(PTY_ACCEPT_UNSTRIPPED) build/net.unstripped

# cargo's own per-unit cache (this toolchain's build-std + custom json-target-spec puts
# every unit's output here, not under release/deps/) can satisfy a later `make` with no
# relink at all once target/ is warm, in which case the wrapper never runs again and a
# stale or missing map would go unnoticed (orchestrator review 2026-12-13: "you had to
# delete cached output to get maps, so a warm target/ ... may relink nothing and have
# none"). Clearing it here, every run, is the only way this target can promise a map
# that matches *this* build rather than a last one: slower (a full relink, a few
# minutes) but always correct.
gpl-link-audit-relink:
	@echo "gpl-link-audit: clearing target/x86_64-sie-ps5-std/release/build to force a fresh relink (maps must match this build)"
	@rm -rf target/x86_64-sie-ps5-std/release/build
	@echo "gpl-link-audit: clearing build/net.elf and build/net.unstripped too -- net.elf is C-only, no cargo step, so clearing target/ above does not touch it; on a tree where it is already up to date but has no map, its own rule would otherwise never rerun and the audit would fail with no map for it"
	@rm -f build/net.elf build/net.unstripped

# tools/gpl-link-audit.sh (#113.4, was #125.1): list every SDK GPL start-up/libc.a part each
# ELF_LIST member still links, by object/member name, wherever it shows up in that ELF's own
# link map (ANY archive or rlib, not just the SDK's own libc.a -- a vendored runtime can bundle
# a renamed copy), plus any crt1.o-defined symbol the ELF defines itself. This measures
# progress dropping ps5-rust and the SDK's GPL parts (#113/#118/#124); #125 turns it into a
# hard gate once the hit count reaches zero. An expected hit (rc 1) never fails the build --
# today's hit count is large and that is the point of this row. A tool error (rc 2: a
# missing map, a stripped ELF, a junk map, llvm-nm itself failing) DOES fail the build --
# `|| true` must never swallow it, only a real rc 1.
gpl-link-audit:
	@$(MAKE) gpl-link-audit-relink
	@$(MAKE) $(ELF_LIST)
	@set -eu; total=0; \
	for pair in $(join $(join $(addsuffix :,$(ELF_LIST)),$(addsuffix :,$(UNSTRIPPED_LIST))),$(addprefix $(LINK_MAPS_DIR)/,$(notdir $(ELF_LIST:.elf=.map)))); do \
	  elf=$${pair%%:*}; rest=$${pair#*:}; unstripped=$${rest%%:*}; map=$${rest#*:}; \
	  [ -f "$$map" ] || { echo "gpl-link-audit: no map for $$elf (expected $$map)" >&2; exit 1; }; \
	  rc=0; PS5_PAYLOAD_SDK="$(PS5_PAYLOAD_SDK)" tools/gpl-link-audit.sh "$$unstripped" "$$map" || rc=$$?; \
	  [ "$$rc" -le 1 ] || { echo "gpl-link-audit: tools/gpl-link-audit.sh itself failed (rc $$rc) on $$unstripped -- a tool error, not a hit; see its stderr above" >&2; exit "$$rc"; }; \
	  total=$$((total + 1)); \
	done; \
	echo "gpl-link-audit  checked $$total ELFs, maps in $(LINK_MAPS_DIR)"

# Rewritten only when the content changes (keeps the mtime stable). Install build/profile,
# not contrib/etc/profile, to $(PSEUDOBSD_PREFIX)/etc/profile.
profile:
	@mkdir -p build
	@sed 's|/data/pseudobsd|$(PSEUDOBSD_PREFIX)|g' contrib/etc/profile > $(PROFILE).tmp
	@if cmp -s $(PROFILE).tmp $(PROFILE); then rm -f $(PROFILE).tmp; else mv $(PROFILE).tmp $(PROFILE); fi
	@echo "profile  prefix $(PSEUDOBSD_PREFIX)  $(PROFILE)"

# ITEM-092: The v0.45 SDK's libc implements wait6 (0x214), procctl (0x220)
# and ppoll (0x221) as raw syscall stubs with FreeBSD 11 numbers, but
# PSDevWiki says those numbers are regmgr_call, evf_set and evf_clear on the
# PS5. ITEM-091 confirmed the wiki (live run 2026-11-29 15:50 PST, fw
# 0x13600007), so the SDK's wait6 / procctl / ppoll stubs are permanently
# unsafe on the console: the gate is permanent, not transitional.
check-sdk-stubs: $(ELF_LIST)
	@set -eu; for elf in $(ELF_LIST); do \
	  tools/check-sdk-stubs.sh "$$elf"; \
	done
	@echo "check-sdk-stubs  ok  $(words $(ELF_LIST)) ELFs"

zsshd-cmds:
	@mkdir -p build
	$(MAKE) -C contrib/zsshd-cmds PS5_PAYLOAD_SDK="$(PS5_PAYLOAD_SDK)" OUT="$(CURDIR)/$(ZSSHD_CMDS_UNSTRIPPED)"
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $(ZSSHD_CMDS_ELF) $(ZSSHD_CMDS_UNSTRIPPED)
	tools/check-sdk-stubs.sh $(ZSSHD_CMDS_ELF)
	@needed=$$(llvm-readelf -d $(ZSSHD_CMDS_ELF) 2>/dev/null | grep NEEDED); \
	[ -n "$$needed" ] || { echo "zsshd-cmds: llvm-readelf read no NEEDED entries (llvm-readelf on PATH?)" >&2; exit 1; }; \
	if printf '%s\n' "$$needed" | grep -q SceSystemService; then \
	  echo "zsshd-cmds: links libSceSystemService (must be dlopen only: CLAUDE.md PS5 SDK rules)" >&2; exit 1; \
	fi; printf '%s\n' "$$needed" | sed 's/.*\[/NEEDED  [/'
	@echo "built  $$(stat -f %z $(ZSSHD_CMDS_ELF) 2>/dev/null || stat -c %s $(ZSSHD_CMDS_ELF)) bytes  $(ZSSHD_CMDS_ELF)"
	@shasum -a 256 $(ZSSHD_CMDS_ELF) 2>/dev/null || sha256sum $(ZSSHD_CMDS_ELF)

# The file name works as a goal too: tools/console-run.sh --elf rebuilds by path (#171).
$(ZSSHD_CMDS_ELF): zsshd-cmds

vendor: $(PS5_RUST_DIR)/.rev-$(PS5_RUST_REV)

$(PS5_RUST_DIR)/.rev-$(PS5_RUST_REV):
	@set -eu; \
	if [ ! -d "$(PS5_RUST_DIR)/.git" ]; then \
	  mkdir -p vendor; \
	  git clone "$(PS5_RUST_REPO)" "$(PS5_RUST_DIR)"; \
	fi; \
	cd "$(PS5_RUST_DIR)" && git fetch --quiet && git checkout --quiet $(PS5_RUST_REV)
	@rm -f $(PS5_RUST_DIR)/.rev-*
	@touch $@

RUST_SRCS := $(shell find src -name '*.rs')
# Also retrigger when the spawn-accept driver or its C payloads change
# (ITEM-029 #29.4). Build.rs inside the crate owns the C compile; make
# just needs to notice edits.
HELLO_SRCS := $(shell find contrib/hello -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
COREUTILS_SRCS := $(shell find contrib/coreutils -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
SH_SRCS := $(shell find contrib/sh -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
SYSUTILS_SRCS := $(shell find contrib/sysutils -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
MWGET_SRCS := $(shell find contrib/wget -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
HEAP_PROBE_SRCS := $(shell find contrib/heap-probe -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
INIT_SRCS := $(shell find init -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
ACCEPT_SRCS := $(shell find tools/spawn-accept -type f \( -name '*.rs' -o -name '*.c' -o -name 'Cargo.toml' \) 2>/dev/null)
FORK_PROBE_SRCS := $(shell find tools/fork-probe -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
SYSCALL_PROBE_SRCS := $(shell find tools/syscall-probe -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
DYNLIB_PROBE_SRCS := $(shell find tools/dynlib-probe -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
PTY_ACCEPT_SRCS := $(shell find tools/pty-accept -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)
BIG_PROBE_SRCS := $(shell find tools/big-payload-probe -type f \( -name '*.rs' -o -name 'Cargo.toml' \) 2>/dev/null)

# The FEATURES of the last build, rewritten only when they change. Cargo already runs on every
# make (`vendor` is phony); what the stamp fixes is the STRIP rules: cargo uplifts a cached
# feature set with its old mtime, so without the stamp as a strip prerequisite `make
# FEATURES=psshd/maint` after a default `make` left the default ELF in build/ (#161 Stage B,
# 2026-12-07: console-run.sh refused it as STALE-BINARY). Keep it on the strip rules.
FEATURES_STAMP := build/.features
$(shell mkdir -p build; [ -f $(FEATURES_STAMP) ] && [ "$$(cat $(FEATURES_STAMP))" = "$(FEATURES)" ] || printf '%s' "$(FEATURES)" > $(FEATURES_STAMP))

# #168.3: which cargo build runs. `make`, `make all` and any goal outside the list below run ONE
# `cargo build --workspace`, as before. When every goal is a Rust ELF (or net.elf / zsshd-cmds.elf / profile),
# e.g. `make build/psshd.elf` (console-run.sh's --elf verify build), each wanted ELF gets its
# own `cargo build -p <package> --bin <bin>`, which compiles only that binary's dependency
# closure, and gives the SAME bytes as the workspace build (Checked for all 12 ELFs,
# docs/records/build-reuse-168.md "168.3"). Two things make it equal:
# - features: the member line resolves them over the whole workspace (`-Zfeature-unification`,
#   resolver.feature-unification = "workspace"); a plain `-p` build gave a different feature
#   set to 10 of the 12 ELFs' dependencies. The packages FEATURES names are selected too
#   (`-p sh` for FEATURES=sh/forkd-test): cargo refuses a `--features pkg/feat` whose package
#   is not selected; `--bin` keeps their binaries out of the build.
# - LTO mode: cargo picks each unit's LTO mode (bitcode only, or object code too) from the
#   whole build graph. The workspace graph holds crc-fast (via uucore; crate types lib +
#   cdylib + staticlib), which makes std and its other deps compile with object code; without
#   it a member build compiles them bitcode-only (`-C linker-plugin-lto`), every crate hash and
#   v0 symbol name changes (as in #138) and 8 of 12 ELFs differ. So the member line also
#   builds crc-fast's library (`-p crc-fast --lib`; --lib also builds the selected packages'
#   own libraries, which the workspace build builds as roots too). If a new dependency with a
#   cdylib/staticlib/dylib crate type enters the workspace, add it to LTO_OBJECT_PKGS, or
#   member ELFs differ again (console-run.sh then reports STALE-BINARY).
# Force one scope with `make CARGO_SCOPE=workspace|member <goals>` (command line only).
# Checked equal: default FEATURES, psshd/test-prefix, sh/forkd-test,psshd/test-prefix.
MEMBER_ELFS := $(ELF) $(ACCEPT_ELF) $(HELLO_ELF) $(COREUTILS_ELF) $(SH_ELF) $(SYSUTILS_ELF) $(MWGET_ELF) $(HEAP_PROBE_ELF) $(INIT_ELF) $(FORKD_PROBE_ELF) $(FORKD_CLIENT_ELF) $(SYSCALL_PROBE_ELF) $(DYNLIB_PROBE_ELF) $(PTY_ACCEPT_ELF)
comma := ,
FEATURE_LIST := $(subst $(comma), ,$(FEATURES))
FEATURE_PKG_ENTRIES := $(foreach f,$(FEATURE_LIST),$(if $(findstring /,$(f)),$(f)))
# a FEATURES entry without "pkg/" (none in use) applies to the selected packages, so it could
# mean something else under -p: such a build stays on the workspace scope
CARGO_SCOPE := workspace
ifneq ($(MAKECMDGOALS),)
ifeq ($(filter-out $(MEMBER_ELFS) $(NET_ELF) $(ZSSHD_CMDS_ELF) profile,$(MAKECMDGOALS))$(filter-out $(FEATURE_PKG_ENTRIES),$(FEATURE_LIST)),)
CARGO_SCOPE := member
endif
endif
ifneq ($(filter-out workspace member,$(CARGO_SCOPE)),)
$(error CARGO_SCOPE must be workspace or member, not "$(CARGO_SCOPE)")
endif
# the non-member packages whose libraries every member build also builds (see LTO mode above)
LTO_OBJECT_PKGS := crc-fast

FEATURE_PKGS := $(foreach f,$(FEATURE_PKG_ENTRIES),$(firstword $(subst /, ,$(f))))
# $(call member_sel,<package>): the -p list for one member build
member_sel = $(foreach p,$(sort $(1) $(FEATURE_PKGS) $(LTO_OBJECT_PKGS)),-p $(p))
MEMBER_ARGS := -Zfeature-unification --config 'resolver.feature-unification="workspace"'

CARGO_ARGS = $(if $(FEATURES),--features $(FEATURES)) --config 'profile.release.trim-paths="all"'
CARGO_PS5 = set -eu; \
	export CARGO_TARGET_X86_64_SIE_PS5_STD_LINKER="$(CURDIR)/tools/ps5-link-wrapper.sh"; \
	export PS5_LINK_REAL="$(PS5_PAYLOAD_SDK)/bin/prospero-clang"; \
	export PS5_LINK_MAPS_DIR="$(CURDIR)/$(LINK_MAPS_DIR)"; \
	export CARGO_ENCODED_RUSTFLAGS='$(PS5_ENCODED_RUSTFLAGS)'; \
	export LIBCLANG_PATH="$${LIBCLANG_PATH:-/opt/homebrew/opt/llvm/lib}"; \
	env \
	  "CC_x86_64-sie-ps5-std=$(PS5_PAYLOAD_SDK)/bin/prospero-clang" \
	  "AR_x86_64-sie-ps5-std=$(PS5_PAYLOAD_SDK)/bin/prospero-ar" \
	  cargo build --release
CARGO_PREREQS := $(FEATURES_STAMP) vendor $(RUST_SRCS) $(ACCEPT_SRCS) $(HELLO_SRCS) $(COREUTILS_SRCS) $(SH_SRCS) $(SYSUTILS_SRCS) $(MWGET_SRCS) $(HEAP_PROBE_SRCS) $(INIT_SRCS) $(FORK_PROBE_SRCS) $(SYSCALL_PROBE_SRCS) $(DYNLIB_PROBE_SRCS) $(PTY_ACCEPT_SRCS) $(BIG_PROBE_SRCS) Cargo.toml .cargo/config.toml

ifeq ($(CARGO_SCOPE),member)
# $(call member_cargo,<unstripped path>,<package>,<bin>): one member's own cargo build. A real
# recipe, so make re-reads the binary's mtime after cargo (see the "@:" note below).
define member_cargo
$(1): $$(CARGO_PREREQS)
	@$$(CARGO_PS5) $$(call member_sel,$(2)) --bin $(3) --lib $$(MEMBER_ARGS) $$(CARGO_ARGS)
endef
$(eval $(call member_cargo,$(UNSTRIPPED),psshd,psshd))
$(eval $(call member_cargo,$(ACCEPT_UNSTRIPPED),spawn-accept,spawn-accept))
$(eval $(call member_cargo,$(HELLO_UNSTRIPPED),hello,hello))
$(eval $(call member_cargo,$(COREUTILS_UNSTRIPPED),coreutils,coreutils))
$(eval $(call member_cargo,$(SH_UNSTRIPPED),sh,sh))
$(eval $(call member_cargo,$(SYSUTILS_UNSTRIPPED),sysutils,sysutils))
$(eval $(call member_cargo,$(MWGET_UNSTRIPPED),mwget,mwget))
$(eval $(call member_cargo,$(HEAP_PROBE_UNSTRIPPED),heap-probe,heap-probe))
$(eval $(call member_cargo,$(INIT_UNSTRIPPED),init,init))
$(eval $(call member_cargo,$(FORKD_PROBE_UNSTRIPPED),fork-probe,forkd-probe))
$(eval $(call member_cargo,$(FORKD_CLIENT_UNSTRIPPED),fork-probe,forkd-client))
$(eval $(call member_cargo,$(SYSCALL_PROBE_UNSTRIPPED),syscall-probe,syscall-probe))
$(eval $(call member_cargo,$(DYNLIB_PROBE_UNSTRIPPED),dynlib-probe,dynlib-probe))
$(eval $(call member_cargo,$(PTY_ACCEPT_UNSTRIPPED),pty-accept,pty-accept))
else
$(UNSTRIPPED): $(CARGO_PREREQS)
	@$(CARGO_PS5) --workspace $(CARGO_ARGS)

# The workspace build links every member's binary. Each one's no-op recipe "@:" is on purpose:
# without a recipe, GNU make keeps the mtime it read BEFORE cargo ran, so a relink by this make
# (e.g. a FEATURES change with no source change) does not re-strip until the NEXT make: the ELF
# in build/ was one build behind (reproduced 2026-11-21 by tools/make-features-test.sh with a
# fake cargo). With a recipe, make re-reads the mtime after cargo.
$(ACCEPT_UNSTRIPPED) $(HELLO_UNSTRIPPED) $(COREUTILS_UNSTRIPPED) $(SH_UNSTRIPPED) $(SYSUTILS_UNSTRIPPED) $(MWGET_UNSTRIPPED) $(HEAP_PROBE_UNSTRIPPED) $(INIT_UNSTRIPPED) $(FORKD_PROBE_UNSTRIPPED) $(FORKD_CLIENT_UNSTRIPPED) $(SYSCALL_PROBE_UNSTRIPPED) $(DYNLIB_PROBE_UNSTRIPPED) $(PTY_ACCEPT_UNSTRIPPED): $(UNSTRIPPED)
	@:
endif

$(ELF): $(UNSTRIPPED) $(FEATURES_STAMP)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# The cargo build above links the spawn-accept member; strip it into build/spawn-accept.elf
# (same shape as psshd.elf).
$(ACCEPT_ELF): $(ACCEPT_UNSTRIPPED) $(FEATURES_STAMP) $(ACCEPT_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# #167.1: contrib/net, C only. -Wl,--build-id=none keeps the link deterministic (same flag as
# tools/spawn-accept/build.rs). Not a cargo member, so it does not depend on $(UNSTRIPPED).
$(NET_ELF): $(NET_SRCS)
	@mkdir -p build "$(LINK_MAPS_DIR)"
	"$(PS5_PAYLOAD_SDK)/bin/prospero-clang" -Wall -Werror -O2 -Wl,--build-id=none \
	  -Wl,-Map=$(LINK_MAPS_DIR)/net.map \
	  -Icontrib/net/zsshd/include -Icontrib/net/shim -o build/net.unstripped \
	  contrib/net/net_main.c contrib/net/zsshd/src/app/ifconfig.c contrib/net/zsshd/src/app/nc.c \
	  contrib/net/zsshd/src/app/ping.c contrib/net/zsshd/src/app/sntp.c \
	  contrib/net/zsshd/src/app/scp.c contrib/net/shim/libssh/libssh_shim.c
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ build/net.unstripped
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for contrib/hello.
$(HELLO_ELF): $(HELLO_UNSTRIPPED) $(FEATURES_STAMP) $(HELLO_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for contrib/coreutils.
$(COREUTILS_ELF): $(COREUTILS_UNSTRIPPED) $(FEATURES_STAMP) $(COREUTILS_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for contrib/sh.
$(SH_ELF): $(SH_UNSTRIPPED) $(FEATURES_STAMP) $(SH_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for contrib/sysutils (ITEM-166).
$(SYSUTILS_ELF): $(SYSUTILS_UNSTRIPPED) $(FEATURES_STAMP) $(SYSUTILS_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for contrib/wget (ITEM-202).
$(MWGET_ELF): $(MWGET_UNSTRIPPED) $(FEATURES_STAMP) $(MWGET_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for contrib/heap-probe.
$(HEAP_PROBE_ELF): $(HEAP_PROBE_UNSTRIPPED) $(FEATURES_STAMP) $(HEAP_PROBE_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for init.
$(INIT_ELF): $(INIT_UNSTRIPPED) $(FEATURES_STAMP) $(INIT_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# Same shape for the two fork-probe bins.
$(FORKD_PROBE_ELF): $(FORKD_PROBE_UNSTRIPPED) $(FEATURES_STAMP) $(FORK_PROBE_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

$(FORKD_CLIENT_ELF): $(FORKD_CLIENT_UNSTRIPPED) $(FEATURES_STAMP) $(FORK_PROBE_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# ITEM-091: syscall-probe (same shape as the other workspace bins).
$(SYSCALL_PROBE_ELF): $(SYSCALL_PROBE_UNSTRIPPED) $(FEATURES_STAMP) $(SYSCALL_PROBE_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# ITEM-124.7: dynlib-probe (same shape as the other workspace bins).
$(DYNLIB_PROBE_ELF): $(DYNLIB_PROBE_UNSTRIPPED) $(FEATURES_STAMP) $(DYNLIB_PROBE_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# ITEM-257 #257.1: the BIG_PROBE_BLOB_BYTES blob, then the probe's own member build with BIG_PAYLOAD_BLOB
# pointing at it (only this rule sets it; every other build embeds build.rs's stand-in).
$(BIG_PROBE_BLOB): Makefile
	@mkdir -p build
	head -c $(BIG_PROBE_BLOB_BYTES) /dev/zero | openssl enc -aes-256-ctr -nosalt -K $(BIG_PROBE_KEY) -iv $(BIG_PROBE_IV) > $@.tmp
	@n=$$(wc -c < $@.tmp | tr -d ' '); [ "$$n" = "$(BIG_PROBE_BLOB_BYTES)" ] || { echo "big-payload-probe: blob is $$n bytes, want $(BIG_PROBE_BLOB_BYTES)" >&2; rm -f $@.tmp; exit 1; }
	@mv $@.tmp $@

big-payload-probe: $(BIG_PROBE_ELF)

$(BIG_PROBE_ELF): $(BIG_PROBE_BLOB) $(CARGO_PREREQS)
	@export BIG_PAYLOAD_BLOB="$(CURDIR)/$(BIG_PROBE_BLOB)"; $(CARGO_PS5) $(call member_sel,big-payload-probe) --bin big-payload-probe --lib $(MEMBER_ARGS) $(CARGO_ARGS)
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $(BIG_PROBE_UNSTRIPPED)
	tools/check-sdk-stubs.sh $@
	@printf 'blob-bytes=%s blob-sha256=%s\n' "$$(wc -c < $(BIG_PROBE_BLOB) | tr -d ' ')" "$$(shasum -a 256 $(BIG_PROBE_BLOB) | cut -d' ' -f1)" > $(BIG_PROBE_EXPECT)
	@echo "expect $$(cat $(BIG_PROBE_EXPECT))  $(BIG_PROBE_EXPECT)"
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# ITEM-257 #257.7/#257.8: the release bundle's targets (`make fetch-bundle`, `make bundle` ->
# build/init-bundle.elf) live in contrib/bundle.mk: the bundle's pin list names the private Gitea
# host until the packages have a public home, so that file and contrib/bundle.lock stay out of the
# public export (#259; provisional call, revisit). `-include`: a tree without it
# still builds `make all`. Included here, after CARGO_PREREQS and the strip rules' variables, which
# its prerequisite lists read.
-include contrib/bundle.mk

# ITEM-133 #133.1: tools/pty-accept (same shape as the other workspace bins).
$(PTY_ACCEPT_ELF): $(PTY_ACCEPT_UNSTRIPPED) $(FEATURES_STAMP) $(PTY_ACCEPT_SRCS)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

# tools/self-pager: vendored C SELF decryptor with its own Makefile. Pass-through
# so `make tools/self-pager/<target>.elf` (console-run.sh's --elf verify builder)
# builds it through the self-pager Makefile, which reads PS5_PAYLOAD_SDK and
# LLVM_CONFIG/PATH from the caller's environment (set by the verify build).
tools/self-pager/%.elf:
	$(MAKE) -C tools/self-pager $(@F)

# tools/pty-probe: standalone C console probe with its own Makefile. Pass-
# through so `make tools/pty-probe/<target>.elf` (console-run.sh's --elf
# verify builder) builds it through the pty-probe Makefile, which reads
# PS5_PAYLOAD_SDK and LLVM_CONFIG/PATH from the caller's environment (set by
# the verify build).
tools/pty-probe/%.elf:
	$(MAKE) -C tools/pty-probe $(@F)

# tools/stack-probe (#245): same pass-through as tools/pty-probe.
tools/stack-probe/%.elf:
	$(MAKE) -C tools/stack-probe $(@F)

# Removing target/ can fail with "Directory not empty" when something
# (Spotlight, a straggling cargo/rustc) writes into it mid-walk; retry.
# vendor may be a symlink in a lane worktree (tools/lane-setup.sh): remove
# only the link, never descend through it into the main checkout.
clean:
	@set -u; n=0; \
	while :; do \
	  rm -rf build target && break; \
	  n=$$((n+1)); \
	  if [ $$n -ge 5 ]; then echo "make clean: failed $$n times" >&2; exit 1; fi; \
	  echo "make clean: retry $$n" >&2; sleep 1; \
	done

clean-all: clean
	@if [ -L vendor ]; then echo "vendor is a symlink; removing the link only"; rm -f vendor; else rm -rf vendor; fi
