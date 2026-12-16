# SPDX-License-Identifier: MIT OR Apache-2.0
#
# tools/package-kit/package.mk -- build a package repo's PS5 ELF against
# psshd's runtime (psshd #108.4). How a package uses it: README.md here.
#
# A package repo carries psshd as a git submodule (default path `psshd`) and
# its Makefile is, in full:
#
#   PKG_BIN := nano
#   include psshd/tools/package-kit/package.mk
#
# then `make PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk` builds build/$(PKG_BIN).elf.
#
# Variables a package may set before the include:
#   PKG_BIN          (required) the cargo [[bin]] name, the IMPLEMENTATION name (nano-rust, vi-rust;
#                    docs/adding-commands.md "Command names and implementations"); the ELF is
#                    build/$(PKG_BIN).elf
#   PKG_CMDS         space-separated command names the package provides (nano). Set: `package`
#                    also stages, per command, an alias file bin/<cmd> (PS5: the one line
#                    "#!pseudobsd-multicall $(PKG_BIN)", mode 0755) or a relative symlink
#                    bin/<cmd> -> $(PKG_BIN) (FreeBSD), and, PS5 only, the repo's commands.d/<cmd>
#                    as etc/commands.d/<cmd> (the command table row; the build fails if the
#                    file is missing). Unset: only bin/$(PKG_BIN) is staged.
#   PSSHD            path of the psshd submodule (default: psshd)
#   PKG_CARGO_FLAGS  extra `cargo build` flags (e.g. --features x)
#   PKG_MANIFEST     the package's input manifest (default: pseudobsd-package.json; keys in
#                    pseudobsd/pkg docs/input-manifest.md). Its "version" must equal Cargo.toml's.
#   PSEUDOBSD_PKG    the packager binary (default: pseudobsd-pkg on PATH)
# Set on the make command line:
#   PS5=1            `package` makes the PS5 ABI package instead of the FreeBSD one
#
# Targets:
#   all (default)    build/$(PKG_BIN).elf, then check-sdk-stubs on it
#   package          a package file from the repo's binary: build/pkg-freebsd/ (FreeBSD:14:amd64,
#                    host cargo build, run on a FreeBSD host, needs no SDK) or, with PS5=1,
#                    build/pkg-ps5/ (PseudoBSD:1:amd64, from build/$(PKG_BIN).elf)
#   build/$(PKG_BIN).elf
#   check-sdk-stubs  psshd/tools/check-sdk-stubs.sh (the ITEM-092 gate, permanent)
#   inventory        the #113.2 symbol list and the #125 license list (inventory.sh)
#   psshd-vendor     `make -C psshd vendor` (stage the PS5 runtime at psshd's pin)
#   clean
#
# What the kit carries so a package never copies it: psshd's nightly (read from
# psshd/rust-toolchain.toml), the prospero-clang linker and CC/AR, cargo's
# release `trim-paths = "all"` (#173; as in psshd's Makefile, never in a package's
# Cargo.toml), build-std / json-target-spec / --build-id=none
# (cargo-config.toml), the target spec in psshd's vendor/, prospero-strip and
# the SDK-stub gate. psshd's own Makefile has the same settings for psshd's
# workspace; change both together.

PSSHD ?= psshd
PKG_CARGO_FLAGS ?=

ifeq ($(PKG_BIN),)
$(error package.mk: set PKG_BIN (the cargo [[bin]] name) before including it)
endif

ifeq ($(wildcard $(PSSHD)/Makefile),)
$(error package.mk: $(PSSHD)/Makefile not found; run tools/lane-setup.sh (git submodule update --init))
endif

# clean needs no SDK; `package` without PS5=1 is a plain host build (FreeBSD ABI) and needs
# neither the SDK nor psshd's toolchain forced onto PATH (rustup reads rust-toolchain.toml).
PKG_GOALS := $(filter-out clean,$(or $(MAKECMDGOALS),all))
PKG_PS5_BUILD := $(or $(filter-out package,$(PKG_GOALS)),$(PS5))
ifneq ($(PKG_PS5_BUILD),)
ifeq ($(PS5_PAYLOAD_SDK),)
$(error PS5_PAYLOAD_SDK is unset; point it at a ps5-payload-sdk v0.45 extraction)
endif
endif

PKG_KIT := $(PSSHD)/tools/package-kit
PKG_TARGET := x86_64-sie-ps5-std
PKG_TARGET_SPEC := $(abspath $(PSSHD)/vendor/ps5-rust/targets/$(PKG_TARGET).json)
PKG_ELF := build/$(PKG_BIN).elf
PKG_UNSTRIPPED := target/$(PKG_TARGET)/release/$(PKG_BIN)

# psshd's toolchain pin, so a psshd nightly bump reaches the package with the
# submodule bump. Its bin dir goes first on PATH for cargo and rustc alike.
PSSHD_TOOLCHAIN := $(shell sed -n 's/^channel *= *"\(.*\)"/\1/p' $(PSSHD)/rust-toolchain.toml)
ifeq ($(PSSHD_TOOLCHAIN),)
$(error package.mk: no channel in $(PSSHD)/rust-toolchain.toml)
endif
PSSHD_TOOLCHAIN_BIN := $(patsubst %/,%,$(dir $(shell rustup which --toolchain $(PSSHD_TOOLCHAIN) cargo 2>/dev/null)))
ifneq ($(PKG_PS5_BUILD),)
ifeq ($(PSSHD_TOOLCHAIN_BIN),)
$(error package.mk: toolchain $(PSSHD_TOOLCHAIN) not installed: rustup toolchain install $(PSSHD_TOOLCHAIN) --component rust-src)
endif
export PATH := $(PSSHD_TOOLCHAIN_BIN):$(PATH)
export RUSTUP_TOOLCHAIN := $(PSSHD_TOOLCHAIN)
endif

.PHONY: all psshd-vendor check-sdk-stubs inventory clean pkg-force package

all: $(PKG_ELF) check-sdk-stubs

psshd-vendor:
	$(MAKE) -C $(PSSHD) vendor

# cargo decides what to rebuild, so the cargo step always runs (pkg-force).
$(PKG_UNSTRIPPED): psshd-vendor pkg-force
	@set -eu; \
	export CARGO_TARGET_X86_64_SIE_PS5_STD_LINKER="$(PS5_PAYLOAD_SDK)/bin/prospero-clang"; \
	export LIBCLANG_PATH="$${LIBCLANG_PATH:-/opt/homebrew/opt/llvm/lib}"; \
	env \
	  "CC_$(PKG_TARGET)=$(PS5_PAYLOAD_SDK)/bin/prospero-clang" \
	  "AR_$(PKG_TARGET)=$(PS5_PAYLOAD_SDK)/bin/prospero-ar" \
	  cargo build --release --bin $(PKG_BIN) --target "$(PKG_TARGET_SPEC)" \
	    --config "$(PKG_KIT)/cargo-config.toml" \
	    --config 'profile.release.trim-paths="all"' \
	    $(PKG_CARGO_FLAGS)

$(PKG_ELF): $(PKG_UNSTRIPPED)
	@mkdir -p build
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $<
	@echo "built  $$(stat -f %z $@ 2>/dev/null || stat -c %s $@) bytes  $@"
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@

check-sdk-stubs: $(PKG_ELF)
	@$(PSSHD)/tools/check-sdk-stubs.sh $(PKG_ELF)
	@echo "check-sdk-stubs ok  $(PKG_ELF)"

# Writes build/$(PKG_BIN).inventory.txt and prints it. LLVM_NM: brew llvm's
# llvm-nm on PATH unless set.
inventory: $(PKG_ELF)
	@PKG_BIN="$(PKG_BIN)" PKG_ELF="$(PKG_ELF)" PKG_UNSTRIPPED="$(PKG_UNSTRIPPED)" \
	  PKG_TARGET_SPEC="$(PKG_TARGET_SPEC)" PSSHD="$(PSSHD)" PKG_KIT="$(PKG_KIT)" \
	  "$(PKG_KIT)/inventory.sh" > build/$(PKG_BIN).inventory.txt
	@cat build/$(PKG_BIN).inventory.txt

# ---- package: a FreeBSD or PS5 package file from the repo's binary (psshd #153) ----
PKG_MANIFEST ?= pseudobsd-package.json
PSEUDOBSD_PKG ?= pseudobsd-pkg
ifeq ($(PS5),1)
PKG_ABI_NAME := ps5
PKG_CREATE_FLAGS := --ps5
PKG_SRC := $(PKG_ELF)
PKG_SRC_DEPS := $(PKG_ELF) check-sdk-stubs
else
PKG_ABI_NAME := freebsd
PKG_CREATE_FLAGS :=
PKG_SRC := target/release/$(PKG_BIN)
PKG_SRC_DEPS :=
endif
PKG_STAGE := build/stage-$(PKG_ABI_NAME)
PKG_OUT := build/pkg-$(PKG_ABI_NAME)

# The FreeBSD package holds the host build, so it is made on a FreeBSD host (PKG_ANY_HOST=1
# skips that check; only for exercising this recipe elsewhere, the package is not runnable).
package: $(PKG_SRC_DEPS)
	@set -eu; \
	if [ "$(PS5)" != 1 ] && [ "$(PKG_ANY_HOST)" != 1 ] && [ "$$(uname -s)" != FreeBSD ]; then \
	  echo "package: the FreeBSD package holds a host build; run it on a FreeBSD host (or PS5=1)" >&2; exit 1; fi; \
	[ -f "$(PKG_MANIFEST)" ] || { echo "package: $(PKG_MANIFEST) not found" >&2; exit 1; }; \
	cargo_ver=$$(sed -n 's/^version *= *"\(.*\)"/\1/p' Cargo.toml | head -n 1); \
	man_ver=$$(sed -n 's/.*"version" *: *"\([^"]*\)".*/\1/p' "$(PKG_MANIFEST)" | head -n 1); \
	[ "$$cargo_ver" = "$$man_ver" ] || { echo "package: $(PKG_MANIFEST) version '$$man_ver' != Cargo.toml version '$$cargo_ver'" >&2; exit 1; }; \
	if [ "$(PS5)" != 1 ]; then cargo build --release --bin $(PKG_BIN) $(PKG_CARGO_FLAGS); fi; \
	rm -rf "$(PKG_STAGE)" "$(PKG_OUT)"; mkdir -p "$(PKG_STAGE)/bin" "$(PKG_OUT)"; \
	install -m 0755 "$(PKG_SRC)" "$(PKG_STAGE)/bin/$(PKG_BIN)"; \
	if [ "$(PS5)" != 1 ] && command -v strip >/dev/null 2>&1; then strip "$(PKG_STAGE)/bin/$(PKG_BIN)" 2>/dev/null || true; fi; \
	for cmd in $(PKG_CMDS); do \
	  [ "$$cmd" != "$(PKG_BIN)" ] || { echo "package: command name '$$cmd' equals PKG_BIN; the implementation needs its own name" >&2; exit 1; }; \
	  if [ "$(PS5)" = 1 ]; then \
	    [ -f "commands.d/$$cmd" ] || { echo "package: commands.d/$$cmd not found (the command table file for '$$cmd'; PKG_CMDS needs one per command)" >&2; exit 1; }; \
	    printf '#!pseudobsd-multicall %s\n' "$(PKG_BIN)" > "$(PKG_STAGE)/bin/$$cmd"; chmod 0755 "$(PKG_STAGE)/bin/$$cmd"; \
	    mkdir -p "$(PKG_STAGE)/etc/commands.d"; \
	    install -m 0644 "commands.d/$$cmd" "$(PKG_STAGE)/etc/commands.d/$$cmd"; \
	  else \
	    ln -s "$(PKG_BIN)" "$(PKG_STAGE)/bin/$$cmd"; \
	  fi; \
	done; \
	"$(PSEUDOBSD_PKG)" create --manifest "$(PKG_MANIFEST)" --root "$(PKG_STAGE)" --output "$(PKG_OUT)" $(PKG_CREATE_FLAGS); \
	ls -l "$(PKG_OUT)"

clean:
	rm -rf build target
