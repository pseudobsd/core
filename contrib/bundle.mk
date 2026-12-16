# SPDX-License-Identifier: GPL-3.0-or-later
#
# contrib/bundle.mk -- the release bundle's make targets (#257.7 fetch-bundle, #257.8 bundle),
# included by the top-level Makefile (`-include contrib/bundle.mk`, after the variables these
# rules read: PS5_PAYLOAD_SDK, PROFILE, CARGO_PREREQS, CARGO_PS5, member_sel, MEMBER_ARGS,
# INIT_UNSTRIPPED, comma). `make all` builds without it (docs/records/installer-257.md "257.8").

.PHONY: fetch-bundle bundle

# ITEM-257 #257.7: the pinned pkg, nano, vi and wget builds (contrib/bundle.lock) into build/bundle/, each
# checked against its sha256; a mismatch fails the target. Not in `all`: it clones and builds four
# other repos (tools/fetch-bundle.sh has how and its exit codes).
# BUNDLE_GIT_BASE=<url prefix>: git fetches every https://github.com/pseudobsd/ URL (the lock's
# repos and the packages' psshd submodule) from that prefix instead (a git `insteadOf` rewrite, passed
# in the environment), e.g. a mirror of the pseudobsd repos; it must end in `/`, like the prefix it
# replaces. Unset: GitHub. It replaces any GIT_CONFIG_COUNT entries of the caller for this target.
fetch-bundle:
	$(if $(BUNDLE_GIT_BASE),$(if $(filter %/,$(BUNDLE_GIT_BASE)),,$(error BUNDLE_GIT_BASE must end in /: $(BUNDLE_GIT_BASE))))
	$(if $(BUNDLE_GIT_BASE),GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0='url.$(BUNDLE_GIT_BASE).insteadOf' GIT_CONFIG_VALUE_0=https://github.com/pseudobsd/) PS5_PAYLOAD_SDK="$(PS5_PAYLOAD_SDK)" tools/fetch-bundle.sh

# ITEM-257 #257.8: the bundled init -- init built with its `bundle` feature, embedding one
# compressed archive of the whole install (tools/make-bundle.sh: the ELFs and alias files the
# operator install puts in, from tools/pseudobsd-files-lib.sh, the command table, etc/profile,
# pseudobsd.conf, and fetch-bundle's pkg, nano, vi and wget checked against contrib/bundle.lock). Its own
# target, not in `all`: build/init.elf, what the operator install uploads, stays the plain init.
# Works with any FEATURES (FEATURES=psshd/test-prefix for a test-prefix bundle); the archive then
# holds that build's ELFs and build/profile.
#   - The archive is replaced only when its bytes change, so a re-run with the same inputs does
#     not relink init. Its format: docs/records/installer-257.md "257.8".
#   - The bundled cargo build links into the same target/.../release/init as the plain one; the
#     recipe removes that uplifted copy after stripping it, so a later plain `make` puts the plain
#     binary back there (cargo re-uplifts it) and never strips the bundled one into build/init.elf.
#   - BUNDLE_MAX_BYTES: the largest payload proven to load on the maintainer's console route (#257.2 run 2,
#     17,108,832 bytes); a bigger build/init-bundle.elf fails the target (reactor's hardened loader
#     refuses anything over 32 MiB outright).
BUNDLE_ARCHIVE := build/bundle.zst
INIT_BUNDLE_ELF := build/init-bundle.elf
BUNDLE_MAX_BYTES := 17108832
BUNDLE_ELFS := $(addprefix build/,$(addsuffix .elf,$(shell . tools/pseudobsd-files-lib.sh && echo $$PSEUDOBSD_BINS)))
BUNDLE_FEATURES := $(if $(FEATURES),$(FEATURES)$(comma))init/bundle
# A test-prefix bundle unpacks into /data/pseudobsd-test and runs in dev mode on the test port, so
# its pseudobsd.conf gets `port = 2222` (tools/console-run.sh's --baseline-port default; psshd's
# compiled default) instead of contrib's `port = 22`, use mode's port: psshd reads the conf's port
# under test-prefix too (src/config.rs `parse_with`). contrib/etc/psshd/pseudobsd.conf is unchanged.
BUNDLE_TEST_PORT := 2222
# --test-prefix: make-bundle.sh then checks the packed ELFs are a test-prefix build (#257.13).
BUNDLE_CONF_ARGS := $(if $(findstring psshd/test-prefix,$(FEATURES)),--conf-port $(BUNDLE_TEST_PORT) --test-prefix)

bundle: $(INIT_BUNDLE_ELF)

$(BUNDLE_ARCHIVE): $(BUNDLE_ELFS) profile fetch-bundle tools/make-bundle.sh tools/pseudobsd-files-lib.sh contrib/bundle.lock contrib/etc/psshd/pseudobsd.conf
	tools/make-bundle.sh --out $@.new --build-dir build --profile $(PROFILE) --bundle-dir build/bundle $(BUNDLE_CONF_ARGS)
	@if cmp -s $@.new $@ && cmp -s $@.new.manifest $@.manifest; then rm -f $@.new $@.new.manifest; echo "bundle  unchanged  $@"; \
	else mv $@.new.manifest $@.manifest && mv $@.new $@; fi

$(INIT_BUNDLE_ELF): $(BUNDLE_ARCHIVE) $(CARGO_PREREQS)
	@export PSEUDOBSD_BUNDLE="$(CURDIR)/$(BUNDLE_ARCHIVE)"; $(CARGO_PS5) $(call member_sel,init) --bin init --lib $(MEMBER_ARGS) --features $(BUNDLE_FEATURES) --config 'profile.release.trim-paths="all"'
	"$(PS5_PAYLOAD_SDK)/bin/prospero-strip" -o $@ $(INIT_UNSTRIPPED)
	@rm -f $(INIT_UNSTRIPPED)
	tools/check-sdk-stubs.sh $@
	@n=$$(stat -f %z $@ 2>/dev/null || stat -c %s $@); echo "built  $$n bytes  $@  (archive $$(stat -f %z $(BUNDLE_ARCHIVE) 2>/dev/null || stat -c %s $(BUNDLE_ARCHIVE)) bytes, limit $(BUNDLE_MAX_BYTES))"; \
	[ "$$n" -le $(BUNDLE_MAX_BYTES) ] || { echo "bundle: $@ is $$n bytes, over BUNDLE_MAX_BYTES $(BUNDLE_MAX_BYTES) (the largest payload proven to load, #257.2)" >&2; rm -f $@; exit 1; }
	@shasum -a 256 $@ 2>/dev/null || sha256sum $@
