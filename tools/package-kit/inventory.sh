#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# tools/package-kit/inventory.sh -- the relicense inventory of one package ELF
# (psshd #108.4). Run by package.mk's `inventory` target from the package root,
# never by hand; it prints a text report on stdout.
#
#   1. #113.2: which of ps5-std-rt's `#[no_mangle] extern "C"` functions the
#      package's unstripped link defines (`llvm-nm --defined-only`), the same
#      comparison as docs/clean-room/research.md section (a). The names are
#      read from ps5-std-rt's lib.rs (names only, never code: clean-room note
#      at the top of research.md).
#   2. #125: the licenses of the dependencies the PS5 target adds to the
#      package's own graph (`cargo tree -e normal --prune psshd`, PS5 target
#      against the build host), with psshd's own tree excluded: crates
#      reached only through the `psshd` dependency are psshd's.
#
# Environment (set by package.mk): PKG_BIN PKG_ELF PKG_UNSTRIPPED
# PKG_TARGET_SPEC PSSHD PKG_KIT. Optional: LLVM_NM (default llvm-nm on PATH).
set -eu

: "${PKG_BIN:?}" "${PKG_ELF:?}" "${PKG_UNSTRIPPED:?}" "${PKG_TARGET_SPEC:?}" "${PSSHD:?}" "${PKG_KIT:?}"
nm=${LLVM_NM:-llvm-nm}
lib=$PSSHD/vendor/ps5-rust/crates/ps5-std-rt/src/lib.rs
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pkg-inventory.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

command -v "$nm" >/dev/null 2>&1 || { echo "inventory: $nm not found (brew llvm on PATH, or set LLVM_NM)" >&2; exit 1; }
[ -f "$lib" ] || { echo "inventory: $lib missing (make psshd-vendor)" >&2; exit 1; }
[ -f "$PKG_UNSTRIPPED" ] || { echo "inventory: $PKG_UNSTRIPPED missing" >&2; exit 1; }

sha() { shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1 || sha256sum "$1" | cut -d' ' -f1; }

echo "package inventory: $PKG_BIN"
echo "  date:        $(TZ=America/Los_Angeles date '+%Y-%m-%d %H:%M %Z')"
echo "  build host:  $(hostname -s) ($(uname -sm))"
echo "  package:     $(git rev-parse --short HEAD 2>/dev/null || echo unknown)$(git diff --quiet HEAD -- 2>/dev/null || echo ' (dirty)')"
echo "  psshd:       $(git -C "$PSSHD" rev-parse --short HEAD 2>/dev/null || echo unknown)"
echo "  stripped:    $PKG_ELF sha256 $(sha "$PKG_ELF") ($(wc -c < "$PKG_ELF" | tr -d ' ') bytes)"
echo "  unstripped:  $PKG_UNSTRIPPED sha256 $(sha "$PKG_UNSTRIPPED")"
echo

# --- 1. ps5-std-rt functions (#113.2) ---
grep -A2 '#\[no_mangle\]' "$lib" | grep -oE 'extern "C" fn [A-Za-z0-9_]+' \
  | awk '{print $4}' | sort -u > "$tmp/names"
"$nm" --defined-only "$PKG_UNSTRIPPED" | awk '{print $NF}' | sort -u > "$tmp/defined"
comm -12 "$tmp/names" "$tmp/defined" > "$tmp/linked"
comm -23 "$tmp/names" "$tmp/defined" > "$tmp/absent"
echo "1. ps5-std-rt functions (#113.2)"
echo "  command: $nm --defined-only $PKG_UNSTRIPPED, matched against the"
echo "           #[no_mangle] extern \"C\" names in $lib"
echo "  names: $(wc -l < "$tmp/names" | tr -d ' ')  linked: $(wc -l < "$tmp/linked" | tr -d ' ')  not linked: $(wc -l < "$tmp/absent" | tr -d ' ')"
echo "  linked:     $(tr '\n' ' ' < "$tmp/linked")"
echo "  not linked: $(tr '\n' ' ' < "$tmp/absent")"
echo

# --- 2. dependency licenses the PS5 target adds (#125) ---
# cargo tree, not cargo metadata: tree resolves features per target, and a
# feature psshd's tree turns on can pull a crate in under the package's own
# dependencies (checked 2026-12-06 for nano: psshd's graph turns on
# bitflags' serde feature, so crossterm's bitflags brings serde_core, which
# cargo metadata's resolve did not show).
host=$(rustc -vV | sed -n 's/^host: //p')
tree() {
  cargo tree -e normal --prune psshd --prefix none --format '{p}|{l}' "$@" \
    | sed -e 's/ (\*)$//' -e 's/ (proc-macro)//' | grep -v '^psshd ' | sort -u
}
tree --target "$PKG_TARGET_SPEC" --config "$PKG_KIT/cargo-config.toml" > "$tmp/ps5"
tree --target "$host" > "$tmp/host"
# the root line (the package itself) is in both; drop it from the counts
root=$(cargo tree -e normal --depth 0 --prefix none --format '{p}' | head -n 1)
grep -vF "$root|" "$tmp/ps5" > "$tmp/ps5.d" || true
grep -vF "$root|" "$tmp/host" > "$tmp/host.d" || true
comm -23 "$tmp/ps5.d" "$tmp/host.d" > "$tmp/extra"
comm -13 "$tmp/ps5.d" "$tmp/host.d" > "$tmp/gone"
grep -E 'GPL|MPL|EPL|CDDL|EUPL|OSL|CC-BY-SA' "$tmp/ps5.d" > "$tmp/copyleft" || true
echo "2. dependency licenses the PS5 target adds (#125)"
echo "  command: cargo tree -e normal --prune psshd --format '{p}|{l}' --target <psshd target spec>,"
echo "           and again with --target $host (normal dependencies; crates reached only"
echo "           through \`psshd\` are psshd's tree and left out)"
echo "  PS5 graph: $(wc -l < "$tmp/ps5.d" | tr -d ' ') crates; host graph: $(wc -l < "$tmp/host.d" | tr -d ' ')"
echo "  added by the PS5 target: $(wc -l < "$tmp/extra" | tr -d ' ')"
sed 's/^/    /' "$tmp/extra"
echo "  host-only (not in the PS5 graph): $(wc -l < "$tmp/gone" | tr -d ' ')"
sed 's/^/    /' "$tmp/gone"
echo "  copyleft in the PS5 graph: $(wc -l < "$tmp/copyleft" | tr -d ' ')"
sed 's/^/    /' "$tmp/copyleft"
