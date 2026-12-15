#!/bin/sh
# tools/ps5-link-wrapper.sh -- linker wrapper for CARGO_TARGET_X86_64_SIE_PS5_STD_LINKER
# (#113.4). Cargo invokes this as the "linker" for the x86_64-sie-ps5-std target, with the
# same arguments it would give prospero-clang directly, including "-o <output>". This
# wrapper runs the real linker unchanged, plus one extra -Wl,-Map=<output>.map, so every
# link also writes a link map (tools/gpl-link-audit.sh's input) with no other effect on the
# linked bytes (Checked 2026-12-13, ITEM-113.md Context: same NEEDED list, import names,
# relocation types and sha256 with and without this wrapper).
#
# Never put -Map on PS5_RUSTFLAGS/CARGO_ENCODED_RUSTFLAGS directly (CLAUDE.md "Deterministic
# builds": no rustflags on a merging source) -- this wrapper IS the linker, set only via the
# CARGO_TARGET_*_LINKER env var in the Makefile's CARGO_PS5, never via .cargo/config.toml.
#
# PS5_LINK_REAL must name the real linker (the Makefile sets it to
# "$(PS5_PAYLOAD_SDK)/bin/prospero-clang"); this script never searches for the SDK itself.
#
# cargo's own "-o" for a final binary link is a hash-suffixed staging path under
# target/<profile>/build/<pkg>/<hash>/out/ (its internal fingerprint layout under this
# toolchain's build-std + custom json-target-spec combination -- Checked 2026-12-13: not a
# build.rs output, the fingerprint type is "bin-<name>"), later copied by cargo to the
# public target/<profile>/<name> path with no map alongside it. A hyphenated crate/bin name
# shows up there with underscores instead (cargo's internal crate-name normalization), so
# when PS5_LINK_MAPS_DIR is set, this wrapper ALSO copies the map there under both the exact
# "-o" basename and the hyphen-normalized form, giving a stable, predictable map path keyed
# by the final ELF's own name regardless of which form this build happened to use.
set -eu

real=${PS5_LINK_REAL:?PS5_LINK_REAL not set (this wrapper is not meant to run standalone)}

out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out=$a; fi
  prev=$a
done

if [ -z "$out" ]; then
  # no -o seen (shouldn't happen for a final link): run unchanged, no map possible.
  exec "$real" "$@"
fi

rc=0
"$real" "$@" -Wl,-Map="$out.map" || rc=$?

if [ "$rc" = 0 ] && [ -n "${PS5_LINK_MAPS_DIR:-}" ] && [ -f "$out.map" ]; then
  mkdir -p "$PS5_LINK_MAPS_DIR"
  base=$(basename "$out")
  hyph=$(printf '%s' "$base" | tr '_' '-')
  cp "$out.map" "$PS5_LINK_MAPS_DIR/$base.map"
  [ "$hyph" = "$base" ] || cp "$out.map" "$PS5_LINK_MAPS_DIR/$hyph.map"
fi

exit "$rc"
