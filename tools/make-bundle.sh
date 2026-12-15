#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# tools/make-bundle.sh -- pack a PseudoBSD install into one compressed archive (#257.8), the one
# a bundled init.elf embeds (`make bundle` -> build/init-bundle.elf) and unpacks into its prefix
# on the first run (#257.9).
#
#   tools/make-bundle.sh --out F [--build-dir D] [--profile P] [--lock L] [--bundle-dir B]
#                        [--conf-port N] [--test-prefix]
#
#   --out F         the archive to write (F) and its plain-text manifest beside it (F.manifest)
#   --build-dir D   where the ELFs are, as <name>.elf (default <repo>/build)
#   --profile P     the etc/profile to pack (default <repo>/build/profile, which `make profile`
#                   writes with the build's prefix; contrib/etc/profile carries the default one)
#   --lock L        the pin list of the upstream builds (default <repo>/contrib/bundle.lock)
#   --bundle-dir B  where `make fetch-bundle` put them (default <repo>/build/bundle)
#   --conf-port N   pack pseudobsd.conf with its `port = ` line set to N (added when it has none);
#                   contrib/bundle.mk passes the test port 2222 for a FEATURES=psshd/test-prefix
#                   bundle, whose dev-mode runs must not take use mode's port 22
#   --test-prefix   the ELFs are a FEATURES=psshd/test-prefix build (contrib/bundle.mk passes it
#                   then): psshd.elf, init.elf and sh.elf must contain /data/pseudobsd-test; without
#                   it no ELF may. A psshd.elf containing /data/psshd-maint (a maint build) is
#                   always refused (#257.13; the operator install's own guards)
#
# What goes in (paths relative to the prefix):
#   bin/<name>                 each ELF of PSEUDOBSD_BINS (tools/pseudobsd-files-lib.sh, the list
#                              the operator install uses), mode 0755
#   bin/<command>              one alias file per command the command table gives one
#                              (`#!pseudobsd-multicall <implementation>` + newline), mode 0755
#   etc/commands.d/<command>   every command table file, mode 0644
#   etc/profile                mode 0644
#   etc/psshd/pseudobsd.conf   contrib/etc/psshd/pseudobsd.conf (its port line from --conf-port
#                              when given), mode 0600. Nothing else under etc/psshd/: the unpack
#                              writes an absent etc/psshd/ file, so a packed password,
#                              authorized_keys or host key would be installed. A path under
#                              etc/psshd/ other than pseudobsd.conf, and any path whose file name is
#                              password*, authorized_keys*, host_key* or ssh_host_*, is refused
#                              (also a harmless artifact named that way, e.g. password-store.pkg:
#                              it fails loudly, rename it). The etc/psshd/ rule is a backstop: no
#                              input routes a file there today but the conf.
#   var/bundle/<file>          each `artifact` line of the lock (pkg's ELF mode 0755, the .pkg
#                              files 0644), taken from the bundle dir under its basename only
#                              after its size and sha256 equal the lock's: the list comes from
#                              the lock, never from listing the dir (a failed fetch can leave
#                              stale or partial files there)
#
# Format (docs/records/installer-257.md "257.8"): one zstd frame (zstd -19, single thread, no
# frame checksum) of
#   pseudobsd-bundle 1\n
#   file <mode, 4 octal digits> <size> <sha256> <path>\n     one per file, sorted by path (C locale)
#   end\n
#   the files' bytes, concatenated in manifest order, nothing between them
# Nothing in it depends on mtimes, owners or the build directory, so the same inputs give the
# same bytes (with the same zstd version).
#
# Exit: 0 written; 1 an input failed a check (missing file, a lock artifact whose size or sha256
# differs, a bad command table, a duplicate, unsafe or secret path); 2 usage (a bad option or
# --conf-port, no zstd, a malformed lock). The last line is `make-bundle: ok ...` or `make-bundle: FAILED ...`.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/.." && pwd -P)
# shellcheck source=tools/pseudobsd-files-lib.sh
. "$here/pseudobsd-files-lib.sh"

out="" build="$repo/build" profile="" lock="$repo/contrib/bundle.lock" bdir="" conf_port="" test_prefix=0
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; }
die() { echo "make-bundle: FAILED $2" >&2; exit "$1"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out=${2:-}; shift $(( $# > 1 ? 2 : 1 )) ;;
    --build-dir) build=${2:-}; shift $(( $# > 1 ? 2 : 1 )) ;;
    --profile) profile=${2:-}; shift $(( $# > 1 ? 2 : 1 )) ;;
    --lock) lock=${2:-}; shift $(( $# > 1 ? 2 : 1 )) ;;
    --bundle-dir) bdir=${2:-}; shift $(( $# > 1 ? 2 : 1 )) ;;
    --conf-port) conf_port=${2:-}; shift $(( $# > 1 ? 2 : 1 )) ;;
    --test-prefix) test_prefix=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage; exit 2 ;;
  esac
done
[ -n "$out" ] || { usage; die 2 "--out is required"; }
[ -n "$profile" ] || profile="$build/profile"
[ -n "$bdir" ] || bdir="$build/bundle"
command -v zstd >/dev/null 2>&1 || die 2 "zstd is not on PATH (brew install zstd)"
if [ -n "$conf_port" ]; then
  case "$conf_port" in *[!0-9]*) die 2 "--conf-port '$conf_port' is not a port number" ;; esac
  [ "$conf_port" -ge 1 ] && [ "$conf_port" -le 65535 ] || die 2 "--conf-port '$conf_port' is not a port number"
fi

sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
size_of() { wc -c <"$1" | tr -d ' '; }

W=$(mktemp -d "${TMPDIR:-/tmp}/make-bundle.XXXXXX")
trap 'rm -rf "$W"; rm -f "$out.raw.tmp" "$out.tmp" "$out.manifest.tmp"' EXIT
: >"$W/list"   # <path> <mode> <source file>, one line per file
add() { # add <path in prefix> <mode> <source>
  case "$1" in
    ""|/*|*..*|*[[:space:]]*) die 1 "unsafe path in the bundle: '$1'" ;;
  esac
  # Secrets never go in: the unpack installs an absent etc/psshd/ file (see the header).
  case "${1##*/}" in
    password*|authorized_keys*|host_key*|ssh_host_*) die 1 "refused: '$1' names a secret (password, authorized_keys or host key)" ;;
  esac
  case "$1" in
    etc/psshd/pseudobsd.conf) ;;
    etc/psshd/*) die 1 "refused: '$1' is under etc/psshd/, where only pseudobsd.conf may be packed" ;;
  esac
  case "$3" in *[[:space:]]*) die 1 "a source path with whitespace is not supported: '$3'" ;; esac
  [ -f "$3" ] || die 1 "missing input for $1: $3"
  printf '%s %s %s\n' "$1" "$2" "$3" >>"$W/list"
}

# ---- the install's own files (the list the operator install uses) ----
for b in $PSEUDOBSD_BINS; do add "bin/$b" 0755 "$build/$b.elf"; done
# #257.13: the operator install's input guards (tools/pseudobsd-install.sh), so the ELFs match the
# bundled init's build: never a maint psshd (its defaults are the maintenance instance's); with
# --test-prefix (contrib/bundle.mk, FEATURES=psshd/test-prefix) psshd, init and sh name
# /data/pseudobsd-test (the ELFs that embed the prefix; measured 2026-12-15), without it no ELF does.
_bl="$(brew --prefix llvm 2>/dev/null || true)/bin/llvm-strings"
if command -v llvm-strings >/dev/null 2>&1; then STRINGS="llvm-strings"
elif [ -x "$_bl" ]; then STRINGS="$_bl"
else STRINGS="strings -a"; fi
# grep without -q reads all of strings' output: under pipefail an early exit could SIGPIPE strings.
names() { $STRINGS "$1" 2>/dev/null | grep -- "$2" >/dev/null; }
! names "$build/psshd.elf" /data/psshd-maint \
  || die 1 "refused: $build/psshd.elf contains /data/psshd-maint, a maint build (FEATURES=psshd/maint)"
if [ "$test_prefix" = 1 ]; then
  for b in psshd init sh; do
    names "$build/$b.elf" /data/pseudobsd-test \
      || die 1 "refused: --test-prefix, but $build/$b.elf does not contain /data/pseudobsd-test (a default build)"
  done
else
  for b in $PSEUDOBSD_BINS; do
    ! names "$build/$b.elf" /data/pseudobsd-test \
      || die 1 "refused: $build/$b.elf contains /data/pseudobsd-test (a test-prefix build) without --test-prefix"
  done
fi
if ! pseudobsd_alias_pairs "$repo"; then
  [ -n "$PSEUDOBSD_FILES_OUT" ] && printf '%s\n' "$PSEUDOBSD_FILES_OUT" >&2
  die 1 "$PSEUDOBSD_FILES_ERR"
fi
mkdir "$W/alias"
while read -r a m; do
  [ -n "$a" ] || continue
  [ -f "$W/alias/$m" ] || pseudobsd_alias_line "$m" >"$W/alias/$m"
  add "bin/$a" 0755 "$W/alias/$m"
done <<EOF
$ALIAS_PAIRS
EOF
for t in $TABLE_NAMES; do add "etc/commands.d/$t" 0644 "$repo/contrib/etc/commands.d/$t"; done
add etc/profile 0644 "$profile"
conf="$repo/contrib/etc/psshd/pseudobsd.conf"
if [ -n "$conf_port" ]; then
  # The packed copy with its port line(s) set to --conf-port (one added when there is none).
  [ -f "$conf" ] || die 1 "missing input for etc/psshd/pseudobsd.conf: $conf"
  awk -v p="$conf_port" '/^[ \t]*port[ \t]*=/ { print "port = " p; n++; next } { print } END { if (!n) print "port = " p }' \
    "$conf" >"$W/pseudobsd.conf" || die 1 "rewriting the port of $conf failed"
  conf="$W/pseudobsd.conf"
fi
add etc/psshd/pseudobsd.conf 0600 "$conf"

# ---- the pinned upstream builds: names, sizes and sha256s from the lock ----
[ -f "$lock" ] || die 2 "no lock file: $lock"
nart=0
while read -r kind repo_name path size sha extra; do
  [ "$kind" = artifact ] || continue
  [ -z "${extra:-}" ] && [ -n "${sha:-}" ] || die 2 "$lock: malformed artifact line for ${path:-?}"
  case "$size" in *[!0-9]*|"") die 2 "$lock: size '$size' of $path is not a number" ;; esac
  case "$sha" in *[!0-9a-f]*) die 2 "$lock: sha256 of $path is not lowercase hex" ;; esac
  [ ${#sha} = 64 ] || die 2 "$lock: sha256 of $path is not 64 hex digits"
  f="$bdir/$(basename "$path")"
  [ -f "$f" ] || die 1 "$f is missing: run make fetch-bundle"
  gz=$(size_of "$f"); gs=$(sha256_of "$f")
  [ "$gz" = "$size" ] && [ "$gs" = "$sha" ] \
    || die 1 "$f: size $gz sha256 $gs, lock says size $size sha256 $sha (re-run make fetch-bundle)"
  case "$f" in *.elf) mode=0755 ;; *) mode=0644 ;; esac
  add "var/bundle/$(basename "$path")" "$mode" "$f"
  nart=$((nart + 1))
done < <(sed 's/#.*//' "$lock")
[ "$nart" -gt 0 ] || die 2 "$lock names no artifact"

# ---- one path, one file ----
LC_ALL=C sort -k1,1 "$W/list" >"$W/sorted"
dup=$(cut -d' ' -f1 "$W/sorted" | uniq -d | tr '\n' ' ')
[ -z "$dup" ] || die 1 "a path is in the bundle twice: $dup"

# ---- write: the manifest, then the bodies in the same order (both from $W/sorted) ----
{
  echo "pseudobsd-bundle 1"
  while read -r p mode src; do
    printf 'file %s %s %s %s\n' "$mode" "$(size_of "$src")" "$(sha256_of "$src")" "$p"
  done <"$W/sorted"
  echo "end"
} >"$out.manifest.tmp"
nfiles=$(grep -c '^file ' "$out.manifest.tmp")
{
  cat "$out.manifest.tmp"
  while read -r p _ src; do cat "$src"; done <"$W/sorted"
} >"$out.raw.tmp"
# The raw length must be the manifest plus every size it lists: a short read above would show here.
want=$(( $(size_of "$out.manifest.tmp") + $(awk '$1 == "file" { s += $3 } END { print s + 0 }' "$out.manifest.tmp") ))
[ "$(size_of "$out.raw.tmp")" = "$want" ] || die 1 "the raw archive is $(size_of "$out.raw.tmp") bytes, the manifest adds up to $want"
zstd -q -19 -T1 --no-check --no-progress -f "$out.raw.tmp" -o "$out.tmp" || die 1 "zstd failed"
raw=$(size_of "$out.raw.tmp")
rm -f "$out.raw.tmp"
mv "$out.tmp" "$out"
mv "$out.manifest.tmp" "$out.manifest"
echo "make-bundle: ok files=$nfiles raw=$raw zstd=$(size_of "$out") sha256=$(sha256_of "$out") manifest-sha256=$(sha256_of "$out.manifest") $out ($(zstd --version | sed -n 's/.* v\([0-9.]*\),.*/zstd \1/p'))"
