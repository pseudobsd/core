#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# tools/fetch-bundle.sh -- put the pinned pkg, nano, vi and wget builds (contrib/bundle.lock) into
# build/bundle/ and refuse any whose sha256 or size differs from the lock (#257.7).
#
# Usage (normally through `make fetch-bundle PS5_PAYLOAD_SDK=...`, with .CONFIG.md's PS5 build
# environment: LIBCLANG_PATH, LLVM_CONFIG, PATH with llvm and lld):
#   tools/fetch-bundle.sh [--lock FILE] [--out DIR] [--src DIR] [--clean]
#
# The upstreams publish no builds (contrib/bundle.lock's header), so for each `repo` line it:
#   1. clones the repo into --src (default ${XDG_CACHE_HOME:-~/.cache}/pseudobsd-bundle-src; it
#      must be outside this checkout: cargo merges a parent dir's .cargo/config.toml into the
#      build, docs/rust.md "Deterministic builds") and checks out the pinned commit, detached;
#   2. runs the repo's own tools/lane-setup.sh (psshd submodule at the repo's pin, vendor/ linked
#      from this checkout's vendor/ when it has the vendored PS5 runtime at that pin);
#   3. builds pkg's host tool once (`cargo build --release` in the pinned pkg; PSEUDOBSD_PKG=<path>
#      skips that and uses the given packager), then runs `make PS5=1 all package` in each repo;
#   4. copies each `artifact` to --out (default build/bundle) under a temp name, checks its size and
#      sha256 against the lock, and renames it only on a match.
# When every artifact in --out already matches AND --out/.pins (written after the last good build)
# names the lock's repo commits, it builds nothing; a pin change with unchanged sha256 lines
# therefore still builds and checks the new commits (#257.16; it used to pass silently). A clone kept from an earlier
# run keeps its target/ and build/ (cargo rebuilds incrementally); --clean removes every untracked
# and ignored file in each clone and its submodules first (`git clean -ffdx`), for a from-scratch build.
#
# Exit: 0 all artifacts match; 1 a size or sha256 mismatch (that artifact is not left in --out);
# 2 usage, lock or environment error; 3 this host's arch is not the lock's host-arch;
# 4 clone, checkout or setup failed; 5 a build failed.
# FETCH_BUNDLE_ARCH overrides `uname -m` (tests only).
set -euo pipefail
set -f   # lock fields are split unquoted below; never glob them

root=$(cd "$(dirname "$0")/.." && pwd -P)
lock=$root/contrib/bundle.lock
out=$root/build/bundle
src=${XDG_CACHE_HOME:-$HOME/.cache}/pseudobsd-bundle-src
clean=0

die() { local rc=$1; shift; echo "fetch-bundle: $*" >&2; exit "$rc"; }

while [ $# -gt 0 ]; do
  case $1 in
    --lock) lock=${2:?--lock needs a file}; shift 2 ;;
    --out) out=${2:?--out needs a dir}; shift 2 ;;
    --src) src=${2:?--src needs a dir}; shift 2 ;;
    --clean) clean=1; shift ;;
    -h|--help) awk 'NR > 2 && /^#/ { print; next } NR > 2 { exit }' "$0"; exit 0 ;;
    *) die 2 "unknown argument: $1" ;;
  esac
done

[ -f "$lock" ] || die 2 "lock file not found: $lock"

sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
size_of() { wc -c <"$1" | tr -d ' '; }

# ---- parse the lock ----
host_arch=
repos=()                       # "name url commit"
arts=()                        # "repo path size sha256"
n=0
while IFS= read -r line || [ -n "$line" ]; do
  n=$((n + 1))
  case $line in ''|'#'*) continue ;; esac
  # shellcheck disable=SC2086
  set -- $line
  case $1 in
    host-arch)
      [ $# -eq 2 ] || die 2 "$lock:$n: host-arch takes one value"
      host_arch=$2 ;;
    repo)
      [ $# -eq 4 ] || die 2 "$lock:$n: repo needs <name> <url> <commit>"
      [[ $2 =~ ^[A-Za-z0-9._-]+$ ]] || die 2 "$lock:$n: bad repo name '$2'"
      [[ $4 =~ ^[0-9a-f]{40}$ ]] || die 2 "$lock:$n: commit must be a full 40-hex sha, got '$4'"
      for r in "${repos[@]+"${repos[@]}"}"; do [ "${r%% *}" != "$2" ] || die 2 "$lock:$n: repo '$2' listed twice"; done
      repos+=("$2 $3 $4") ;;
    artifact)
      [ $# -eq 5 ] || die 2 "$lock:$n: artifact needs <repo> <path> <size> <sha256>"
      [[ $4 =~ ^[0-9]+$ ]] || die 2 "$lock:$n: size must be a number, got '$4'"
      [[ $5 =~ ^[0-9a-f]{64}$ ]] || die 2 "$lock:$n: sha256 must be 64 hex, got '$5'"
      case $3 in /*|*..*) die 2 "$lock:$n: artifact path must be relative, got '$3'" ;; esac
      arts+=("$2 $3 $4 $5") ;;
    *) die 2 "$lock:$n: unknown line '$1'" ;;
  esac
done <"$lock"

[ -n "$host_arch" ] || die 2 "$lock: no host-arch line"
[ ${#repos[@]} -gt 0 ] || die 2 "$lock: no repo lines"
[ ${#arts[@]} -gt 0 ] || die 2 "$lock: no artifact lines"
seen=" "
for a in "${arts[@]}"; do
  set -- $a
  ok=0; for r in "${repos[@]}"; do [ "${r%% *}" = "$1" ] && ok=1; done
  [ $ok = 1 ] || die 2 "$lock: artifact $2 names repo '$1', which has no repo line"
  b=$(basename "$2")
  case $seen in *" $b "*) die 2 "$lock: two artifacts named $b" ;; esac
  seen="$seen$b "
done

arch=${FETCH_BUNDLE_ARCH:-$(uname -m)}
[ "$arch" = "$host_arch" ] || die 3 "this host is $arch; the lock's sha256s are for $host_arch (ELF hashes only repeat on one host arch, docs/rust.md \"Deterministic builds\"); build on a $host_arch host"

# ---- already fetched? ----
# .pins: one "repo <name> <commit>" line per lock repo, in lock order, written only after every
# artifact of a build matched; the shortcut needs it to equal the lock's repos.
pins_file=$out/.pins
want_pins=$(for r in "${repos[@]}"; do set -- $r; echo "repo $1 $3"; done)
all_ok=1
if [ ! -f "$pins_file" ] || [ "$(cat "$pins_file")" != "$want_pins" ]; then all_ok=0; fi
for a in "${arts[@]}"; do
  set -- $a
  f=$out/$(basename "$2")
  if [ ! -f "$f" ] || [ "$(size_of "$f")" != "$3" ] || [ "$(sha256_of "$f")" != "$4" ]; then all_ok=0; break; fi
done
if [ $all_ok = 1 ]; then
  for a in "${arts[@]}"; do set -- $a; echo "fetch-bundle: ok  $4  $3  $out/$(basename "$2")  (already present)"; done
  exit 0
fi

[ -n "${PS5_PAYLOAD_SDK:-}" ] || die 2 "PS5_PAYLOAD_SDK is unset; point it at a ps5-payload-sdk v0.45 extraction"

# Checked before anything is created: the nearest existing ancestor's physical path.
case $src in /*) ;; *) src=$PWD/$src ;; esac
anc=$src rest=
while [ ! -d "$anc" ]; do rest=/$(basename "$anc")$rest; anc=$(dirname "$anc"); done
src=$(cd "$anc" && pwd -P)$rest
case $src/ in "$root"/*) die 2 "--src $src is inside this checkout; cargo would merge its .cargo/config.toml into the builds (docs/rust.md \"Deterministic builds\"); use a dir outside it" ;; esac
mkdir -p "$src"

# The builds get a plain environment: no make state from a `make fetch-bundle` caller (its
# command-line variables would reach the package make through MAKEFLAGS) and no cargo
# overrides that change the bytes.
unset MAKEFLAGS MAKELEVEL MFLAGS MAKEOVERRIDES GNUMAKEFLAGS \
  CARGO_TARGET_DIR CARGO_BUILD_TARGET CARGO_ENCODED_RUSTFLAGS RUSTFLAGS RUSTUP_TOOLCHAIN

vendor=
if [ -d "$root/vendor/ps5-rust" ]; then vendor=$(cd "$root/vendor" && pwd -P); fi

# ---- source: clone at the pinned commit ----
for r in "${repos[@]}"; do
  set -- $r
  name=$1 url=$2 commit=$3 dir=$src/$1
  if [ ! -d "$dir/.git" ]; then
    rm -rf "$dir"
    echo "fetch-bundle: clone $url -> $dir"
    git clone --quiet --no-checkout "$url" "$dir" || die 4 "$name: git clone $url failed"
  else
    git -C "$dir" remote set-url origin "$url"
  fi
  if ! git -C "$dir" cat-file -e "$commit^{commit}" 2>/dev/null; then
    # No submodule recursion: a cached clone's submodule remotes may be stale (synced below).
    git -C "$dir" fetch --quiet --no-recurse-submodules origin || die 4 "$name: git fetch origin failed"
  fi
  git -C "$dir" cat-file -e "$commit^{commit}" 2>/dev/null || die 4 "$name: commit $commit not found in $url"
  git -C "$dir" -c advice.detachedHead=false -c submodule.recurse=false checkout --quiet --force --detach "$commit" || die 4 "$name: checkout $commit failed"
  head=$(git -C "$dir" rev-parse HEAD)
  [ "$head" = "$commit" ] || die 4 "$name: HEAD is $head after checkout, want $commit"
  # A clone kept from before a .gitmodules URL change still has the old URL in .git/config
  # (and in each submodule's origin); the setup's `git submodule update` would fetch the new
  # pin from there ("not our ref", #259). Take the URLs from the checked-out .gitmodules.
  git -C "$dir" submodule --quiet sync --recursive || die 4 "$name: git submodule sync failed"
  if [ $clean = 1 ]; then
    git -C "$dir" clean -ffdxq || die 4 "$name: git clean failed"
    git -C "$dir" submodule foreach --quiet --recursive 'git clean -ffdxq' >/dev/null 2>&1 || true
  fi
  [ -x "$dir/tools/lane-setup.sh" ] || die 4 "$name: no tools/lane-setup.sh at $commit"
  PSSHD_VENDOR=$vendor "$dir/tools/lane-setup.sh" >/dev/null || die 4 "$name: tools/lane-setup.sh failed"
  [ -z "$(git -C "$dir" status --porcelain --untracked-files=no)" ] || die 4 "$name: tracked files differ from $commit after setup"
  if git -C "$dir" submodule status --recursive | grep -q '^[-+U]'; then
    die 4 "$name: a submodule is not at the commit's pin: $(git -C "$dir" submodule status --recursive | grep '^[-+U]')"
  fi
  echo "fetch-bundle: $name at $commit"
done

# ---- build ----
pkgtool=${PSEUDOBSD_PKG:-}
if [ -z "$pkgtool" ]; then
  pkgdir=$src/pkg
  [ -d "$pkgdir/.git" ] || die 2 "no repo line named pkg and PSEUDOBSD_PKG unset: nothing to package with"
  echo "fetch-bundle: build the host packager (pkg, cargo build --release)"
  (cd "$pkgdir" && cargo build --release --locked --quiet) || die 5 "pkg: host cargo build failed"
  pkgtool=$pkgdir/target/release/pseudobsd-pkg
fi
[ -x "$pkgtool" ] || die 2 "packager not executable: $pkgtool"

for r in "${repos[@]}"; do
  set -- $r
  echo "fetch-bundle: build $1 (make PS5=1 all package)"
  make -C "$src/$1" PS5=1 PS5_PAYLOAD_SDK="$PS5_PAYLOAD_SDK" PSEUDOBSD_PKG="$pkgtool" all package \
    || die 5 "$1: make PS5=1 all package failed"
done

# ---- check and place ----
mkdir -p "$out"
rm -f "$pins_file"
fail=0
for a in "${arts[@]}"; do
  set -- $a
  repo=$1 path=$2 want_size=$3 want_sha=$4
  name=$(basename "$path")
  from=$src/$repo/$path
  dest=$out/$name
  tmp=$out/.$name.tmp
  rm -f "$tmp"
  if [ ! -f "$from" ]; then
    echo "fetch-bundle: REFUSED $name: the build made no $repo/$path" >&2
    rm -f "$dest"; fail=1; continue
  fi
  cp "$from" "$tmp"
  got_size=$(size_of "$tmp") got_sha=$(sha256_of "$tmp")
  if [ "$got_size" = "$want_size" ] && [ "$got_sha" = "$want_sha" ]; then
    mv -f "$tmp" "$dest"
    echo "fetch-bundle: ok  $got_sha  $got_size  $dest"
  else
    rm -f "$tmp" "$dest"
    echo "fetch-bundle: REFUSED $name: built sha256 $got_sha size $got_size; lock says sha256 $want_sha size $want_size" >&2
    fail=1
  fi
done
[ $fail = 0 ] || die 1 "sha256 or size mismatch; nothing refused was left in $out"
{ printf '%s\n' "$want_pins" >"$pins_file.tmp" && mv -f "$pins_file.tmp" "$pins_file"; } || die 2 "cannot write $pins_file"
echo "fetch-bundle: all ${#arts[@]} artifacts match $lock"
