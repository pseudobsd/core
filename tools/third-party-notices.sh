#!/bin/sh
# tools/third-party-notices.sh -- write or check docs/public/THIRD-PARTY-NOTICES (#267.2), the
# third-party license notices a release ships with its ELFs. Design and trials:
# docs/records/third-party-notices-267.md.
#
#   tools/third-party-notices.sh            regenerate the file (needs cargo and cargo-about)
#   tools/third-party-notices.sh --check    exit 1 naming the first stale input, else 0; reads the
#                                           file's stamp header with shasum/sed only (no cargo,
#                                           no cargo-about, no network)
#
# The file opens with `# stamp` lines: the sha256 of every input file and the value of every pin
# that shapes the output. --check recomputes each and fails on the first difference; the fix is
# always to regenerate. It goes stale on any change to Cargo.lock or a workspace Cargo.toml, even
# one that leaves the crate set alone (accepted in the record, section 6).
#
# Generator needs (it fails with the install line when one is missing):
#   - cargo of the pinned nightly (rust-toolchain.toml); this script puts `rustup which cargo`'s
#     directory first on PATH when rustup exists, else cargo must already be the pinned one;
#   - cargo-about 0.9.3 as $CARGO_ABOUT, or `cargo-about` on PATH, or ~/.cargo/bin/cargo-about:
#       cargo install --locked --features cli cargo-about@0.9.3
#     (add --root <dir> to install elsewhere, then CARGO_ABOUT=<dir>/bin/cargo-about);
#   - python3 (tools/third-party-notices/render.py and render-std.py, standard library only);
#   - a built vendor/ tree (`make vendor`), as for any cargo command in this repo;
#   - the pinned toolchain's rust-src component (its library/Cargo.lock) and its
#     share/doc/rust/COPYRIGHT-library.html, plus the std crates build-std fetched into cargo's
#     registry ($CARGO_HOME/registry/src), i.e. one PS5 `make` done on this host;
#   - the zsshd checkout make zsshd-cmds reads ($ZSSHD_DIR, default ~/code/zsshd) with
#     ZSSHD_COMMIT and its mbedtls submodule commit present;
#   - tools/fetch-bundle.sh's clones of the contrib/bundle.lock repos at their locked commits
#     (`make fetch-bundle`; $BUNDLE_SRC, default ${XDG_CACHE_HOME:-~/.cache}/pseudobsd-bundle-src).
# No network is used (cargo runs --frozen).
#
# Sections, in order (emit_file): psshd itself, the platform runtime (name, URL and pin from the
# Makefile), the PS5 payload SDK (per docs/decisions/0004-sdk-license-posture.md, plus the parts
# each program links and their notices from tools/third-party-notices/sdk-linked.txt), the Rust
# standard library (the toolchain's own notices file), the core workspace's crates (generated),
# the C programs net and zsshd-cmds, and one section per `repo` line of contrib/bundle.lock (its
# license files, then its crates, generated the same way as the core's).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd -P)
cd "$root"
out=docs/public/THIRD-PARTY-NOTICES
about_version=0.9.3
ps5_target=src/platform/x86_64-sie-ps5-std.json

die() { echo "third-party-notices: $*" >&2; exit 1; }
# A failed --check: the reason, then how to regenerate (any Cargo.toml or Cargo.lock change makes
# the file stale, and host-test fails until it is regenerated and committed), #267.9.
stale() {
  echo "third-party-notices: stale: $*" >&2
  cat >&2 <<TXT
third-party-notices: regenerate on a dev host, from the repo root, then commit $out:
  CARGO_ABOUT=<path to cargo-about $about_version> tools/third-party-notices.sh
  (CARGO_ABOUT may be left out when cargo-about $about_version is on PATH or in ~/.cargo/bin; install it with
   cargo install --locked --features cli cargo-about@$about_version   [--root <dir>, then CARGO_ABOUT=<dir>/bin/cargo-about])
  It also needs: the zsshd checkout make zsshd-cmds uses (\$ZSSHD_DIR, default ~/code/zsshd) with
  ZSSHD_COMMIT and its mbedtls submodule; the contrib/bundle.lock clones at their locked commits
  (make fetch-bundle; \$BUNDLE_SRC, default ~/.cache/pseudobsd-bundle-src); a built vendor/ (make
  vendor) and one PS5 make on this host (the std sources). The full list is this script's header.
TXT
  exit 1
}

# Pin readers (the same sed shapes as tools/release-sources.sh's mk and wf).
mk() { # <file> <variable> -- value of `VAR ?= value` / `VAR := value`
  sed -n "s/^$2[[:space:]]*[?:]*=[[:space:]]*\\([^[:space:]#]*\\).*/\\1/p" "$1" | head -n 1
}
wf() { # <variable> -- value of `  VAR: value` in release.yml
  sed -n "s/^[[:space:]]*$1:[[:space:]]*\\([^[:space:]#]*\\).*/\\1/p" .gitea/workflows/release.yml | head -n 1
}
value() { # <stamp name> -- the current value of a stamped pin
  case "$1" in
    PS5_RUST_REPO) mk Makefile PS5_RUST_REPO ;;
    PS5_RUST_REV) mk Makefile PS5_RUST_REV ;;
    PS5_RUST_DIR) mk Makefile PS5_RUST_DIR ;;
    PSEUDOBSD_BINS) sed -n 's/^PSEUDOBSD_BINS="\(.*\)".*/\1/p' tools/pseudobsd-files-lib.sh | head -n 1 ;;
    ZSSHD_COMMIT) mk contrib/zsshd-cmds/Makefile ZSSHD_COMMIT ;;
    ZSSHD_README_COMMIT) grep -E -o '[0-9a-f]{40}' contrib/net/zsshd/README | head -n 1 ;;
    PS5_PAYLOAD_SDK_VERSION) wf PS5_PAYLOAD_SDK_VERSION ;;
    PS5_SDK_SHA256) wf PS5_SDK_SHA256 ;;
    # The lock as dev and public trees share it: no comments, each `repo` line cut to its name (the
    # public tree's lock names other URLs and commits, tools/public-export/bundle.lock), #267.4.
    BUNDLE_LOCK_SHARED) awk '/^[[:space:]]*#/ || NF == 0 { next } $1 == "repo" { print "repo", $2; next } { $1 = $1; print }' contrib/bundle.lock | shasum -a 256 | cut -d' ' -f1 ;;
    PS5_PAYLOAD_SDK_URL) wf PS5_PAYLOAD_SDK_URL ;;
    *) die "unknown stamp value $1" ;;
  esac
}
sum() { # <file> -- sha256, or `missing`
  if [ -f "$1" ]; then shasum -a 256 "$1" | cut -d' ' -f1; else echo missing; fi
}

# Fixed stamps. Workspace Cargo.toml files are added by the generator (one stamp line each).
# The target spec and .cargo/config.toml shape the cargo tree run; contrib/zsshd-cmds/Makefile
# names the zsshd parts (MBED, LIBSSH_INC); LICENSE.zftpd is copied into the C section.
FILES="Cargo.lock
Cargo.toml
contrib/bundle.lock
rust-toolchain.toml
src/platform/x86_64-sie-ps5-std.json
.cargo/config.toml
contrib/net/zsshd/LICENSE.zftpd
contrib/zsshd-cmds/Makefile
tools/third-party-notices.sh
tools/third-party-notices/about.toml
tools/third-party-notices/render.py
tools/third-party-notices/render-std.py
tools/third-party-notices/sdk-linked.txt"
VALUES="PS5_RUST_REPO
PS5_RUST_REV
PS5_RUST_DIR
PSEUDOBSD_BINS
ZSSHD_COMMIT
ZSSHD_README_COMMIT
PS5_PAYLOAD_SDK_VERSION
PS5_PAYLOAD_SDK_URL
PS5_SDK_SHA256
BUNDLE_LOCK_SHARED"

case "${1:-}" in
  --check)
    [ "$#" = 1 ] || die "usage: $0 [--check]"
    # the public tree ships the file at its root (tools/public-export/rename.txt, #267.4)
    [ -f "$out" ] || [ ! -f THIRD-PARTY-NOTICES ] || out=THIRD-PARTY-NOTICES
    [ -f "$out" ] || stale "$out is missing"
    stamps=$(sed -n 's/^# stamp //p' "$out")
    # Every fixed stamp must be present (a deleted stamp line must not pass).
    for f in $FILES; do
      printf '%s\n' "$stamps" | grep -q "^sha256 $f " || stale "no stamp for $f in $out"
    done
    for v in $VALUES; do
      printf '%s\n' "$stamps" | grep -q "^value $v " || stale "no stamp for $v in $out"
    done
    printf '%s\n' "$stamps" | while read -r kind name want; do
      case "$kind" in
        # the dev lock's full hash holds only in the dev tree (marked by tools/public-export.sh); the
        # public tree carries another lock, checked through BUNDLE_LOCK_SHARED alone (#267.4)
        sha256) [ "$name" = contrib/bundle.lock ] && [ ! -f tools/public-export.sh ] && continue
                have=$(sum "$name") ;;
        value) have=$(value "$name") ;;
        *) echo "third-party-notices: unknown stamp kind $kind" >&2; exit 1 ;;
      esac
      if [ "$have" != "$want" ]; then
        stale "$name differs (stamped $want, now $have)"
      fi
    done || exit 1
    echo "third-party-notices: ok ($out matches its stamps)"
    exit 0
    ;;
  "") ;;
  *) die "usage: $0 [--check]" ;;
esac

# ---- generator ----

if command -v rustup >/dev/null 2>&1; then
  c=$(rustup which cargo 2>/dev/null) && PATH="$(dirname "$c"):$PATH"
fi
command -v cargo >/dev/null 2>&1 || die "no cargo on PATH"
command -v python3 >/dev/null 2>&1 || die "no python3 on PATH"
if [ -n "${CARGO_ABOUT:-}" ]; then about=$CARGO_ABOUT
elif command -v cargo-about >/dev/null 2>&1; then about=$(command -v cargo-about)
elif [ -x "$HOME/.cargo/bin/cargo-about" ]; then about=$HOME/.cargo/bin/cargo-about
else about=""; fi
[ -n "$about" ] && [ -x "$about" ] ||
  die "cargo-about $about_version not found: cargo install --locked --features cli cargo-about@$about_version (then CARGO_ABOUT=<path> if it is not on PATH or ~/.cargo/bin)"
case "$("$about" --version)" in
  *" $about_version") ;;
  *) die "$about is $("$about" --version), want cargo-about $about_version" ;;
esac

T=$(mktemp -d "${TMPDIR:-/tmp}/third-party-notices.XXXXXX")
trap 'rm -rf "$T"' EXIT

bins=$(value PSEUDOBSD_BINS)
[ -n "$bins" ] || die "no PSEUDOBSD_BINS in tools/pseudobsd-files-lib.sh"

heading() { # <title> -- a section heading
  echo "$1"
  echo "$1" | sed 's/./=/g'
  echo
}
lic_files() { # <git dir> <commit> -- the license file names at the top of that tree
  git -C "$1" ls-tree --name-only "$2" | grep -E '^(LICEN[CS]E|COPYING|NOTICE)' || true
}
toml_field() { # <field> -- its value in the [package] table of the Cargo.toml on stdin
  sed -n '/^\[package\]/,/^\[/p' | sed -n "s/^$1[[:space:]]*=[[:space:]]*\"\\(.*\\)\".*/\\1/p" | head -n 1
}

# ---- the core workspace's crates ----

# The shipped crate set: cargo tree resolves features as the build does, on the PS5 target.
cargo tree --frozen --workspace --features init/bundle -e normal --no-dedupe \
  --target "$ps5_target" --prefix depth --format '{p}' >"$T/tree.txt"
cargo metadata --frozen --no-deps --format-version 1 >"$T/meta.json"
# The license texts: cargo-about, no `targets` key (it cannot evaluate the PS5 target).
"$about" generate --workspace --all-features --frozen --format json \
  -c tools/third-party-notices/about.toml -o "$T/about.json"
python3 -I tools/third-party-notices/render.py "$T/tree.txt" "$T/meta.json" "$T/about.json" "$root" "$bins" \
  --platform-out "$T/platform.txt" >"$T/crates.txt"
[ -s "$T/platform.txt" ] || die "render.py found no platform runtime crate under vendor/"

# Workspace manifests, as repo-relative paths; the members' names.
python3 -I -c '
import json, os, sys
root = sys.argv[1]
m = json.load(open(sys.argv[2]))
for p in sorted(m["packages"], key=lambda p: p["manifest_path"]):
    rel = os.path.relpath(p["manifest_path"], root)
    if not rel.startswith("vendor/"):
        print(rel)
' "$root" "$T/meta.json" >"$T/manifests.txt"
members=$(python3 -I -c '
import json, sys
print(",".join(sorted(p["name"] for p in json.load(open(sys.argv[1]))["packages"])))
' "$T/meta.json")

# ---- the platform runtime (#267.3): name, URL and pin from the Makefile ----

p_repo=$(value PS5_RUST_REPO)
p_rev=$(value PS5_RUST_REV)
p_dir=$(value PS5_RUST_DIR)
p_name=$(basename "$p_repo" .git)
p_full=$(git -C "$p_dir" rev-parse --verify "$p_rev^{commit}" 2>/dev/null) ||
  die "$p_dir has no commit $p_rev (run make vendor)"
git -C "$p_dir" show "$p_rev:LICENSE" >"$T/platform-license" ||
  die "$p_dir has no LICENSE at $p_rev"

# ---- the Rust standard library (#267.3): the pinned toolchain's own notices ----

channel=$(sed -n 's/^channel[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' rust-toolchain.toml | head -n 1)
sysroot=$(rustc --print sysroot) || die "rustc --print sysroot failed"
case "$sysroot" in
  *"/$channel-"*) ;;
  *) die "rustc's sysroot $sysroot is not the pinned toolchain $channel" ;;
esac
python3 -I tools/third-party-notices/render-std.py "$sysroot/share/doc/rust/COPYRIGHT-library.html" \
  "$channel" "$sysroot/lib/rustlib/src/rust/library/Cargo.lock" \
  "${CARGO_HOME:-$HOME/.cargo}/registry/src" >"$T/std.txt"

# ---- the C programs (#267.3): zsshd at its pin, read from its checkout as the build does ----

zc=$(value ZSSHD_COMMIT)
zdir=${ZSSHD_DIR:-$HOME/code/zsshd}   # contrib/zsshd-cmds/Makefile's ZSSHD_DIR default
git -C "$zdir" cat-file -e "$zc^{commit}" 2>/dev/null ||
  die "no zsshd checkout with commit $zc at $zdir (set ZSSHD_DIR, as for make zsshd-cmds)"
mbed=$(mk contrib/zsshd-cmds/Makefile MBED | sed 's|^\$(Z)/||')
ssh_inc=$(mk contrib/zsshd-cmds/Makefile LIBSSH_INC | sed 's|^\$(Z)/||')
ssh_dir=${ssh_inc%/include}
mbed_rev=$(git -C "$zdir" ls-tree "$zc" "$mbed" | awk '$2 == "commit" { print $3 }')
[ -n "$mbed_rev" ] || die "zsshd $zc has no submodule at $mbed"
git -C "$zdir/$mbed" show "$mbed_rev:LICENSE" >"$T/mbedtls-license" ||
  die "$zdir/$mbed has no LICENSE at $mbed_rev (git -C $zdir submodule update --init $mbed)"
git -C "$zdir" show "$zc:LICENSE.zftpd" >"$T/zsshd-license" || die "zsshd $zc has no LICENSE.zftpd"
git -C "$zdir" show "$zc:$ssh_dir/COPYING" >"$T/libssh-license" || die "zsshd $zc has no $ssh_dir/COPYING"

# ---- the bundled packages (#267.3): one per `repo` line of contrib/bundle.lock ----
# Each is read from tools/fetch-bundle.sh's clone (`make fetch-bundle`), which must be at the
# locked commit; its crates are computed the same way as the core's, on its own PS5 build.

bsrc=${BUNDLE_SRC:-${XDG_CACHE_HOME:-$HOME/.cache}/pseudobsd-bundle-src}
awk '$1 == "repo" { print $2, $4 }' contrib/bundle.lock >"$T/repos.txt"
[ -s "$T/repos.txt" ] || die "no repo lines in contrib/bundle.lock"
while read -r name commit; do
  d=$bsrc/$name
  [ -d "$d" ] && d=$(cd "$d" && pwd -P) || die "no clone of $name at $bsrc/$name (run make fetch-bundle, or set BUNDLE_SRC)"
  [ "$(git -C "$d" rev-parse HEAD)" = "$commit" ] ||
    die "$d is not at $name's locked commit $commit (run make fetch-bundle)"
  # The whole tree at the commit (a submodule's work-tree changes aside: fetch-bundle's setup
  # links vendor/ into it), and the psshd submodule at the commit's pin.
  git -C "$d" diff --quiet --ignore-submodules=dirty "$commit" </dev/null ||
    die "$d differs from $name's locked commit $commit (git -C $d status)"
  git -C "$d" ls-tree "$commit" psshd | awk '$2 == "commit" { print $3 }' >"$T/core-$name.txt"
  [ -s "$T/core-$name.txt" ] || die "$name: no psshd submodule at $commit"
  [ "$(git -C "$d/psshd" rev-parse HEAD)" = "$(cat "$T/core-$name.txt")" ] ||
    die "$d/psshd is not at the commit $name pins (run make fetch-bundle)"
  git -C "$d" show "$commit:Cargo.toml" >"$T/pkg-$name.toml"
  pbin=$(mk "$d/Makefile" PKG_BIN)
  [ -n "$pbin" ] || die "$name: no PKG_BIN in its Makefile"
  pdir=$d/psshd/$(mk "$d/psshd/Makefile" PS5_RUST_DIR)
  spec=$pdir/targets/x86_64-sie-ps5-std.json   # tools/package-kit/package.mk PKG_TARGET_SPEC
  [ -f "$spec" ] || die "$name: no target spec $spec (run make fetch-bundle)"
  ( cd "$d" &&
    cargo tree --frozen -e normal --no-dedupe --target "$spec" \
      --config "$d/psshd/tools/package-kit/cargo-config.toml" \
      --prefix depth --format '{p}' >"$T/tree-$name.txt" &&
    cargo metadata --frozen --no-deps --format-version 1 >"$T/meta-$name.json" &&
    "$about" generate --all-features --frozen --format json \
      -c "$root/tools/third-party-notices/about.toml" -o "$T/about-$name.json" ) </dev/null ||
    die "$name: cargo tree, cargo metadata or cargo-about failed in $d"
  python3 -I tools/third-party-notices/render.py "$T/tree-$name.txt" "$T/meta-$name.json" \
    "$T/about-$name.json" "$d" "$pbin" --package "$name" --platform "$pdir" \
    --own "$d/psshd" "$members" </dev/null >"$T/crates-$name.txt"
  lic_files "$d" "$commit" >"$T/licfiles-$name.txt"
  [ -s "$T/licfiles-$name.txt" ] || die "$name: no LICENSE, COPYING or NOTICE file at $commit"
done <"$T/repos.txt"

emit_stamps() {
  for f in $FILES $(grep -v -x Cargo.toml "$T/manifests.txt"); do
    echo "# stamp sha256 $f $(sum "$f")"
  done
  for v in $VALUES; do
    echo "# stamp value $v $(value "$v")"
  done
}

# The sections, in output order; each prints its heading and text.
sec_psshd() {
  cat <<'TXT'
psshd
=====

PseudoBSD's own code (psshd, init, sh, coreutils, sysutils, pty-accept and the build glue) is
licensed GPL-3.0-or-later; see the LICENSE file at the top of the source tree. The third-party
code below keeps the licenses stated with it.

TXT
}

sec_platform() {
  heading "$p_name (platform runtime)"
  echo "Source: $p_repo at commit $p_full."
  echo "License: GPL-3.0-or-later. Linked into every Rust program, as these crates:"
  sed 's/^/  /' "$T/platform.txt"
  echo
  if [ "$(sum "$T/platform-license")" = "$(sum LICENSE)" ]; then
    echo "Its LICENSE file is the GNU General Public License version 3, the same text as the LICENSE"
    echo "file at the top of this source tree."
  else
    echo "Its LICENSE file:"
    echo
    cat "$T/platform-license"
  fi
  echo
}

sec_sdk() {
  heading "PS5 payload SDK"
  sdk_url=$(wf PS5_PAYLOAD_SDK_URL)
  cat <<TXT
Every program is linked with parts of the PS5 payload SDK $(value PS5_PAYLOAD_SDK_VERSION)
($sdk_url, sha256 $(value PS5_SDK_SHA256);
source https://github.com/ps5-payload-dev/sdk at tag $(value PS5_PAYLOAD_SDK_VERSION)). The SDK zip ships no license
file (the source repository's LICENSE is the GNU GPL version 3); the parts and their licenses
below are from the files' own headers and the upstream sources (crt/, libc/*.c).

GPL-3.0-or-later SDK parts (copyright John Tornblom and, where linked below, the others named
there; the GNU GPL version 3 text is the LICENSE file at the top of this source tree):
  target/include/ps5/iommu.h, kernel.h, klog.h, mdbg.h, nid.h, payload.h
  target/include/dev/lmc/if_lmc.h
  target/lib/prx.script
  target/lib/crt1.o and the other start-up objects crti.o, crtn.o, crtbegin*.o, crtend*.o
  target/lib/libc.a members such as dlfcn.o, mman.o, netdb.o, syscalls.o (upstream libc/dlfcn.c,
    libc/mman.c, libc/netdb.c, libc/syscalls.c); the linked ones are listed below

Permissive:
  The other C library headers under target/include: Apache-2.0 (most files; the Apache License
    2.0 text is in the psshd workspace crates section below), BSD-2-Clause and MIT, each with
    the notice in the file's own header.
  The libc.a members from BSD, OpenBSD and musl sources; the linked ones, with their notices,
    are listed below.

TXT
  grep -v '^#' tools/third-party-notices/sdk-linked.txt
  echo
}

sec_std() {
  cat "$T/std.txt"
}

sec_c() {
  heading "net (C program, contrib/net)"
  cat <<TXT
Built from contrib/net: PseudoBSD's own glue (net_main.c and shim/libssh, MIT by their SPDX
lines; the shim replaces the libssh calls scp.c makes, so no libssh is linked) and zsshd's
ifconfig, nc, ping, sntp and scp sources under contrib/net/zsshd, copied byte for byte from zsshd
commit $(value ZSSHD_README_COMMIT) (contrib/net/zsshd/README). zsshd is MIT; its license
(contrib/net/zsshd/LICENSE.zftpd):

TXT
  cat contrib/net/zsshd/LICENSE.zftpd
  echo
  heading "zsshd-cmds (C program, contrib/zsshd-cmds)"
  cat <<TXT
Built from zsshd's sources at commit $zc (contrib/zsshd-cmds/Makefile ZSSHD_COMMIT) and
PseudoBSD's main.c (MIT by its SPDX line).

zsshd, MIT: its LICENSE.zftpd at that commit$(
  if [ "$(sum "$T/zsshd-license")" = "$(sum contrib/net/zsshd/LICENSE.zftpd)" ]; then
    echo " is the same text as in the net section above."
  else
    echo ":"; echo; cat "$T/zsshd-license"
  fi)

Mbed TLS (zsshd's $mbed at commit $mbed_rev): sha256.c, md5.c and platform_util.c are compiled
in. Mbed TLS is Apache-2.0 OR GPL-2.0-or-later; this program takes it under Apache-2.0. Its
LICENSE file:

TXT
  cat "$T/mbedtls-license"
  echo
  cat <<TXT
libssh 0.12.2 (zsshd's $ssh_dir): its headers only are compiled against (version macros and
declarations); no libssh code is linked (the few ssh_* functions are stubbed in main.c). libssh
is LGPL-2.1; its COPYING file:

TXT
  cat "$T/libssh-license"
  echo
}

sec_packages() {
  while read -r name commit; do
    heading "$name (bundled package)"
    pk=$(toml_field name <"$T/pkg-$name.toml")
    pv=$(toml_field version <"$T/pkg-$name.toml")
    pl=$(toml_field license <"$T/pkg-$name.toml")
    echo "Package $pk $pv, license $pl, built from its repository at the commit contrib/bundle.lock"
    echo "pins, against the PseudoBSD runtime of its psshd submodule (core commit $(cat "$T/core-$name.txt"))."
    echo
    while read -r f; do
      echo "Its $f file:"
      echo
      git -C "$bsrc/$name" show "$commit:$f"
      echo
    done <"$T/licfiles-$name.txt"
    cat "$T/crates-$name.txt"
    echo
  done <"$T/repos.txt"
}

emit_file() {
  cat <<'TXT'
THIRD-PARTY NOTICES
===================

Licenses of the third-party software in the PseudoBSD release ELFs. Generated by
tools/third-party-notices.sh; do not edit by hand. The `# stamp` lines record the inputs this file
was made from; `tools/third-party-notices.sh --check` fails when any of them has changed.

TXT
  emit_stamps
  echo
  sec_psshd
  sec_platform
  sec_sdk
  sec_std
  cat "$T/crates.txt"
  echo
  sec_c
  sec_packages
}

emit_file >"$T/notices"
mkdir -p "$(dirname "$out")"
mv "$T/notices" "$out"
echo "third-party-notices: wrote $out ($(wc -l <"$out" | tr -d ' ') lines)"
