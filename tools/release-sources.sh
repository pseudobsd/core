#!/bin/sh
# tools/release-sources.sh -- print the SOURCE-COMMITS file a release ships (#267.5): the commits
# and pins a build of the release's ELFs comes from. Read-only; offline.
#
#   core      <full commit sha of this checkout's HEAD>
#   platform  <repo url> <full commit sha>       (PS5_RUST_REPO / PS5_RUST_REV in Makefile; the pin
#                                                 resolved in the vendored checkout PS5_RUST_DIR)
#   bundle    <name> <git url> <full commit sha> (each `repo` line of contrib/bundle.lock)
#   sdk       <version> <zip sha256>             (PS5_PAYLOAD_SDK_VERSION / PS5_SDK_SHA256 in
#                                                 .gitea/workflows/release.yml)
#
# Exit 1 on a dirty tree (a commit that does not name the tree is no source record) or on any
# missing value. Run from the tree that made the build (path-release step 6).
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

die() { echo "release-sources: $*" >&2; exit 1; }

[ -z "$(git status --porcelain)" ] || die "dirty tree: commit or stash first"
core=$(git rev-parse HEAD)

mk() { # <variable> -- value of `VAR ?= value` / `VAR := value` in Makefile
  sed -n "s/^$1[[:space:]]*[?:]*=[[:space:]]*\\([^[:space:]#]*\\).*/\\1/p" Makefile | head -n 1
}
wf() { # <variable> -- value of `  VAR: value` in release.yml
  sed -n "s/^[[:space:]]*$1:[[:space:]]*\\([^[:space:]#]*\\).*/\\1/p" .gitea/workflows/release.yml | head -n 1
}

repo=$(mk PS5_RUST_REPO); rev=$(mk PS5_RUST_REV); pdir=$(mk PS5_RUST_DIR)
sdkv=$(wf PS5_PAYLOAD_SDK_VERSION); sdksha=$(wf PS5_SDK_SHA256)
[ -n "$repo" ] && [ -n "$rev" ] || die "no platform repo/pin in Makefile"
[ -n "$pdir" ] || die "no PS5_RUST_DIR in Makefile"
pfull=$(git -C "$pdir" rev-parse --verify "$rev^{commit}" 2>/dev/null) ||
  die "$pdir has no commit $rev (run make vendor)"
[ ${#pfull} = 40 ] || die "platform commit $pfull is not a full 40-hex sha"
[ -n "$sdkv" ] && [ -n "$sdksha" ] || die "no SDK version/sha256 in .gitea/workflows/release.yml"
lines=$(awk '$1 == "repo" { print "bundle " $2 " " $3 " " $4 }' contrib/bundle.lock)
[ -n "$lines" ] || die "no repo lines in contrib/bundle.lock"
printf '%s\n' "$lines" | awk '$4 !~ /^[0-9a-f]+$/ || length($4) != 40 { bad = 1 } END { exit bad }' ||
  die "a repo line in contrib/bundle.lock has no full 40-hex commit"

echo "core $core"
echo "platform $repo $pfull"
echo "$lines"
echo "sdk $sdkv $sdksha"
