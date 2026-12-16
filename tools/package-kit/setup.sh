#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# tools/package-kit/setup.sh <package-root> -- prepare a package repo checkout
# (a fresh clone or a `git worktree add`) for package.mk (psshd #108.4).
#
# A package's tools/lane-setup.sh calls it after initializing the psshd
# submodule itself (this script lives in that submodule, so it cannot run
# before it):
#
#   git -C "$root" submodule update --init psshd
#   exec "$root/psshd/tools/package-kit/setup.sh" "$root"
#
# tools/console-run.sh --elf runs the package's tools/lane-setup.sh in its
# verify worktree before `make build/<bin>.elf`, so this is also what makes
# that rebuild work.
#
# What it does, idempotently:
#   1. `git submodule update --init` for the submodule at $PSSHD (default
#      psshd), so a checkout whose submodule moved is brought to the pin.
#   2. Links psshd's vendor/ (the PS5 runtime clone, gitignored in psshd) from a
#      checkout that already has it at the submodule's PS5_RUST_REV, so a new
#      worktree does not clone the PS5 runtime again. Sources, first match wins:
#      $PSSHD_VENDOR (a vendor/ dir), then the package's main checkout's
#      $PSSHD/vendor when this is a linked worktree. Never links a vendor/ at
#      another rev (`make -C psshd vendor` would check out a different commit
#      inside the shared copy). With no source it runs `make -C psshd vendor`,
#      which clones the PS5 runtime (network, once): a host build needs it too. A dangling
#      vendor/ symlink is removed first.
set -eu

root=$(cd "${1:-.}" && pwd)
sub=${PSSHD:-psshd}

git -C "$root" submodule update --init "$sub"
psshd=$root/$sub
[ -f "$psshd/Makefile" ] || { echo "package-kit setup: $psshd/Makefile missing after submodule init" >&2; exit 1; }

rev=$(sed -n 's/^PS5_RUST_REV *?= *//p' "$psshd/Makefile")
[ -n "$rev" ] || { echo "package-kit setup: no PS5_RUST_REV in $psshd/Makefile" >&2; exit 1; }

# A symlink whose target is gone (a deleted worktree's vendor/) is not a vendor/: drop it so
# the link-or-clone below runs (#153: a verify worktree kept one and `make vendor` failed on it).
if [ -L "$psshd/vendor" ] && [ ! -e "$psshd/vendor" ]; then
  echo "package-kit setup: dropping dangling $sub/vendor -> $(readlink "$psshd/vendor")"
  rm -f "$psshd/vendor"
fi

if [ -e "$psshd/vendor" ]; then
  echo "package-kit setup: $sub/vendor already present"
  exit 0
fi

cand=
if [ -n "${PSSHD_VENDOR:-}" ]; then
  cand=$PSSHD_VENDOR
else
  common=$(git -C "$root" rev-parse --path-format=absolute --git-common-dir)
  main=$(cd "$common/.." && pwd)
  [ "$main" != "$root" ] && cand=$main/$sub/vendor
fi

if [ -n "$cand" ] && [ -f "$cand/ps5-rust/.rev-$rev" ]; then
  cand=$(cd "$cand" && pwd)
  ln -s "$cand" "$psshd/vendor"
  echo "package-kit setup: linked $sub/vendor -> $cand (PS5 runtime $rev)"
else
  # Clone it now, not at the first PS5 make: cargo reads every path
  # dependency's manifest for every target, so even a plain host build of the
  # package fails without the PS5 runtime in psshd/vendor/ (the vendor recipe itself
  # needs no SDK; psshd's Makefile only insists the variable is set).
  echo "package-kit setup: no vendor/ at PS5 runtime $rev to link; cloning it"
  make -C "$psshd" vendor PS5_PAYLOAD_SDK="${PS5_PAYLOAD_SDK:-unused-by-vendor}"
fi
