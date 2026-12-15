#!/bin/sh
# Host test for the `nc` builtin's argument parser (src/app/nc.c).
# nc_parse() is pure (no I/O, no PS5 calls), so it builds and runs on the
# host even though shell.c does not. Needs only a C compiler.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cc -Wall -Werror -I"$root/include" -o "$W/nc-test" \
  "$here/nc_test.c" "$root/src/app/nc.c"
"$W/nc-test"
