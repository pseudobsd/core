#!/bin/sh
# Host test for the `ifconfig` builtin's pure formatting helpers
# (src/app/ifconfig.c): flag names, netmasks, prefix lengths, MAC text. No I/O,
# so it builds and runs on the host even though shell.c does not. Needs only a
# C compiler.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cc -Wall -Werror -I"$root/include" -o "$W/ifconfig-test" \
  "$here/ifconfig_test.c" "$root/src/app/ifconfig.c"
"$W/ifconfig-test"
