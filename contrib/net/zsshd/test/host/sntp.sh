#!/bin/sh
# Host test for the pure SNTP helpers (src/app/sntp.c): argument parser,
# request builder, reply validator and RFC 4330 offset/delay math. No I/O and
# no PS5 calls, so it builds and runs on the host. Needs only a C compiler.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cc -Wall -Werror -I"$root/include" -o "$W/sntp-test" \
  "$here/sntp_test.c" "$root/src/app/sntp.c"
"$W/sntp-test"
