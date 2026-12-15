#!/bin/sh
# Host test for the `ping` builtin's pure parts (src/app/ping.c): argument
# parsing, ICMP echo build, checksum, reply matching, rtt statistics. No
# sockets (a raw ICMP socket needs root on the host), so it builds and runs
# anywhere. Needs only a C compiler.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
cc -Wall -Werror -I"$root/include" -o "$W/ping-test" \
  "$here/ping_test.c" "$root/src/app/ping.c"
"$W/ping-test"
