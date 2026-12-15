#!/bin/sh
# SPDX-License-Identifier: MIT
# #167.7 (follow-up of 167.2): host test of the libssh shim's I/O timeout path under the `scp` name
# of contrib/net, with a STALLED peer. zsshd's scp.c sets the channel timeout to SCP_IO_TIMEOUT_S
# (60 s) for a transfer; that macro is `#ifndef`-guarded, so this test builds the same sources
# with -DSCP_IO_TIMEOUT_S=2L (scp.c unchanged, no glue change) and proves scp gives up on a peer
# that stops talking or stops reading: nonzero status, within a bound, no hang.
#   1. read stall (sink): `scp -t dir` whose stdin is a pipe nobody writes to (held open).
#   2. write stall (source): `scp -f bigfile` fed the two acks it needs, then silent, with its
#      stdout a pipe nobody reads (held open) and the file far larger than the pipe buffer.
# usage: scp_timeout.sh <path of the host-built net binary compiled with -DSCP_IO_TIMEOUT_S=2L>
set -eu
NET=$1
W=$(mktemp -d "${TMPDIR:-/tmp}/scp-timeout.XXXXXX")
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT
mkdir "$W/bin" "$W/dst"
cp "$NET" "$W/bin/scp"
fail() { echo "scp_timeout: FAIL: $*" >&2; exit 1; }
now() { python3 -c 'import time; print(time.time())'; }
# run_stalled <name> <command...>: (stdin, stdout, stderr come from $IN, $OUT, $ERR: a background job
# in a non-interactive sh gets stdin from /dev/null unless the redirect is on the async command itself)
# starts the command in the background, waits up to 20 s for it to
# exit by itself (it must: the timeout is 2 s), sets RC and ELAPSED. A command still alive after
# 20 s is killed (our own pid) and the test fails.
run_stalled() {
  name=$1; shift
  t0=$(now)
  "$@" <"$IN" >"$OUT" 2>"$ERR" &
  pid=$!; pids="$pids $pid"
  i=0
  while kill -0 "$pid" 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -le 200 ] || { kill "$pid" 2>/dev/null || true; fail "$name: still running after 20 s (hang)"; }
    sleep 0.1
  done
  RC=0; wait "$pid" || RC=$?
  ELAPSED=$(python3 -c 'import sys; print("%.1f" % (float(sys.argv[2]) - float(sys.argv[1])))' "$t0" "$(now)")
}

# 1. read stall: the sink waits for a control line that never comes. fd 3 holds the fifo's write
# side open, so scp sees an idle pipe, not EOF.
mkfifo "$W/in"
exec 3<>"$W/in"
IN=$W/in OUT=$W/sink.out ERR=$W/sink.err PATH="$W/bin:$PATH" run_stalled sink scp -t "$W/dst"
exec 3>&-
[ "$RC" != 0 ] || fail "sink with a silent client: rc 0 after ${ELAPSED}s"
python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) >= 1.5 else 1)' "$ELAPSED" || fail "sink: gave up after ${ELAPSED}s, before the 2 s timeout"
python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) < 10 else 1)' "$ELAPSED" || fail "sink: took ${ELAPSED}s, want about 2"
echo "ok: read stall: scp -t gave up after ${ELAPSED}s with rc=$RC (timeout 2 s)"

# 2. write stall: 4 MiB source file, stdout a fifo that is never read.
python3 -c 'open("'"$W"'/big.bin","wb").write(b"x" * (4 * 1024 * 1024))'
mkfifo "$W/out" "$W/cin"
exec 3<>"$W/out"      # holds the read side open and never reads: the pipe fills
exec 4<>"$W/cin"      # silent stdin after the two acks below
printf '\0\0' >&4
IN=$W/cin OUT=$W/out ERR=$W/source.err PATH="$W/bin:$PATH" run_stalled source scp -f "$W/big.bin"
exec 3>&- 4>&-
[ "$RC" != 0 ] || fail "source with a full pipe: rc 0 after ${ELAPSED}s"
python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) >= 1.5 else 1)' "$ELAPSED" || fail "source: gave up after ${ELAPSED}s, before the 2 s timeout"
python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) < 10 else 1)' "$ELAPSED" || fail "source: took ${ELAPSED}s, want about 2"
echo "ok: write stall: scp -f gave up after ${ELAPSED}s with rc=$RC (timeout 2 s, full pipe)"

echo "scp_timeout: PASS"
