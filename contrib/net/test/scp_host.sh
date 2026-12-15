#!/bin/sh
# SPDX-License-Identifier: MIT
# #167.2: host test of the `scp` name of contrib/net (zsshd's scp.c, unchanged, over the libssh
# shim). Not zsshd's test/host/scp.sh (that one builds a libssh-based zsshd daemon and drives it over
# SSH); here the OpenSSH client in legacy mode (`scp -O`) is run with -S pointing at a wrapper that
# does what psshd's exec does: runs the remote command through `sh -c` with the built `scp` first on
# PATH. So the real client and the built program speak the classic scp protocol over a pipe.
# usage: scp_host.sh <path of the host-built net binary>
set -eu
umask 022
NET=$1
CLIENT=$(command -v scp) || { echo "scp_host: FAIL: no scp client on PATH"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/scp-host.XXXXXX")
trap 'chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"' EXIT
mkdir "$W/bin" "$W/src" "$W/dst"
cp "$NET" "$W/bin/scp"
# ssh stand-in: OpenSSH scp runs `ssh <options> -- host <remote command words>`.
cat > "$W/fakessh" <<EOS
#!/bin/sh
while [ "\$1" != "--" ]; do shift; done
shift; shift
PATH="$W/bin:\$PATH" exec sh -c "\$*"
EOS
chmod +x "$W/fakessh"
fail() { echo "scp_host: FAIL: $*" >&2; exit 1; }
cscp() { "$CLIENT" -O -q -S "$W/fakessh" "$@" > "$W/out" 2>&1; }
sha() { python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }
mtime() { python3 -c 'import os, sys; print(int(os.stat(sys.argv[1]).st_mtime))' "$1"; }
mode() { python3 -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o7777))' "$1"; }

printf 'hello scp\n' > "$W/src/small.txt"
python3 -c 'import os; open("'"$W"'/src/big.bin","wb").write(os.urandom(5*1024*1024+123))'
: > "$W/src/zero.bin"
chmod 640 "$W/src/small.txt"

# 1. sink (client uploads): a small file, a 5 MiB file, an empty file, a name with a space.
cp "$W/src/small.txt" "$W/src/a b.txt"
cscp "$W/src/small.txt" "$W/src/big.bin" "$W/src/zero.bin" "x:$W/dst/" || fail "upload: rc=$? $(cat "$W/out")"
for f in small.txt big.bin zero.bin; do
  [ "$(sha "$W/src/$f")" = "$(sha "$W/dst/$f")" ] || fail "upload: $f differs"
done
# Legacy scp hands the remote path to the remote shell unquoted, so the user quotes it, as here.
cscp "$W/src/a b.txt" "x:'$W/dst/a b.txt'" || fail "upload name with a space: $(cat "$W/out")"
[ "$(sha "$W/src/small.txt")" = "$(sha "$W/dst/a b.txt")" ] || fail "upload name with a space differs"
echo "ok: sink: three files and a file with a space in its name (quoted by the user, as legacy scp needs), sha256 equal"

# 2. source (client downloads).
mkdir "$W/back"
cscp "x:$W/src/big.bin" "$W/back/big.bin" || fail "download: $(cat "$W/out")"
[ "$(sha "$W/src/big.bin")" = "$(sha "$W/back/big.bin")" ] || fail "download: big.bin differs"
echo "ok: source: 5 MiB file, sha256 equal"

# 3. -p keeps mtime and mode, both ways.
touch -t 200109090146.40 "$W/src/small.txt"   # 1000000000 UTC-ish; compare the source's own value
want=$(mtime "$W/src/small.txt")
cscp -p "$W/src/small.txt" "x:$W/dst/p-up.txt" || fail "-p upload: $(cat "$W/out")"
[ "$(mtime "$W/dst/p-up.txt")" = "$want" ] || fail "-p upload: mtime $(mtime "$W/dst/p-up.txt"), want $want"
[ "$(mode "$W/dst/p-up.txt")" = "0o640" ] || fail "-p upload: mode $(mode "$W/dst/p-up.txt"), want 0o640"
cscp -p "x:$W/dst/p-up.txt" "$W/back/p-down.txt" || fail "-p download: $(cat "$W/out")"
[ "$(mtime "$W/back/p-down.txt")" = "$want" ] || fail "-p download: mtime differs"
echo "ok: -p: mtime and mode kept up and down"

# 4. -r: a tree with nested and empty directories and a zero-byte file, both ways.
mkdir -p "$W/src/tree/sub/deep" "$W/src/tree/empty"
printf 'top\n' > "$W/src/tree/a.txt"; : > "$W/src/tree/zero.bin"
python3 -c 'import os; open("'"$W"'/src/tree/sub/b.bin","wb").write(os.urandom(200000))'
printf 'deep\n' > "$W/src/tree/sub/deep/c.txt"
cscp -r "$W/src/tree" "x:$W/dst/" || fail "-r upload: $(cat "$W/out")"
diff -r "$W/src/tree" "$W/dst/tree" || fail "-r upload: trees differ"
cscp -r "x:$W/dst/tree" "$W/back/" || fail "-r download: $(cat "$W/out")"
diff -r "$W/src/tree" "$W/back/tree" || fail "-r download: trees differ"
echo "ok: -r: tree with nested and empty directories, both ways, diff -r clean"

# 4b. a relative path resolves against the working directory (zsshd's scp.c alone would use "/"):
# the default `scp -O f host:` target is ".", and `host:name` is a relative name.
mkdir "$W/cwd"
(cd "$W/cwd" && cscp "$W/src/small.txt" "x:rel.txt") || fail "relative file target: $(cat "$W/out")"
[ "$(sha "$W/src/small.txt")" = "$(sha "$W/cwd/rel.txt")" ] || fail "relative file target: wrong content or place"
(cd "$W/cwd" && cscp "$W/src/small.txt" "x:.") || fail "target '.': $(cat "$W/out")"
[ "$(sha "$W/src/small.txt")" = "$(sha "$W/cwd/small.txt")" ] || fail "target '.': file not in the working directory"
(cd "$W/cwd" && cscp "x:rel.txt" "$W/back/rel-down.txt") || fail "relative source: $(cat "$W/out")"
[ "$(sha "$W/src/small.txt")" = "$(sha "$W/back/rel-down.txt")" ] || fail "relative source differs"
echo "ok: relative paths (file target, '.', source) resolve against the working directory"

# 5. error records. A missing source: the client reports it and exits nonzero. A missing target dir
# for a sink: the same. Neither may leave a file behind.
rc=0; cscp "x:$W/src/nope.bin" "$W/back/nope.bin" || rc=$?
[ "$rc" != 0 ] || fail "download of a missing file: rc 0"
grep -q 'No such file or directory' "$W/out" || fail "missing file: message not relayed: $(cat "$W/out")"
[ ! -e "$W/back/nope.bin" ] || fail "missing file: a local file appeared"
rc=0; cscp "$W/src/small.txt" "x:$W/nodir/x.txt" || rc=$?
[ "$rc" != 0 ] || fail "upload into a missing directory: rc 0"
grep -q 'No such file or directory' "$W/out" || fail "missing dir: message not relayed: $(cat "$W/out")"
cscp "$W/src/small.txt" "x:$W/dst/after.txt" || fail "after the errors: $(cat "$W/out")"
echo "ok: error records (missing source, missing target directory) relayed with a nonzero client exit; next copy works"

# 6. raw protocol: a garbled control line gets an error record and exit status 1; EOF at once is clean.
rc=0; printf 'Zgarbage\n' | PATH="$W/bin:$PATH" scp -t "$W/dst" > "$W/raw" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "garbled control line: rc=$rc, want 1"
python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); sys.exit(0 if d[:1]==b"\0" and b"\1scp: protocol error" in d else 1)' "$W/raw" || fail "garbled control line: no error record"
rc=0; : | PATH="$W/bin:$PATH" scp -t "$W/dst" > "$W/raw" 2>&1 || rc=$?
[ "$rc" = 0 ] || fail "immediate EOF: rc=$rc, want 0"
# Not a server invocation: usage, rc 1, nothing run.
rc=0; PATH="$W/bin:$PATH" scp a b > "$W/raw" 2>&1 || rc=$?
[ "$rc" = 1 ] || fail "scp a b: rc=$rc, want 1"
grep -q '^scp: usage' "$W/raw" || fail "scp a b: usage line missing"
echo "ok: raw protocol: garbled line -> error record + status 1; EOF -> 0; non-server call -> usage rc 1"

echo "scp_host: PASS"
