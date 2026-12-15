#!/usr/bin/env bash
# tools/commands-table-check.sh [--root DIR] -- the in-repo command table has one file per command
# (#204.6; docs/adding-commands.md "Command names and implementations" (b), (e), (f)).
#
# The table is contrib/etc/commands.d/<cmd>, one key=value file per command. The commands are every
# applet of coreutils, sysutils, zsshd-cmds and net, plus `sh` and `wget` (the one ELF mwget; not
# psshd or init: daemons). The
# applet names are read from the source the way tools/pseudobsd-install.sh applet_names reads them:
#   coreutils   contrib/coreutils/src/applets.rs   APPLETS
#   sysutils    contrib/sysutils/src/applets.rs    APPLETS
#   zsshd-cmds  contrib/zsshd-cmds/main.c          APPLETS[]
#   net         contrib/net/net_main.c             NET_CMDS[] ({"name", cmd_name},)
#
# Fails (exit 1, one line per problem) when:
#   - an applet name has no table file
#   - a table file names a command no list has (orphan)
#   - a required key is missing or empty (command implementation version upstream license coverage gaps)
#   - command= differs from the file name
#   - two files claim one name (command= equal), or two lists name one command
#   - implementation differs from the multicall that lists the command (sh -> sh)
# Exit: 0 clean, 1 problems, 2 usage / unreadable source.
#
# --root DIR  check that tree instead of the repo this script lives in (the host test uses scratch trees).
set -u

root=$(cd "$(dirname "$0")/.." && pwd)
die() { echo "commands-table-check: $*" >&2; exit 2; }
if [ "${1:-}" = "--root" ]; then
  [ $# -ge 2 ] || die "--root needs a directory"
  root=$(cd "$2" 2>/dev/null && pwd) || die "no such directory: $2"
  shift 2
fi
[ $# -eq 0 ] || die "usage: tools/commands-table-check.sh [--root DIR]"
table="$root/contrib/etc/commands.d"
[ -d "$table" ] || { echo "commands-table-check: no table folder ${table#"$root"/}"; exit 1; }

# names <file> <start-regex> <end-regex> <sed-expr>: the names between the two regexes. Refuses (exit
# 2) a quoted line the expression does not parse, like the installer: a parser that silently drops
# a name would let a command go without a table file.
names() {
  local block out
  [ -f "$1" ] || die "missing source ${1#"$root"/}"
  block=$(sed -n "/$2/,/$3/p" "$1")
  out=$(printf '%s\n' "$block" | sed -n "$4")
  [ -n "$out" ] || die "no names read from ${1#"$root"/}"
  [ "$(printf '%s\n' "$block" | grep -c '"')" = "$(printf '%s\n' "$out" | grep -c .)" ] \
    || die "${1#"$root"/} has quoted lines that do not parse as [a-z0-9_-]: fix the parser"
  printf '%s\n' "$out"
}
rs='s/^ *"\([a-z0-9_-]*\)",$/\1/p'
# <multicall> <name> pairs, one per line. Each list is read on its own so a refused source exits 2
# (a die inside a pipeline's subshell would only end that subshell).
co=$(names "$root/contrib/coreutils/src/applets.rs" '^pub const APPLETS' '^];' "$rs") || exit $?
su=$(names "$root/contrib/sysutils/src/applets.rs" '^pub const APPLETS' '^];' "$rs") || exit $?
zc=$(names "$root/contrib/zsshd-cmds/main.c" '^static const char \*const APPLETS\[\]' '^};' "$rs") || exit $?
nt=$(names "$root/contrib/net/net_main.c" '^static const struct net_cmd NET_CMDS' '^};' \
  's/^ *{"\([a-z0-9_-]*\)", *cmd_[a-z0-9_]*},$/\1/p') || exit $?
pairs=$(
  printf '%s\n' "$co" | sed 's/^/coreutils /'
  printf '%s\n' "$su" | sed 's/^/sysutils /'
  printf '%s\n' "$zc" | sed 's/^/zsshd-cmds /'
  printf '%s\n' "$nt" | sed 's/^/net /'
  echo "sh sh"
  echo "mwget wget"   # contrib/wget: one ELF (mwget) behind the command wget (#202)
)

bad=0
problem() { echo "commands-table-check: $*"; bad=1; }

# Two lists naming one command.
dup=$(printf '%s\n' "$pairs" | awk '{print $2}' | sort | uniq -d | tr '\n' ' ')
[ -z "$dup" ] || problem "a command name is in two lists: $dup"

# Every name has a file, and its implementation is the list's multicall.
while read -r mc n; do
  [ -n "$n" ] || continue
  f="$table/$n"
  [ -f "$f" ] || { problem "no table file for $n ($mc): contrib/etc/commands.d/$n"; continue; }
done <<EOF
$pairs
EOF

# Every file: a listed command, the required keys, command= equal to the name, one claimant per name.
claims=""
for f in "$table"/*; do
  [ -e "$f" ] || continue
  n=${f##*/}
  rel=contrib/etc/commands.d/$n
  [ -f "$f" ] || { problem "$rel is not a file"; continue; }
  mc=$(printf '%s\n' "$pairs" | awk -v n="$n" '$2 == n { print $1; exit }')
  [ -n "$mc" ] || problem "$rel names a command no applet list has (orphan file)"
  command="" implementation="" version="" upstream="" license="" coverage="" gaps=""
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case $k in
      command) command=$v ;; implementation) implementation=$v ;; version) version=$v ;;
      upstream) upstream=$v ;; license) license=$v ;; coverage) coverage=$v ;; gaps) gaps=$v ;;
    esac
  done <"$f"
  for k in command implementation version upstream license coverage gaps; do
    [ -n "${!k}" ] || problem "$rel: required key '$k' is missing or empty"
  done
  [ -z "$command" ] || [ "$command" = "$n" ] || problem "$rel: command=$command differs from the file name"
  if [ -n "$mc" ] && [ -n "$implementation" ] && [ "$implementation" != "$mc" ]; then
    problem "$rel: implementation=$implementation but $n is listed by $mc"
  fi
  claims="$claims${command:-$n}
"
done
dupc=$(printf '%s' "$claims" | grep . | sort | uniq -d | tr '\n' ' ')
[ -z "$dupc" ] || problem "two files claim one command name: $dupc"

if [ "$bad" = 0 ]; then
  echo "COMMANDS-TABLE-CHECK: ok ($(printf '%s\n' "$pairs" | grep -c .) commands, $(ls "$table" | grep -c .) files)"
  exit 0
fi
exit 1
