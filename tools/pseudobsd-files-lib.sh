# SPDX-License-Identifier: GPL-3.0-or-later
#
# tools/pseudobsd-files-lib.sh -- which files make up a PseudoBSD install: the one list shared by
# the operator install (tools/pseudobsd-install.sh) and the bundle build (tools/make-bundle.sh,
# #257.8), so the two never disagree. Sourced, not run; plain sh.
#
#   PSEUDOBSD_BINS     the ELFs installed as $PREFIX/bin/<name>, from build/<name>.elf
#   pseudobsd_alias_pairs <repo root>
#                      reads the command table (contrib/etc/commands.d/<cmd>, #204.10) after
#                      tools/commands-table-check.sh passes it, and sets
#                        TABLE_NAMES  every table file's name (each goes to $PREFIX/etc/commands.d/)
#                        ALIAS_PAIRS  one "<command> <implementation>" line per command that gets an
#                                     alias file $PREFIX/bin/<command> (a command whose name is its
#                                     own ELF, sh, gets none)
#                      returns 1 with PSEUDOBSD_FILES_ERR set (and the check's output in
#                      PSEUDOBSD_FILES_OUT) on a table that fails the check or names an ELF
#                      outside PSEUDOBSD_BINS.
#   pseudobsd_alias_line <implementation>
#                      prints an alias file's exact bytes: `#!pseudobsd-multicall <impl>` and a
#                      newline (src/platform/procspawn/alias.rs `parse`), installed mode 0755.

# psshd, init, sh and the multicalls; zsshd-cmds is built by `make zsshd-cmds`, not plain `make`;
# pty-accept is the #143 emulated-PTY self-test program (tools/user-session-cmds.d/143.txt).
PSEUDOBSD_BINS="psshd init sh coreutils net sysutils zsshd-cmds pty-accept mwget"

pseudobsd_alias_line() { printf '#!pseudobsd-multicall %s\n' "$1"; }

pseudobsd_alias_pairs() {
  _pf_root=$1 TABLE_NAMES="" ALIAS_PAIRS="" PSEUDOBSD_FILES_ERR="" PSEUDOBSD_FILES_OUT=""
  _pf_dir="$_pf_root/contrib/etc/commands.d"
  # The command table is held equal to the applet lists in the source: a bad table (a name with
  # no file, an orphan file, a missing key, an implementation that is not the list's multicall, a
  # name in two lists) refuses here, before anything is written.
  if ! PSEUDOBSD_FILES_OUT=$("$_pf_root/tools/commands-table-check.sh" --root "$_pf_root" 2>&1); then
    PSEUDOBSD_FILES_ERR="the command table fails tools/commands-table-check.sh: fix contrib/etc/commands.d or the applet list"
    return 1
  fi
  for _pf_f in "$_pf_dir"/*; do
    [ -f "$_pf_f" ] || continue
    _pf_n=${_pf_f##*/}
    # The first `implementation=` line of the table file, read without forks (#253).
    _pf_impl=""
    while IFS= read -r _pf_l || [ -n "$_pf_l" ]; do
      case "$_pf_l" in implementation=*) _pf_impl=${_pf_l#implementation=}; break ;; esac
    done <"$_pf_f"
    TABLE_NAMES="$TABLE_NAMES $_pf_n"
    case " $PSEUDOBSD_BINS " in *" $_pf_n "*)
      if [ "$_pf_impl" != "$_pf_n" ]; then
        PSEUDOBSD_FILES_ERR="contrib/etc/commands.d/$_pf_n: $_pf_n is an ELF of this install but implementation=$_pf_impl (an alias file would replace the ELF)"
        return 1
      fi
      continue ;;
    esac
    case " $PSEUDOBSD_BINS " in *" $_pf_impl "*) [ -n "$_pf_impl" ] ;; *) false ;; esac || {
      PSEUDOBSD_FILES_ERR="contrib/etc/commands.d/$_pf_n: implementation=$_pf_impl is not one of the ELFs this install puts in bin ($PSEUDOBSD_BINS)"
      return 1
    }
    ALIAS_PAIRS="$ALIAS_PAIRS$_pf_n $_pf_impl
"
  done
  return 0
}
