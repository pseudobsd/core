#!/bin/sh
# tools/check-sdk-stubs.sh ELF -- fail if an ELF links the v0.45 SDK's raw
# syscall stubs for wait6 (0x214), procctl (0x220) or ppoll (0x221), or
# imports one of the SDK libc's DIR functions that ps5-std-rt does not replace
# (rewinddir, seekdir, telldir, readdir_r, fdclosedir).
#
# DIR imports (ITEM-170): ps5-std-rt defines fdopendir/opendir/readdir/
# closedir/dirfd on its own `Dir` struct (it widens the console's FreeBSD 11
# dirents). A DIR function it does not define still resolves to the SDK libc,
# which then works on a struct it does not own: nix's `Dir::iter()` drop called
# the SDK's rewinddir and `rm -rf` SIGSEGV'd in `_seekdir`
# (docs/records/dir-rewind-170.md). Read from the dynamic symbol table
# (`nm -D --undefined-only`), which a stripped ELF keeps.
#
# Background: docs/mini-syscore-syscalls.md "SCE numbering vs the SDK header"
# shows the SDK's libc.a implements these three as plain `movq $N,%rax; ...;
# syscall` stubs with FreeBSD 11 numbers, but PSDevWiki says those numbers are
# `regmgr_call`, `evf_set` and `evf_clear` on the PS5. ITEM-091 settles which
# is right. Until then, this build gate stops a dependency's path (e.g.
# nix::poll::ppoll, a tokio path) from quietly reaching one of those three
# numbers through the SDK's own stubs. psshd's own code calls none of them.
#
# Usage:
#   tools/check-sdk-stubs.sh build/psshd.elf
#
# Environment:
#   LLVM_OBJDUMP        full path to llvm-objdump (overrides the default search)
#   LLVM_NM             full path to llvm-nm (overrides the default search)
#   PS5_PAYLOAD_SDK     if set, prefers $PS5_PAYLOAD_SDK/bin/prospero-objdump
#
# Exit status:
#   0  no stub and no banned DIR import found
#   1  stub or banned DIR import found, or the ELF is missing / empty / not
#      disassemblable / nm fails on it
#   2  bad usage
set -eu

usage() {
    echo "usage: $0 <elf>" >&2
    exit 2
}

[ $# -eq 1 ] || usage
elf=$1

if [ ! -e "$elf" ]; then
    echo "check-sdk-stubs: $elf: does not exist" >&2
    exit 1
fi
if [ ! -f "$elf" ]; then
    echo "check-sdk-stubs: $elf: not a regular file" >&2
    exit 1
fi
if [ ! -s "$elf" ]; then
    echo "check-sdk-stubs: $elf: empty" >&2
    exit 1
fi

OBJDUMP=${LLVM_OBJDUMP:-}
if [ -z "$OBJDUMP" ]; then
    if [ -n "${PS5_PAYLOAD_SDK:-}" ] && [ -x "$PS5_PAYLOAD_SDK/bin/prospero-objdump" ]; then
        OBJDUMP=$PS5_PAYLOAD_SDK/bin/prospero-objdump
    elif command -v llvm-objdump >/dev/null 2>&1; then
        OBJDUMP=llvm-objdump
    else
        brew_prefix=$(brew --prefix llvm 2>/dev/null || :)
        if [ -n "$brew_prefix" ] && [ -x "$brew_prefix/bin/llvm-objdump" ]; then
            OBJDUMP=$brew_prefix/bin/llvm-objdump
        else
            echo "check-sdk-stubs: no llvm-objdump on PATH; set LLVM_OBJDUMP or install brew llvm" >&2
            exit 1
        fi
    fi
fi

# Disassemble once. On an unreadable ELF, llvm-objdump prints a diagnostic to
# stderr and the output is unhelpful; treat that as a failure, not a pass.
disasm=$("$OBJDUMP" -d "$elf" 2>/dev/null) || {
    echo "check-sdk-stubs: $elf: llvm-objdump failed" >&2
    exit 1
}
if [ -z "$disasm" ]; then
    echo "check-sdk-stubs: $elf: no disassembly (not an ELF, or no .text)" >&2
    exit 1
fi

# For each banned number, find any `mov $0xNNN, %rax` (or `%eax`) followed
# within a tight window by a `syscall` mnemonic. The SDK's own stubs have
# exactly two instructions between the mov and the syscall; -A 5 is plenty.
# The syscall pattern deliberately avoids GNU grep's `\>` word boundary:
# some BSD grep builds treat `\>` as a literal `>` and the gate would
# silently pass. Anchoring to end-of-line works on every grep and on
# every llvm-objdump output we have seen.
hits=
for n in 214 220 221; do
    if printf '%s\n' "$disasm" | \
       grep -E -A 5 '\$0x'"$n"',[[:space:]]*%(e|r)ax' 2>/dev/null | \
       grep -E -q '[[:space:]]syscall[[:space:]]*$'; then
        hits="$hits $n"
    fi
done

# Banned DIR imports (ITEM-170). nm's own failure is a failure, not a pass.
NM=${LLVM_NM:-}
if [ -z "$NM" ]; then
    if [ -n "${PS5_PAYLOAD_SDK:-}" ] && [ -x "$PS5_PAYLOAD_SDK/bin/prospero-nm" ]; then
        NM=$PS5_PAYLOAD_SDK/bin/prospero-nm
    elif command -v llvm-nm >/dev/null 2>&1; then
        NM=llvm-nm
    else
        brew_prefix=$(brew --prefix llvm 2>/dev/null || :)
        if [ -n "$brew_prefix" ] && [ -x "$brew_prefix/bin/llvm-nm" ]; then
            NM=$brew_prefix/bin/llvm-nm
        else
            echo "check-sdk-stubs: no llvm-nm on PATH; set LLVM_NM or install brew llvm" >&2
            exit 1
        fi
    fi
fi
undef=$("$NM" -D --undefined-only "$elf" 2>/dev/null) || {
    echo "check-sdk-stubs: $elf: llvm-nm -D failed" >&2
    exit 1
}
# Fail closed: a linked ELF (not ET_REL, e_type 1) with no dynamic undefined
# symbols at all was not checked -- every PS5 payload imports from libkernel.
e_type=$(od -An -t u1 -j 16 -N 1 "$elf" | tr -d ' ')
if [ "$e_type" != 1 ] && ! printf '%s\n' "$undef" | grep -q '[[:space:]]U[[:space:]]'; then
    echo "check-sdk-stubs: $elf: no dynamic undefined symbols (no .dynsym?); DIR imports not checked" >&2
    exit 1
fi
dir_hits=
for sym in rewinddir seekdir telldir readdir_r fdclosedir; do
    # Last field of each line is the name (any @VERSION suffix dropped); an
    # exact match, not a substring.
    if printf '%s\n' "$undef" | awk -v s="$sym" '{ n = $NF; sub(/@.*/, "", n) } n == s { f = 1 } END { exit !f }'; then
        dir_hits="$dir_hits $sym"
    fi
done
if [ -n "$dir_hits" ]; then
    for sym in $dir_hits; do
        echo "check-sdk-stubs: $elf: imports the SDK libc's $sym, which ps5-std-rt does not replace (ITEM-170; docs/records/dir-rewind-170.md)" >&2
    done
fi

if [ -n "$hits" ]; then
    for n in $hits; do
        case "$n" in
            214) name="wait6 (0x214; PSDevWiki: regmgr_call)" ;;
            220) name="procctl (0x220; PSDevWiki: evf_set)" ;;
            221) name="ppoll (0x221; PSDevWiki: evf_clear)" ;;
            *)   name="unknown ($n)" ;;
        esac
        echo "check-sdk-stubs: $elf: links the SDK raw stub for $name" >&2
    done
    echo "check-sdk-stubs: PS5 numbering unsettled (ITEM-091); see docs/mini-syscore-syscalls.md 'SCE numbering vs the SDK header'" >&2
    exit 1
fi
[ -z "$dir_hits" ] || exit 1

exit 0
