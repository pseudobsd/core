/* Generator for kinfo_proc_fbsd11.bin, the `ps` host-test fixture.
 *
 * Three `struct kinfo_proc` records laid out by the PS5 payload SDK v0.45
 * headers themselves (target/include/sys/user.h, KINFO_PROC_SIZE 1088 in
 * machine/proc.h), so the fixture's offsets come from the SDK's compiler,
 * not from ps.rs. Regenerate (dev Mac, brew llvm, SDK extracted per
 * docs/planning/todo/.CONFIG.md):
 *
 *   I=<sdk>/target/include
 *   clang -target x86_64-pc-freebsd11 -nostdinc -isystem $I -c -o k.o kinfo_proc_fbsd11.c
 *   llvm-objcopy -O binary --only-section=.data k.o kinfo_proc_fbsd11.bin
 */
#include <sys/types.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>

_Static_assert(sizeof(struct kinfo_proc) == 1088, "FreeBSD 11 amd64 kinfo_proc");

struct kinfo_proc fixture[3] = {
    {.ki_structsize = sizeof(struct kinfo_proc), .ki_pid = 1, .ki_ppid = 0,
     .ki_uid = 0, .ki_rssize = 10, .ki_stat = 3, .ki_comm = "init",
     .ki_tdname = "decoy", .ki_numthreads = 1},
    {.ki_structsize = sizeof(struct kinfo_proc), .ki_pid = 54321, .ki_ppid = 1,
     .ki_uid = 1, .ki_rssize = 123456, .ki_stat = 2,
     .ki_comm = "SceShellCore", .ki_numthreads = 80,
     .ki_sigignore = {.__bits = {1u << 1}}, .ki_sigcatch = {.__bits = {1u << 0}}},
    /* A 19-byte name fills ki_comm (COMMLEN 19 + NUL). */
    {.ki_structsize = sizeof(struct kinfo_proc), .ki_pid = 99999, .ki_ppid = 54321,
     .ki_uid = 0, .ki_rssize = 0, .ki_stat = 5,
     .ki_comm = "abcdefghijklmnopqrs", .ki_numthreads = 1},
};
