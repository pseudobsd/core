#ifndef ZSSHD_SCP_H
#define ZSSHD_SCP_H

#include <libssh/libssh.h>

/* Classic scp protocol server (`scp -t` sink / `scp -f` source) for an SSH
 * exec request, run in-process on the channel (no child process).
 *
 * If `command` is an scp server invocation -- argv[0] "scp" with -t or -f,
 * flags among -t -f -r -p -d -v (-q -T -s -O ignored), `--` honoured, no
 * unquoted shell operators -- it runs the transfer, stores the exit status
 * (0, or 1 when any error was reported) in *status and returns 1. Otherwise
 * it returns 0 and the caller runs the command as usual. */
int scp_exec(ssh_channel channel, const char *command, int *status);

#endif /* ZSSHD_SCP_H */
