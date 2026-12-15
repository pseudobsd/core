/* SPDX-License-Identifier: MIT */
/*
 * Shim for the eight libssh calls zsshd's scp.c makes (#167.2), so scp.c compiles unchanged and
 * runs as a plain process: the "channel" is the process's own stdin (read) and stdout (write),
 * which is what an exec of `scp -t <path>` or `scp -f <path>` sees. No libssh is linked.
 *
 * Return conventions follow libssh, as scp.c relies on them:
 *   ssh_channel_read:  n > 0 bytes read; 0 at EOF; SSH_AGAIN when the timeout set with
 *                      ssh_options_set(SSH_OPTIONS_TIMEOUT) passed with no data; SSH_ERROR on error.
 *   ssh_channel_write: the byte count written; fewer than asked (or SSH_ERROR) means the peer
 *                      stopped reading for the whole timeout or closed.
 * The timeout is in seconds, 0 = wait forever.
 */
#ifndef NET_SHIM_LIBSSH_H
#define NET_SHIM_LIBSSH_H

#include <stdint.h>

#define SSH_OK 0
#define SSH_ERROR (-1)
#define SSH_AGAIN (-2)

enum ssh_options_e { SSH_OPTIONS_TIMEOUT = 9 };

typedef struct ssh_channel_struct *ssh_channel;
typedef struct ssh_session_struct *ssh_session;

int ssh_channel_read(ssh_channel channel, void *dest, uint32_t count, int is_stderr);
int ssh_channel_write(ssh_channel channel, const void *data, uint32_t len);
ssh_session ssh_channel_get_session(ssh_channel channel);
int ssh_options_set(ssh_session session, enum ssh_options_e type, const void *value);

/* The one channel and session of the process (glue passes this to scp_exec). */
ssh_channel net_shim_channel(void);

#endif /* NET_SHIM_LIBSSH_H */
