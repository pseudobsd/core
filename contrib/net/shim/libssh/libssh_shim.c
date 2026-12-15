/* SPDX-License-Identifier: MIT */
/* Implementation of contrib/net/shim/libssh/libssh.h: channel = stdin/stdout. */
#include "libssh.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>

static long io_timeout_s; /* 0 = no limit */

/* Wait for fd to be ready: up to the timeout, or without limit when none is set. 1 ready, 0 timed
 * out, -1 error. (Callers use it before an I/O that may block, and after an EAGAIN.) */
static int wait_fd(int fd, short ev) {
  struct pollfd p = {.fd = fd, .events = ev};
  for (;;) {
    int r = poll(&p, 1, io_timeout_s > 0 ? (int)(io_timeout_s * 1000) : -1);
    if (r < 0 && errno == EINTR) {
      continue;
    }
    return r > 0 ? 1 : (r == 0 ? 0 : -1);
  }
}

int ssh_channel_read(ssh_channel channel, void *dest, uint32_t count, int is_stderr) {
  (void)channel;
  (void)is_stderr;
  int w = io_timeout_s > 0 ? wait_fd(0, POLLIN) : 1;
  if (w == 0) {
    return SSH_AGAIN;
  }
  if (w < 0) {
    return SSH_ERROR;
  }
  for (;;) {
    ssize_t n = read(0, dest, count);
    if (n >= 0) {
      return (int)n;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN) { /* non-blocking stdin: wait again */
      w = wait_fd(0, POLLIN);
      if (w == 0) {
        return SSH_AGAIN;
      }
      if (w < 0) {
        return SSH_ERROR;
      }
      continue;
    }
    return SSH_ERROR;
  }
}

/* Seconds on CLOCK_MONOTONIC, for the write deadline. */
static double mono_s(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

int ssh_channel_write(ssh_channel channel, const void *data, uint32_t len) {
  (void)channel;
  const char *p = data;
  uint32_t done = 0;
  if (io_timeout_s <= 0) { /* no limit: plain blocking writes of the remainder */
    while (done < len) {
      ssize_t n = write(1, p + done, len - done);
      if (n > 0) {
        done += (uint32_t)n;
      } else if (!(n < 0 && errno == EINTR)) {
        return SSH_ERROR;
      }
    }
    return (int)done;
  }
  /* With a timeout, never block in write(): POLLOUT can report a pipe writable while it has less
   * room than the write needs (seen on macOS, #167.7), and a blocking write then waits forever on
   * a peer that stopped reading. So fd 1 is non-blocking for this call; EAGAIN waits 20 ms and
   * retries, and the deadline restarts on every accepted byte, so only a peer that takes nothing
   * for the whole timeout ends the call, with a short count. */
  int fl = fcntl(1, F_GETFL);
  if (fl < 0) {
    return SSH_ERROR;
  }
  int set_nb = !(fl & O_NONBLOCK);
  if (set_nb && fcntl(1, F_SETFL, fl | O_NONBLOCK) < 0) {
    return SSH_ERROR;
  }
  int ret = SSH_ERROR;
  double deadline = mono_s() + (double)io_timeout_s;
  for (;;) {
    if (done == len) {
      ret = (int)done;
      break;
    }
    ssize_t n = write(1, p + done, len - done);
    if (n > 0) {
      done += (uint32_t)n;
      deadline = mono_s() + (double)io_timeout_s;
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && errno == EAGAIN) {
      if (mono_s() >= deadline) {
        ret = (int)done; /* peer took nothing for the whole timeout: a short write */
        break;
      }
      struct pollfd pw = {.fd = 1, .events = POLLOUT};
      (void)poll(&pw, 1, 20);
      continue;
    }
    break; /* any other error: SSH_ERROR */
  }
  if (set_nb) {
    (void)fcntl(1, F_SETFL, fl);
  }
  return ret;
}

ssh_session ssh_channel_get_session(ssh_channel channel) { return (ssh_session)channel; }

int ssh_options_set(ssh_session session, enum ssh_options_e type, const void *value) {
  (void)session;
  if (type != SSH_OPTIONS_TIMEOUT || value == NULL) {
    return SSH_ERROR;
  }
  io_timeout_s = *(const long *)value;
  return SSH_OK;
}

ssh_channel net_shim_channel(void) {
  static char token;
  return (ssh_channel)&token;
}
