/* SPDX-License-Identifier: MIT
 *
 * zsshd-cmds -- zsshd's own C commands as one PseudoBSD program (ITEM-166 D4/D5).
 *
 * This file is glue only. It compiles zsshd's src/app/shell.c (MIT, pinned in
 * Makefile) into this translation unit, unchanged, and runs the command named
 * by basename(argv[0]) through zsshd's own COMMANDS[] table, restricted to
 * APPLETS below. zsshd's shell_ctx writes through out_fd when it is >= 0, so
 * the commands write to stdout and their errors to stderr; nothing reaches
 * the ssh_* calls shell.c also names, which are stubbed at the end of this
 * file (no libssh is linked: D5).
 *
 * `zsshd-cmds <applet> [args...]` and `zsshd-cmds --list` work too. An
 * unknown name prints a usage line to stderr and exits 1.
 *
 * tools/pseudobsd-install.sh reads APPLETS with sed: keep one `"name",` per
 * line between `static const char *const APPLETS[]` and `};`.
 */

#include "shell.c" /* $(ZSSHD_DIR)/src/app, on the include path */

/* The commands this program runs (zsshd COMMANDS[] names). */
static const char *const APPLETS[] = {
    "dmesg",
    "load",
    "rest",
    "sha256",
};
#define N_APPLETS ((int)(sizeof(APPLETS) / sizeof(APPLETS[0])))

static const char *zc_basename(const char *p) {
  const char *s = strrchr(p, '/');
  return s != NULL ? s + 1 : p;
}

static int zc_allowed(const char *name) {
  for (int i = 0; i < N_APPLETS; i++) {
    if (strcmp(APPLETS[i], name) == 0) {
      return 1;
    }
  }
  return 0;
}

static int zc_usage(const char *what, const char *name) {
  fprintf(stderr, "zsshd-cmds: %s%s%s\nusage: <applet> [args...] or zsshd-cmds <applet> [args...]; applets:",
          what, name != NULL ? " " : "", name != NULL ? name : "");
  for (int i = 0; i < N_APPLETS; i++) {
    fprintf(stderr, " %s", APPLETS[i]);
  }
  fputc('\n', stderr);
  return 1;
}

/* A one-shot shell_ctx as zsshd's shell_exec makes one, but writing to the
 * standard descriptors: output to 1, errors to 2 as plain text, the previous
 * pipeline stage on 0 when stdin is not a terminal. */
static void zc_ctx(struct shell_ctx *ctx) {
  memset(ctx, 0, sizeof(*ctx));
  ctx->channel = NULL;
  ctx->out_fd = 1;
  ctx->in_fd = -1;
  ctx->pipe_in = isatty(0) ? -1 : 0;
  ctx->lf_out = 1;
  ctx->err_fd = 2;
  ctx->err_raw = 1;
  ctx->wr_err = 0;
  ctx->daemon_pid = getpid();
  ctx->running = 1;
  ctx->color = 0;
  ctx->interactive = 0;
  ctx->rows = 0;
  if (getcwd(ctx->cwd, sizeof(ctx->cwd)) == NULL) {
    snprintf(ctx->cwd, sizeof(ctx->cwd), "/");
  }
  if (gethostname(ctx->host, sizeof(ctx->host)) != 0 || ctx->host[0] == '\0') {
    snprintf(ctx->host, sizeof(ctx->host), "ps5");
  }
  ctx->history = NULL;
}

int main(int argc, char **argv) {
  const char *name = argc > 0 && argv[0] != NULL ? zc_basename(argv[0]) : "";
  if (strcmp(name, "zsshd-cmds") == 0 || strcmp(name, "zsshd-cmds.elf") == 0) {
    if (argc < 2) {
      return zc_usage("missing applet name", NULL);
    }
    if (strcmp(argv[1], "--list") == 0) {
      for (int i = 0; i < N_APPLETS; i++) {
        printf("%s\n", APPLETS[i]);
      }
      return fflush(stdout) == 0 ? 0 : 1;
    }
    argc--;
    argv++;
    name = argv[0];
  }
  if (!zc_allowed(name)) {
    return zc_usage("unknown applet", name);
  }
  for (int i = 0; i < N_COMMANDS; i++) {
    if (strcmp(COMMANDS[i].name, name) == 0) {
      struct shell_ctx ctx;
      zc_ctx(&ctx);
      argv[0] = (char *)COMMANDS[i].name;
      int rc = COMMANDS[i].fn(argc, argv, &ctx);
      if (ctx.wr_err) {
        rc = rc != 0 ? rc : 1;
      }
      return rc;
    }
  }
  /* Listed in APPLETS but not in this zsshd's COMMANDS[]: a pin mismatch. */
  return zc_usage("not in the pinned zsshd's command table:", name);
}

/* --- libssh stubs (D5) ------------------------------------------------------
 * shell.c and scp.c name these; with out_fd >= 0 no command this program runs
 * reaches them. Each fails loudly if it ever is reached. */
static void zc_ssh_reached(const char *fn) {
  fprintf(stderr, "zsshd-cmds: internal error: %s reached (no SSH channel)\n", fn);
}

ssh_session ssh_channel_get_session(ssh_channel channel) {
  (void)channel;
  zc_ssh_reached(__func__);
  return NULL;
}
int ssh_channel_is_closed(ssh_channel channel) {
  (void)channel;
  zc_ssh_reached(__func__);
  return 1;
}
int ssh_channel_is_eof(ssh_channel channel) {
  (void)channel;
  zc_ssh_reached(__func__);
  return 1;
}
int ssh_channel_poll(ssh_channel channel, int is_stderr) {
  (void)channel;
  (void)is_stderr;
  zc_ssh_reached(__func__);
  return SSH_ERROR;
}
int ssh_channel_read_nonblocking(ssh_channel channel, void *dest, uint32_t count, int is_stderr) {
  (void)channel;
  (void)dest;
  (void)count;
  (void)is_stderr;
  zc_ssh_reached(__func__);
  return SSH_ERROR;
}
int ssh_channel_read(ssh_channel channel, void *dest, uint32_t count, int is_stderr) {
  (void)channel;
  (void)dest;
  (void)count;
  (void)is_stderr;
  zc_ssh_reached(__func__);
  return SSH_ERROR;
}
int ssh_channel_write(ssh_channel channel, const void *data, uint32_t len) {
  (void)channel;
  (void)data;
  (void)len;
  zc_ssh_reached(__func__);
  return SSH_ERROR;
}
socket_t ssh_get_fd(ssh_session session) {
  (void)session;
  zc_ssh_reached(__func__);
  return SSH_INVALID_SOCKET;
}
int ssh_is_connected(ssh_session session) {
  (void)session;
  zc_ssh_reached(__func__);
  return 0;
}
int ssh_options_set(ssh_session session, enum ssh_options_e type, const void *value) {
  (void)session;
  (void)type;
  (void)value;
  zc_ssh_reached(__func__);
  return SSH_ERROR;
}
int ssh_send_keepalive(ssh_session session) {
  (void)session;
  zc_ssh_reached(__func__);
  return SSH_ERROR;
}
