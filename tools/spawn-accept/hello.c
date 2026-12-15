/* hello ELF for the psshd spawn probe (ITEM-023 step 1).
 *
 * A minimal SDK C payload the Rust probe spawns through the elfldr-style
 * route. It exercises everything the probe measures:
 *   - argv:  echoes each argv[i] to stdout as "ARGV<i>=<v>".
 *   - env:   echoes getenv("PROBE_ENV") as "ENV=<v>".
 *   - cwd:   echoes getcwd() as "CWD=<v>".
 *   - stdin: reads one line; echoes it as "STDIN=<line>".
 *   - stderr: writes "HELLO_ERR" to fd 2.
 * Then its exit behaviour is chosen by argv[1]:
 *   "exit:<n>"  -> exit(n)
 *   "crash"     -> dereference NULL (SIGSEGV)
 *   "sleep:<ms>"-> nanosleep <ms> then exit(0)  (for the parent-kill test)
 *   anything else / none -> exit(0)
 *
 * Status-byte convention (psshd CLAUDE.md "Child-process scheme"): fd 3 is
 * a pipe to the parent. Immediately before _exit the child writes two
 * bytes to it, { 0xA5, (unsigned char)exit_code }. If the first byte never
 * arrives while stdout did, the child crashed between writing its output
 * and reaching _exit; on this console that comes back as "exit 0" + raw
 * wait status 0x80. This is the lead ITEM-023 step 1 (b) resolves on the
 * success side.
 *
 * Plain POSIX only (write/read/getcwd/getenv/strtol/nanosleep). It does
 * not call payload_get_args() or any kernel function, so it does not
 * depend on the payload_args the loader builds beyond what crt1 needs.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

static void puts_fd(int fd, const char *s) {
  write(fd, s, strlen(s));
  write(fd, "\n", 1);
}

static void write_status(int code) {
  /* Two bytes on fd 3, async-signal-safe-ish: a marker and the exit
   * code. A short write (pipe full / reader gone) is accepted. */
  unsigned char msg[2];
  msg[0] = 0xA5;
  msg[1] = (unsigned char)code;
  (void)write(3, msg, sizeof(msg));
}

int main(int argc, char *argv[]) {
  char buf[1024];

  for (int i = 0; i < argc; i++) {
    int n = snprintf(buf, sizeof(buf), "ARGV%d=%s", i, argv[i]);
    if (n > 0) puts_fd(1, buf);
  }

  const char *env = getenv("PROBE_ENV");
  snprintf(buf, sizeof(buf), "ENV=%s", env ? env : "(null)");
  puts_fd(1, buf);

  if (getcwd(buf + 4, sizeof(buf) - 4)) {
    memcpy(buf, "CWD=", 4);
    puts_fd(1, buf);
  } else {
    puts_fd(1, "CWD=(err)");
  }

  /* one line of stdin, non-fatal if the pipe is empty/closed */
  {
    ssize_t r = read(0, buf + 6, sizeof(buf) - 7);
    if (r > 0) {
      memcpy(buf, "STDIN=", 6);
      if (buf[6 + r - 1] == '\n') r--;
      buf[6 + r] = '\0';
      puts_fd(1, buf);
    } else {
      puts_fd(1, "STDIN=(none)");
    }
  }

  puts_fd(2, "HELLO_ERR");

  const char *mode = (argc > 1) ? argv[1] : "exit:0";
  int code = 0;
  if (strncmp(mode, "exit:", 5) == 0) {
    code = (int)strtol(mode + 5, NULL, 10);
  } else if (strcmp(mode, "crash") == 0) {
    /* No status byte: the crash reaches _exit through the kernel, not us. */
    volatile int *p = (int *)0;
    *p = 1;          /* SIGSEGV */
    return 2;        /* never reached */
  } else if (strncmp(mode, "sleep:", 6) == 0) {
    long ms = strtol(mode + 6, NULL, 10);
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
    code = 0;
  }
  /* Last thing before _exit: tell the parent we got here cleanly. If this
   * byte never arrives, the child crashed between here and the kernel's
   * exit path, which on this console masks as a normal exit 0. */
  write_status(code);
  _exit(code);
}
