/* Classic scp protocol server: `scp -t` (sink, upload) and `scp -f` (source,
 * download) for an SSH exec request, run in the session thread on the exec
 * channel. No child process is started and no file is held in memory: data
 * streams through one fixed buffer.
 *
 * Wire protocol (as OpenSSH's scp.c): every control line from the peer is
 * answered with one byte, '\0' for ok, or '\1' + "scp: " + text + '\n' for
 * an error ('\2' for a fatal one). The sink sends one '\0' as soon as it
 * starts. Control lines:
 *   T<mtime> <usec> <atime> <usec>  times for the next C (or D)
 *   C<4 octal mode> <size> <name>   a file; exactly <size> raw bytes follow
 *                                   (after our '\0'), then the peer's own
 *                                   reply byte, then our reply
 *   D<4 octal mode> 0 <name> / E    enter / leave a directory (needs -r);
 *                                   a D's times and mode are applied after
 *                                   its E, once its contents are written
 * EOF before a control line ends the sink normally. The source (-f) is the
 * mirror image: it waits for the peer's first '\0', then per path sends T
 * (with -p) and C, each answered before anything more is sent, the data,
 * and its own '\0'; a path it cannot send gets an error record instead. */

#include "scp.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

#define SCP_BUF (64 * 1024) /* channel read / file write buffer */
#define SCP_LINE 2048       /* longest control line, as OpenSSH's sink */
#define SCP_MAX_ARGS 64
#define SCP_MAX_DEPTH 64    /* directory nesting the sink accepts */

/* Each channel read or write waits at most this long for the peer. A
 * client that stays connected but stops reading or sending would otherwise
 * hold the session thread forever: libssh's blocking calls wait without a
 * limit when the session has no timeout. Long enough for any live client
 * (each call moves at most SCP_BUF bytes). */
#ifndef SCP_IO_TIMEOUT_S
#define SCP_IO_TIMEOUT_S 60L
#endif

struct scp {
  ssh_channel ch;
  int rflag, pflag, dflag;
  int errs; /* errors reported to the peer: exit status 1 when nonzero */
  int stop; /* end the transfer: fatal protocol error or channel failure */
  int timedout; /* a channel read or write hit SCP_IO_TIMEOUT_S */
  int have_times;          /* a T line came; applies to the next C or D */
  struct timeval times[2]; /* [0] atime, [1] mtime, as futimes takes them */
  int depth;               /* directories the sink is inside */
  size_t pos, len;         /* unread channel bytes are buf[pos..len) */
  char line[SCP_LINE];     /* current control line (sink) or reply text */
  char buf[SCP_BUF];
};

/* --- the exec string ---------------------------------------------------- */

/* Split cmd into words the way a POSIX shell would for a simple command:
 * blanks separate words; '...' is literal; "..." is literal except for the
 * escapes \\ \" \$ \` and \<newline>; a backslash outside quotes takes the
 * next character literally. The words are written into out (cap bytes) and
 * pointed to by argv (at most max). Returns the word count, or -1 when the
 * string needs a real shell (an unquoted ; | & < > ( ) $ or `, or $ or ` in
 * double quotes), a quote is not closed, or it does not fit. Glob characters
 * are kept literal: clients quote their paths, and none is expanded. */
static int scp_split(const char *cmd, char *out, size_t cap, char **argv,
                     int max) {
  size_t o = 0;
  int argc = 0;
  const char *p = cmd;
#define SCP_PUT(c)  \
  do {              \
    if (o >= cap) { \
      return -1;    \
    }               \
    out[o++] = (c); \
  } while (0)
  for (;;) {
    while (*p == ' ' || *p == '\t' || *p == '\n') {
      p++;
    }
    if (*p == '\0') {
      break;
    }
    if (argc >= max) {
      return -1;
    }
    argv[argc++] = out + o;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n') {
      char c = *p++;
      if (c == '\'') {
        while (*p != '\0' && *p != '\'') {
          SCP_PUT(*p++);
        }
        if (*p == '\0') {
          return -1;
        }
        p++;
      } else if (c == '"') {
        while (*p != '\0' && *p != '"') {
          if (*p == '\\' && p[1] != '\0' && strchr("\\\"$`\n", p[1])) {
            p++;
            if (*p == '\n') {
              p++;
              continue;
            }
          } else if (*p == '$' || *p == '`') {
            return -1;
          }
          SCP_PUT(*p++);
        }
        if (*p == '\0') {
          return -1;
        }
        p++;
      } else if (c == '\\') {
        if (*p == '\0') {
          return -1;
        }
        if (*p == '\n') {
          p++;
          continue;
        }
        SCP_PUT(*p++);
      } else if (strchr(";|&<>()$`", c) != NULL) {
        return -1;
      } else {
        SCP_PUT(c);
      }
    }
    SCP_PUT('\0');
  }
#undef SCP_PUT
  return argc;
}

/* --- channel I/O -------------------------------------------------------- */

/* Write all n bytes to the peer. 0, or -1 (and stop) when the channel
 * failed. */
static int scp_write(struct scp *s, const void *p, size_t n) {
  if (s->stop) {
    return -1;
  }
  int w = ssh_channel_write(s->ch, p, (uint32_t)n);
  if (w == SSH_ERROR || w < (int)n) {
    /* a short write is libssh giving up: the window stayed shut for
     * SCP_IO_TIMEOUT_S, or the channel closed */
    if (w != SSH_ERROR && !s->timedout) {
      s->timedout = 1;
      s->errs++;
    }
    s->stop = 1;
    return -1;
  }
  return 0;
}

static void scp_ok(struct scp *s) { (void)scp_write(s, "", 1); }

/* Report an error to the peer in one write: '\1' (or '\2' when fatal) +
 * "scp: " + message + '\n', and count it. A newline in the message (a file
 * name can hold one) is sent as a space so it cannot end the record early. */
static void scp_err(struct scp *s, int fatal, const char *fmt, ...) {
  char m[SCP_LINE + 16];
  m[0] = fatal ? '\2' : '\1';
  int n = snprintf(m + 1, sizeof(m) - 1, "scp: ");
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(m + 1 + n, sizeof(m) - 2 - (size_t)n, fmt, ap);
  va_end(ap);
  size_t len = strlen(m + 1) + 1;
  for (size_t i = 1; i < len; i++) {
    if (m[i] == '\n') {
      m[i] = ' ';
    }
  }
  m[len++] = '\n';
  s->errs++;
  (void)scp_write(s, m, len);
}

/* A malformed control record: report it and end the transfer, as OpenSSH's
 * SCREWUP does (it then exits). */
static void scp_protocol_err(struct scp *s, const char *why) {
  scp_err(s, 0, "protocol error: %s", why);
  s->stop = 1;
}

/* Make at least one unread byte available in buf. 1, or 0 at EOF or when
 * the channel failed. A read that times out also returns 0, and stops the
 * transfer with an error counted, so the sink does not take it for the
 * peer's normal EOF. */
static int scp_fill(struct scp *s) {
  if (s->pos < s->len) {
    return 1;
  }
  s->pos = s->len = 0;
  if (s->stop) {
    return 0;
  }
  int n = ssh_channel_read(s->ch, s->buf, sizeof(s->buf), 0);
  if (n == SSH_AGAIN) {
    if (!s->timedout) {
      s->timedout = 1;
      s->errs++;
    }
    s->stop = 1;
    return 0;
  }
  if (n <= 0) {
    return 0;
  }
  s->len = (size_t)n;
  return 1;
}

/* Read one control line into line (cap bytes), without its '\n'. 1 when a
 * line was read, 0 at EOF before its first byte, -1 at EOF inside it, -2
 * when it is longer than cap. */
static int scp_read_line(struct scp *s, char *line, size_t cap) {
  size_t n = 0;
  for (;;) {
    if (!scp_fill(s)) {
      return n == 0 ? 0 : -1;
    }
    char c = s->buf[s->pos++];
    if (c == '\n') {
      line[n] = '\0';
      return 1;
    }
    if (n + 1 >= cap) {
      return -2;
    }
    line[n++] = c;
  }
}

/* Write all len bytes to fd. 0, or -1 with errno set. */
static int scp_write_fd(int fd, const char *p, size_t len) {
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return -1;
    }
    if (n == 0) {
      errno = EIO;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

/* --- sink (-t) ---------------------------------------------------------- */

/* Parse a decimal field at *cp into *v. 0, or -1 when there are no digits
 * or it overflows. */
static int scp_num(const char **cp, unsigned long long *v) {
  if (!isdigit((unsigned char)**cp)) {
    return -1;
  }
  char *e = NULL;
  errno = 0;
  *v = strtoull(*cp, &e, 10);
  if (errno != 0 || e == NULL) {
    return -1;
  }
  *cp = e;
  return 0;
}

/* "T<mtime> <usec> <atime> <usec>" (cp is past the 'T'): remember the
 * times for the next file. They apply whether or not -p was given, as in
 * OpenSSH (clients such as the Python scp package send T without -p). */
static void scp_sink_times(struct scp *s, const char *cp) {
  unsigned long long v[4];
  for (int i = 0; i < 4; i++) {
    if (scp_num(&cp, &v[i]) != 0 || (i < 3 && *cp++ != ' ')) {
      scp_protocol_err(s, "bad times");
      return;
    }
  }
  if (*cp != '\0' || v[1] > 999999 || v[3] > 999999 ||
      v[0] > (unsigned long long)INT64_MAX ||
      v[2] > (unsigned long long)INT64_MAX) {
    scp_protocol_err(s, "bad times");
    return;
  }
  s->times[0].tv_sec = (time_t)v[2];
  s->times[0].tv_usec = (suseconds_t)v[3];
  s->times[1].tv_sec = (time_t)v[0];
  s->times[1].tv_usec = (suseconds_t)v[1];
  s->have_times = 1;
  scp_ok(s);
}

/* Parse "<4 octal mode> <size> <name>" (cp is past the 'C' or 'D'). 0, or
 * -1 after reporting the error and stopping the transfer. The name must be
 * one path component: not empty, no '/', not "." or "..". */
static int scp_parse_record(struct scp *s, const char *cp, unsigned *modep,
                            unsigned long long *sizep, const char **namep) {
  unsigned mode = 0;
  for (int i = 0; i < 4; i++, cp++) {
    if (*cp < '0' || *cp > '7') {
      scp_protocol_err(s, "bad mode");
      return -1;
    }
    mode = (mode << 3) | (unsigned)(*cp - '0');
  }
  if (*cp++ != ' ') {
    scp_protocol_err(s, "mode not delimited");
    return -1;
  }
  unsigned long long size;
  if (scp_num(&cp, &size) != 0) {
    scp_protocol_err(s, "size not present");
    return -1;
  }
  if (*cp++ != ' ') {
    scp_protocol_err(s, "size not delimited");
    return -1;
  }
  if (size > (unsigned long long)INT64_MAX) {
    scp_protocol_err(s, "size out of range");
    return -1;
  }
  const char *name = cp;
  if (*name == '\0' || strchr(name, '/') != NULL || strcmp(name, ".") == 0 ||
      strcmp(name, "..") == 0) {
    scp_err(s, 0, "error: unexpected filename: %s", name);
    s->stop = 1;
    return -1;
  }
  *modep = mode;
  *sizep = size;
  *namep = name;
  return 0;
}

/* The path a record named name lands at: targ/name when targ is a
 * directory, else targ itself. 0, or -1 when it does not fit in cap. */
static int scp_join(const char *targ, int targisdir, const char *name,
                    char *np, size_t cap) {
  int n;
  if (targisdir) {
    size_t tl = strlen(targ);
    n = snprintf(np, cap, "%s%s%s", targ,
                 (tl > 0 && targ[tl - 1] == '/') ? "" : "/", name);
  } else {
    n = snprintf(np, cap, "%s", targ);
  }
  return n < 0 || (size_t)n >= cap ? -1 : 0;
}

/* "C<mode> <size> <name>" (cp is past the 'C'): receive one file into targ
 * (targ/name when targ is a directory). The data is always read to the end,
 * even after a write error, so the stream stays in sync; the error goes in
 * the final reply. */
static void scp_sink_file(struct scp *s, const char *targ, int targisdir,
                          const char *cp) {
  unsigned mode;
  unsigned long long size;
  const char *name;
  if (scp_parse_record(s, cp, &mode, &size, &name) != 0) {
    return;
  }
  int settimes = s->have_times;
  s->have_times = 0;

  char np[PATH_MAX];
  if (scp_join(targ, targisdir, name, np, sizeof(np)) != 0) {
    /* the peer skips the data when its C line gets an error reply */
    scp_err(s, 0, "%s: %s", name, strerror(ENAMETOOLONG));
    return;
  }

  /* Without -p the mode is the sent one less setuid/setgid/sticky and less
   * the umask (open applies it); with -p it is kept as sent. The file is
   * created owner-writable so the data can go in, and chmodded after. */
  if (!s->pflag) {
    mode &= 0777;
  }
  struct stat st;
  int existed = stat(np, &st) == 0;
  int fd = open(np, O_WRONLY | O_CREAT, (mode_t)((mode | S_IWUSR) & 07777));
  if (fd < 0) {
    scp_err(s, 0, "%s: %s", np, strerror(errno));
    return;
  }
  scp_ok(s);

  int werr = 0; /* errno of the first failed step */
  unsigned long long left = size;
  while (left > 0) {
    if (!scp_fill(s)) {
      /* the client went away mid-file: keep what came, end the session */
      s->errs++;
      s->stop = 1;
      (void)close(fd);
      return;
    }
    size_t k = s->len - s->pos;
    if (k > left) {
      k = (size_t)left;
    }
    if (werr == 0 && scp_write_fd(fd, s->buf + s->pos, k) != 0) {
      werr = errno != 0 ? errno : EIO;
    }
    s->pos += k;
    left -= k;
  }

  /* The sender's own reply byte after the data: '\0', or an error record
   * when it could not read its file. */
  char line[SCP_LINE];
  if (!scp_fill(s)) {
    s->errs++;
    s->stop = 1;
    (void)close(fd);
    return;
  }
  if (s->buf[s->pos] == '\0') {
    s->pos++;
  } else {
    int fatal = s->buf[s->pos] == '\2';
    int r = scp_read_line(s, line, sizeof(line));
    s->errs++;
    if (r != 1 || fatal) {
      s->stop = 1;
      (void)close(fd);
      return;
    }
  }

  struct stat ost;
  if (werr == 0 && fstat(fd, &ost) == 0 && S_ISREG(ost.st_mode) &&
      ftruncate(fd, (off_t)size) != 0) {
    werr = errno;
  }
  if (werr == 0) {
    if (s->pflag) {
      if (fchmod(fd, (mode_t)mode) != 0) {
        werr = errno;
      }
    } else if (!existed && !(mode & S_IWUSR)) {
      /* created with S_IWUSR added; take it off again (umask applied) */
      if (fstat(fd, &ost) == 0 &&
          fchmod(fd, ost.st_mode & 07777 & ~(mode_t)S_IWUSR) != 0) {
        werr = errno;
      }
    }
  }
  if (werr == 0 && settimes && futimes(fd, s->times) != 0) {
    werr = errno;
  }
  if (close(fd) != 0 && werr == 0) {
    werr = errno;
  }
  if (werr != 0) {
    scp_err(s, 0, "%s: %s", np, strerror(werr));
  } else {
    scp_ok(s);
  }
}

static void scp_sink_loop(struct scp *s, const char *targ);

/* Set a directory's times. Through an fd first (futimes), as the console
 * leaves path-based time changes without effect; utimes when the directory
 * cannot be opened. */
static int scp_dir_times(const char *path, const struct timeval tv[2]) {
#ifdef O_DIRECTORY
  int fd = open(path, O_RDONLY | O_DIRECTORY);
#else
  int fd = open(path, O_RDONLY);
#endif
  if (fd >= 0) {
    int r = futimes(fd, tv);
    (void)close(fd);
    if (r == 0) {
      return 0;
    }
  }
  return utimes(path, tv);
}

/* "D<mode> 0 <name>" (cp is past the 'D'): create the directory, or reuse
 * an existing one, at targ/name (targ itself when targ is not a directory),
 * reply, and receive its contents until the matching E. As OpenSSH's sink:
 * a created directory is made owner-rwx so its contents can go in and gets
 * its mode after them; an existing one has its mode changed only with -p.
 * The times of a preceding T are applied after the E. Those last two steps
 * are not reported: the E has already been answered. An error reply to the
 * D makes the peer skip the directory's contents. */
static void scp_sink_dir(struct scp *s, const char *targ, int targisdir,
                         const char *cp) {
  unsigned mode;
  unsigned long long size;
  const char *name;
  if (scp_parse_record(s, cp, &mode, &size, &name) != 0) {
    return;
  }
  /* the T before this D is its own; the contents start without one */
  int settimes = s->have_times;
  struct timeval tv[2] = {s->times[0], s->times[1]};
  s->have_times = 0;

  char np[PATH_MAX];
  if (scp_join(targ, targisdir, name, np, sizeof(np)) != 0) {
    scp_err(s, 0, "%s: %s", name, strerror(ENAMETOOLONG));
    return;
  }
  if (s->depth >= SCP_MAX_DEPTH) {
    scp_err(s, 0, "%s: directories nested too deeply", np);
    return;
  }

  if (!s->pflag) {
    mode &= 0777;
  }
  int setmode = s->pflag;
  mode_t final = (mode_t)mode;
  struct stat st;
  if (stat(np, &st) == 0) {
    if (!S_ISDIR(st.st_mode)) {
      scp_err(s, 0, "%s: %s", np, strerror(ENOTDIR));
      return;
    }
    if (s->pflag) {
      (void)chmod(np, (mode_t)mode);
    }
  } else {
    if (mkdir(np, (mode_t)(mode | S_IRWXU)) != 0) {
      scp_err(s, 0, "%s: %s", np, strerror(errno));
      return;
    }
    setmode = 1;
    if (!s->pflag) {
      /* the sent mode less the umask, which mkdir applied (it is not read
       * with umask(): that would race other session threads). Only the
       * owner bits added above are taken off again. */
      if (stat(np, &st) == 0) {
        final = (st.st_mode & 07777) & ((mode_t)mode | ~(mode_t)S_IRWXU);
      } else {
        setmode = 0;
      }
    }
  }
  scp_ok(s);

  s->depth++;
  scp_sink_loop(s, np);
  s->depth--;

  if (settimes) {
    (void)scp_dir_times(np, tv);
  }
  if (setmode) {
    (void)chmod(np, final);
  }
}

/* Receive control records into targ until E (leaving this directory) or
 * the peer's EOF. */
static void scp_sink_loop(struct scp *s, const char *targ) {
  struct stat st;
  int targisdir = stat(targ, &st) == 0 && S_ISDIR(st.st_mode);
  char *line = s->line; /* shared: each record is parsed before recursing */
  while (!s->stop) {
    int r = scp_read_line(s, line, sizeof(s->line));
    if (r == 0) {
      return; /* EOF: the normal end */
    }
    if (r == -1) {
      s->errs++; /* lost connection mid-line */
      return;
    }
    if (r == -2) {
      scp_protocol_err(s, "control record too long");
      return;
    }
    switch (line[0]) {
    case '\1': /* an error from the sending side: counted, carry on */
      s->errs++;
      break;
    case '\2': /* a fatal one */
      s->errs++;
      s->stop = 1;
      return;
    case 'E':
      /* leave a directory; at the top level, the end */
      scp_ok(s);
      return;
    case 'T':
      scp_sink_times(s, line + 1);
      break;
    case 'C':
      scp_sink_file(s, targ, targisdir, line + 1);
      break;
    case 'D':
      if (!s->rflag) {
        scp_protocol_err(s, "received directory without -r");
        return;
      }
      scp_sink_dir(s, targ, targisdir, line + 1);
      break;
    default:
      scp_protocol_err(s, "expected control record");
      return;
    }
  }
}

/* The -t side: receive files (and with -r directories) into targ. */
static void scp_sink(struct scp *s, const char *targ) {
  struct stat st;
  int sr = stat(targ, &st);
  int serr = errno;
  if (s->dflag && !(sr == 0 && S_ISDIR(st.st_mode))) {
    /* the target must be an existing directory (several sources) */
    scp_err(s, 0, "%s: %s", targ, strerror(sr != 0 ? serr : ENOTDIR));
    return;
  }
  scp_ok(s);
  scp_sink_loop(s, targ);
}

/* --- paths ------------------------------------------------------------- */

/* Join a relative path to "/", the exec shell's working directory. */
static int scp_abs(const char *p, char *out, size_t cap) {
  int n = snprintf(out, cap, "%s%s", p[0] == '/' ? "" : "/", p);
  return n < 0 || (size_t)n >= cap ? -1 : 0;
}

/* --- source (-f) -------------------------------------------------------- */

/* Read the peer's reply to what we sent, as OpenSSH's response(): 0 for
 * '\0'; -1 for '\1' + text (non-fatal: skip this file, carry on); -2 for
 * '\2' + text, any other byte, or a lost channel (fatal: stop). Errors are
 * counted. */
static int scp_response(struct scp *s) {
  if (!scp_fill(s)) {
    s->errs++;
    s->stop = 1;
    return -2;
  }
  char c = s->buf[s->pos];
  if (c == '\0') {
    s->pos++;
    return 0;
  }
  /* the error text runs to '\n'; a too-long or cut-off one is fatal */
  int r = scp_read_line(s, s->line, sizeof(s->line));
  s->errs++;
  if (c != '\1' || r != 1) {
    s->stop = 1;
    return -2;
  }
  return -1;
}

/* Send one control line in a single write (the Python scp client reads
 * each with one recv and wants nothing after it until it has replied),
 * then read the reply. 0, or as scp_response. */
static int scp_send_record(struct scp *s, const char *fmt, ...) {
  char m[SCP_LINE + 32];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(m, sizeof(m), fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= sizeof(m)) {
    scp_err(s, 0, "control record too long");
    return -1;
  }
  if (scp_write(s, m, (size_t)n) != 0) {
    return -2;
  }
  return scp_response(s);
}

/* With -p: "T<mtime> 0 <atime> 0" for the next C or D, and its reply. */
static int scp_send_times(struct scp *s, const struct stat *st) {
  long long mt = (long long)st->st_mtime, at = (long long)st->st_atime;
  return scp_send_record(s, "T%lld 0 %lld 0\n", mt < 0 ? 0 : mt,
                         at < 0 ? 0 : at);
}

/* Send the open regular file fd (st from its fstat) as "C<mode> <size>
 * <name>" and exactly st_size bytes through the one buffer, then '\0' and
 * read the reply. When the file cannot be read to its size (a read error,
 * or it shrank), the rest is sent as zeros to keep the stream in sync and
 * an error record goes in place of the trailing '\0', as OpenSSH does. */
static void scp_source_file(struct scp *s, int fd, const struct stat *st,
                            const char *path, const char *name) {
  if (s->pflag && scp_send_times(s, st) != 0) {
    return;
  }
  if (scp_send_record(s, "C%04o %lld %s\n",
                      (unsigned)(st->st_mode & (S_ISUID | S_ISGID | 0777)),
                      (long long)st->st_size, name) != 0) {
    return;
  }
  if (s->pos < s->len) {
    /* the peer sent more than its reply; the buffer is needed for data */
    scp_protocol_err(s, "unexpected data after reply");
    return;
  }
  s->pos = s->len = 0;
  int rerr = 0; /* errno of the first failed read: zeros from there on */
  unsigned long long left = (unsigned long long)st->st_size;
  while (left > 0 && !s->stop) {
    size_t k = left < sizeof(s->buf) ? (size_t)left : sizeof(s->buf);
    size_t got = 0;
    while (rerr == 0 && got < k) {
      ssize_t n = read(fd, s->buf + got, k - got);
      if (n < 0 && errno == EINTR) {
        continue;
      }
      if (n <= 0) {
        rerr = n < 0 ? errno : EIO; /* EOF before st_size: it shrank */
        break;
      }
      got += (size_t)n;
    }
    if (got < k) {
      memset(s->buf + got, 0, k - got);
    }
    if (scp_write(s, s->buf, k) != 0) {
      return;
    }
    left -= k;
  }
  if (rerr != 0) {
    scp_err(s, 0, "%s: %s", path, strerror(rerr));
  } else {
    scp_ok(s);
  }
  (void)scp_response(s);
}

static void scp_source_entry(struct scp *s, const char *shown,
                             const char *path, const char *name);

/* Encode name into out (cap bytes) as OpenSSH's source does for a name
 * holding a newline: strnvis(3) with VIS_NL, per OpenBSD's vis.c. A
 * printable ASCII byte, space and tab stay as they are, except '\', which
 * is doubled; 0xa0 is octal (\240); any other byte is '\', then "M" when
 * its top bit is set (and taken off), then "^X" for a control byte (DEL as
 * "^?") or "-c" for a printable one. So a newline is "\^J". 0, or -1 when
 * it does not fit. */
static int scp_vis(const char *name, char *out, size_t cap) {
  size_t o = 0;
  for (const unsigned char *p = (const unsigned char *)name; *p != '\0'; p++) {
    char t[5];
    size_t k = 0;
    unsigned c = *p;
    if (c == '\\') {
      t[k++] = '\\';
      t[k++] = '\\';
    } else if ((c < 0x80 && isgraph((int)c)) || c == ' ' || c == '\t') {
      t[k++] = (char)c;
    } else if (c == 0xa0) {
      t[k++] = '\\';
      t[k++] = '2';
      t[k++] = '4';
      t[k++] = '0';
    } else {
      t[k++] = '\\';
      if (c & 0x80) {
        c &= 0x7f;
        t[k++] = 'M';
      }
      if (c < 0x20 || c == 0x7f) {
        t[k++] = '^';
        t[k++] = c == 0x7f ? '?' : (char)(c + '@');
      } else {
        t[k++] = '-';
        t[k++] = (char)c;
      }
    }
    if (o + k >= cap) {
      return -1;
    }
    memcpy(out + o, t, k);
    o += k;
  }
  out[o] = '\0';
  return 0;
}

/* With -r: send the directory at path as "D<mode> 0 <name>", each entry
 * (. and .. skipped), then "E". shown is the path for messages; st its
 * stat. The directory is opened before D goes out, so one that cannot be
 * read is a single error record and nothing of it is sent. Files go through
 * the single-file path, subdirectories recurse (SCP_MAX_DEPTH deep); what is
 * neither is reported by scp_source_entry and the walk goes on. The DIR
 * handle is closed on every path out. */
static void scp_source_dir(struct scp *s, const char *shown, const char *path,
                           const char *name, const struct stat *st) {
  if (s->depth >= SCP_MAX_DEPTH) {
    scp_err(s, 0, "%s: directory nesting too deep", shown);
    return;
  }
  DIR *d = opendir(path);
  if (d == NULL) {
    scp_err(s, 0, "%s: %s", shown, strerror(errno));
    return;
  }
  s->depth++;
  if ((!s->pflag || scp_send_times(s, st) == 0) &&
      scp_send_record(s, "D%04o 0 %s\n",
                      (unsigned)(st->st_mode & (S_ISUID | S_ISGID | 0777)),
                      name) == 0) {
    struct dirent *de;
    while (!s->stop && (de = readdir(d)) != NULL) {
      if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
        continue;
      }
      char cp[PATH_MAX], cs[PATH_MAX];
      if (snprintf(cp, sizeof(cp), "%s/%s", path, de->d_name) >=
              (int)sizeof(cp) ||
          snprintf(cs, sizeof(cs), "%s/%s", shown, de->d_name) >=
              (int)sizeof(cs)) {
        scp_err(s, 0, "%s/%s: %s", shown, de->d_name, strerror(ENAMETOOLONG));
        continue;
      }
      scp_source_entry(s, cs, cp, de->d_name);
    }
    if (!s->stop) {
      (void)scp_send_record(s, "E\n");
    }
  }
  s->depth--;
  (void)closedir(d);
}

/* Send the file or (with -r) directory at path under the C or D name name.
 * Errors are reported to the peer and the caller carries on. */
static void scp_source_entry(struct scp *s, const char *shown,
                             const char *path, const char *name) {
  /* a newline would end the C or D line early: such a name goes out
   * vis-encoded, as OpenSSH sends it; every other name as it is */
  char enc[PATH_MAX];
  if (strchr(name, '\n') != NULL) {
    if (scp_vis(name, enc, sizeof(enc)) != 0) {
      scp_err(s, 0, "%s: %s", shown, strerror(ENAMETOOLONG));
      return;
    }
    name = enc;
  }

  /* open first and fstat that, so what is sent is what was checked; no
   * blocking on a FIFO (it is refused below as not a regular file) */
  int fd = open(path, O_RDONLY | O_NONBLOCK);
  if (fd < 0) {
    scp_err(s, 0, "%s: %s", shown, strerror(errno));
    return;
  }
  struct stat st;
  if (fstat(fd, &st) != 0) {
    scp_err(s, 0, "%s: %s", shown, strerror(errno));
  } else if (S_ISREG(st.st_mode)) {
    int fl = fcntl(fd, F_GETFL);
    if (fl != -1) {
      (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    scp_source_file(s, fd, &st, shown, name);
  } else if (S_ISDIR(st.st_mode) && s->rflag) {
    (void)close(fd);
    fd = -1;
    scp_source_dir(s, shown, path, name, &st);
  } else {
    scp_err(s, 0, "%s: not a regular file", shown);
  }
  if (fd >= 0) {
    (void)close(fd);
  }
}

/* Send one source path: shown is how the client gave it (for messages),
 * path the absolute one. */
static void scp_source_path(struct scp *s, const char *shown,
                            const char *path) {
  /* the name sent is the last component, trailing slashes dropped */
  char base[PATH_MAX];
  size_t len = strlen(shown);
  while (len > 1 && shown[len - 1] == '/') {
    len--;
  }
  if (len >= sizeof(base)) {
    scp_err(s, 0, "%s: %s", shown, strerror(ENAMETOOLONG));
    return;
  }
  memcpy(base, shown, len);
  base[len] = '\0';
  const char *name = strrchr(base, '/');
  name = (name != NULL && name[1] != '\0') ? name + 1 : base;
  scp_source_entry(s, shown, path, name);
}

/* The -f side: send each path. The peer's sink starts with one '\0'. */
static void scp_source(struct scp *s, int argc, char **argv) {
  if (scp_response(s) == -2) {
    return;
  }
  for (int i = 0; i < argc && !s->stop; i++) {
    char path[PATH_MAX];
    if (scp_abs(argv[i], path, sizeof(path)) != 0) {
      scp_err(s, 0, "%s: %s", argv[i], strerror(ENAMETOOLONG));
      continue;
    }
    scp_source_path(s, argv[i], path);
  }
}

/* --- entry -------------------------------------------------------------- */

int scp_exec(ssh_channel channel, const char *command, int *status) {
  if (command == NULL) {
    return 0;
  }
  size_t cap = strlen(command) + 1;
  char *words = malloc(cap);
  if (words == NULL) {
    return 0;
  }
  char *argv[SCP_MAX_ARGS];
  int argc = scp_split(command, words, cap, argv, SCP_MAX_ARGS);
  if (argc < 1 || strcmp(argv[0], "scp") != 0) {
    free(words);
    return 0;
  }
  int tflag = 0, fflag = 0, rflag = 0, pflag = 0, dflag = 0;
  int i = 1;
  for (; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "--") == 0) {
      i++;
      break;
    }
    if (a[0] != '-' || a[1] == '\0') {
      break;
    }
    for (const char *f = a + 1; *f != '\0'; f++) {
      switch (*f) {
      case 't': tflag = 1; break;
      case 'f': fflag = 1; break;
      case 'r': rflag = 1; break;
      case 'p': pflag = 1; break;
      case 'd': dflag = 1; break;
      case 'v': case 'q': case 'T': case 's': case 'O': break;
      default:
        free(words); /* not an scp server call we know: the shell's */
        return 0;
      }
    }
  }
  if (tflag == fflag) {
    free(words); /* neither, or both: not a server invocation */
    return 0;
  }

  struct scp *s = calloc(1, sizeof(*s));
  if (s == NULL) {
    free(words);
    (void)ssh_channel_write(channel, "\2scp: out of memory\n", 20);
    *status = 1;
    return 1;
  }
  s->ch = channel;
  /* the timeout is set for the transfer only and put back to unset after
   * (nothing else on the session sets one), as the shell's relay does */
  ssh_session session = ssh_channel_get_session(channel);
  long io_s = SCP_IO_TIMEOUT_S;
  if (session != NULL) {
    (void)ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &io_s);
  }
  s->rflag = rflag;
  s->pflag = pflag;
  s->dflag = dflag;

  if (fflag) {
    scp_source(s, argc - i, argv + i);
  } else if (argc - i != 1) {
    scp_err(s, 0, "ambiguous target");
  } else {
    char targ[PATH_MAX];
    if (scp_abs(argv[i], targ, sizeof(targ)) != 0) {
      scp_err(s, 0, "%s: %s", argv[i], strerror(ENAMETOOLONG));
    } else {
      scp_sink(s, targ);
    }
  }
  if (session != NULL) {
    long unset = 0;
    (void)ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &unset);
  }
  *status = s->errs != 0 ? 1 : 0;
  free(s);
  free(words);
  return 1;
}
