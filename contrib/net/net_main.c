/* SPDX-License-Identifier: MIT */
/*
 * net -- PseudoBSD's network commands as one multicall program (#167): ifconfig, nc, ping,
 * sntp. Dispatches on the basename of argv[0] (the install makes one copy per name), or on
 * argv[1] when run as `net <name> args...`.
 *
 * REUSE, NOT A REWRITE: the pure parsing/formatting code is zsshd's own C, unchanged, under
 * zsshd/ (MIT, see zsshd/README and zsshd/LICENSE.zftpd). The command bodies below
 * (ifc_*, cmd_ifconfig, nc_try_port, cmd_nc, ping_*, cmd_ping, sntp_*, cmd_sntp and the two
 * small connect helpers) are copied from zsshd's src/app/shell.c (commit named in
 * zsshd/README) with no edit; only the session output calls differ: zsshd's cprintf, cputs
 * and cerror write to an SSH channel, here they write to stdout and stderr (below). Messages
 * and exit codes are the ones in the copied bodies.
 *
 * scp (167.2) is zsshd's src/app/scp.c unchanged; shim/libssh/ stands in for the eight libssh calls
 * it makes (channel = stdin/stdout). To add a command: add its zsshd source under zsshd/, one entry
 * to NET_CMDS.
 */
#include "ifconfig.h"
#include "nc.h"
#include "ping.h"
#include "scp.h"
#include "sntp.h"

#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* --- output shim: the only difference from shell.c's helpers ------------------------------ */

struct shell_ctx {
  int unused;
};

static void cputs(struct shell_ctx *ctx, const char *s) {
  (void)ctx;
  fputs(s, stdout);
}

static void cprintf(struct shell_ctx *ctx, const char *fmt, ...) {
  (void)ctx;
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stdout, fmt, ap);
  va_end(ap);
}

static void cerror(struct shell_ctx *ctx, const char *fmt, ...) {
  (void)ctx;
  va_list ap;
  va_start(ap, fmt);
  fflush(stdout);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
}

/* --- copied from zsshd src/app/shell.c, unchanged ----------------------------------------- */

/* shell.c 2073-2196: ifc_link_entry, ifc_print, cmd_ifconfig */
/* The AF_LINK entry of interface `name`, or NULL when getifaddrs gave none. */
static const struct ifaddrs *ifc_link_entry(const struct ifaddrs *all,
                                            const char *name) {
  for (const struct ifaddrs *a = all; a != NULL; a = a->ifa_next) {
    if (a->ifa_addr != NULL && a->ifa_addr->sa_family == AF_LINK &&
        strcmp(a->ifa_name, name) == 0) {
      return a;
    }
  }
  return NULL;
}

/* Print one interface: a header line, then its link, IPv4 and IPv6 addresses. */
static void ifc_print(struct shell_ctx *ctx, const struct ifaddrs *all,
                      const struct ifaddrs *first) {
  const char *name = first->ifa_name;
  const struct ifaddrs *link = ifc_link_entry(all, name);
  char fl[160];
  ifconfig_flags_str(first->ifa_flags, fl, sizeof(fl));
  cprintf(ctx, "%s: flags=%s", name, fl);
  if (link != NULL && link->ifa_data != NULL) {
    cprintf(ctx, " mtu %u",
            (unsigned int)((const struct if_data *)link->ifa_data)->ifi_mtu);
  }
  cputs(ctx, "\n");
  if (link != NULL) {
    const struct sockaddr_dl *dl = (const struct sockaddr_dl *)link->ifa_addr;
    if (dl->sdl_alen == 6) {
      char mac[32];
      ifconfig_mac_str((const uint8_t *)LLADDR(dl), dl->sdl_alen, mac,
                       sizeof(mac));
      cprintf(ctx, "\tether %s\n", mac);
    }
  }
  for (const struct ifaddrs *a = all; a != NULL; a = a->ifa_next) {
    if (a->ifa_addr == NULL || strcmp(a->ifa_name, name) != 0) {
      continue;
    }
    char ip[INET6_ADDRSTRLEN];
    if (a->ifa_addr->sa_family == AF_INET) {
      const struct sockaddr_in *sin = (const struct sockaddr_in *)a->ifa_addr;
      if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) == NULL) {
        continue;
      }
      cprintf(ctx, "\tinet %s", ip);
      if (a->ifa_netmask != NULL) {
        char m[16];
        ifconfig_mask4_str(
            ((const struct sockaddr_in *)a->ifa_netmask)->sin_addr.s_addr, m,
            sizeof(m));
        cprintf(ctx, " netmask %s", m);
      }
      if ((a->ifa_flags & IFF_BROADCAST) && a->ifa_broadaddr != NULL &&
          inet_ntop(AF_INET,
                    &((const struct sockaddr_in *)a->ifa_broadaddr)->sin_addr,
                    ip, sizeof(ip)) != NULL) {
        cprintf(ctx, " broadcast %s", ip);
      }
      cputs(ctx, "\n");
    } else if (a->ifa_addr->sa_family == AF_INET6) {
      const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)a->ifa_addr;
      if (inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip)) == NULL) {
        continue;
      }
      cprintf(ctx, "\tinet6 %s", ip);
      if (a->ifa_netmask != NULL) {
        int pl = ifconfig_prefixlen6(
            (const uint8_t *)&((const struct sockaddr_in6 *)a->ifa_netmask)
                ->sin6_addr);
        if (pl >= 0) {
          cprintf(ctx, " prefixlen %d", pl);
        }
      }
      if (sin6->sin6_scope_id != 0) {
        cprintf(ctx, " scopeid 0x%x", (unsigned int)sin6->sin6_scope_id);
      }
      cputs(ctx, "\n");
    }
  }
}

/* ifconfig [-a] [interface]: list interfaces with flags, MTU, link address and
 * IPv4/IPv6 addresses, from getifaddrs(). Read-only; it never changes anything.
 * The formatting helpers are in ifconfig.c. */
static int cmd_ifconfig(int argc, char **argv, struct shell_ctx *ctx) {
  const char *want = NULL;
  for (int a = 1; a < argc; a++) {
    const char *o = argv[a];
    if (strcmp(o, "-a") == 0) {
      continue;
    }
    if (o[0] == '-' || want != NULL) {
      cerror(ctx, "ifconfig: usage: ifconfig [-a] [interface]\n");
      return 1;
    }
    want = o;
  }
  struct ifaddrs *all = NULL;
  if (getifaddrs(&all) != 0) {
    cerror(ctx, "ifconfig: getifaddrs: %s\n", strerror(errno));
    return 1;
  }
  int shown = 0;
  for (const struct ifaddrs *a = all; a != NULL; a = a->ifa_next) {
    int seen = 0;
    for (const struct ifaddrs *b = all; b != a; b = b->ifa_next) {
      if (strcmp(a->ifa_name, b->ifa_name) == 0) {
        seen = 1;
        break;
      }
    }
    if (seen || (want != NULL && strcmp(want, a->ifa_name) != 0)) {
      continue;
    }
    ifc_print(ctx, all, a);
    shown++;
  }
  freeifaddrs(all);
  if (want != NULL && shown == 0) {
    cerror(ctx, "ifconfig: interface %s does not exist\n", want);
    return 1;
  }
  return 0;
}

/* shell.c 2728-2787: load_now_ms, load_wait_writable, connect_timeout */
static long long load_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait until fd is writable or deadline (ms, monotonic) passes. 0 on ready. */
static int load_wait_writable(int fd, long long deadline) {
  for (;;) {
    long long left = deadline - load_now_ms();
    if (left <= 0) {
      errno = ETIMEDOUT;
      return -1;
    }
    struct pollfd p = {.fd = fd, .events = POLLOUT};
    int ready = poll(&p, 1, left > 100 ? 100 : (int)left);
    if (ready > 0) {
      if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        int err = 0;
        socklen_t len = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err) {
          errno = err;
        } else {
          errno = EIO;
        }
        return -1;
      }
      if (p.revents & POLLOUT) {
        return 0;
      }
    } else if (ready < 0 && errno != EINTR) {
      return -1;
    }
  }
}

/* Connect sock to addr, waiting at most ms milliseconds. Leaves sock
 * non-blocking. Returns 0 on success or an errno value. */
static int connect_timeout(int sock, const struct sockaddr *addr,
                           socklen_t addrlen, int ms) {
  int flags = fcntl(sock, F_GETFL, 0);
  if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
    return errno;
  }
  if (connect(sock, addr, addrlen) >= 0) {
    return 0;
  }
  if (errno != EINPROGRESS && errno != EINTR) {
    return errno;
  }
  if (load_wait_writable(sock, load_now_ms() + ms) != 0) {
    return errno;
  }
  int so = 0;
  socklen_t len = sizeof(so);
  if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so, &len) != 0) {
    return errno;
  }
  return so;
}

/* shell.c 2908-2966: nc_try_port, cmd_nc */
/* Try one TCP connect to host:port (all addresses getaddrinfo returns, in
 * order), at most ms per address. Returns 0 on success or an errno value; a
 * resolver failure is returned as EHOSTUNREACH with *gai_msg set. */
static int nc_try_port(const char *host, int port, int ms,
                       const char **gai_msg) {
  char service[8];
  snprintf(service, sizeof(service), "%d", port);
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  struct addrinfo *res = NULL;
  int g = getaddrinfo(host, service, &hints, &res);
  if (g != 0 || res == NULL) {
    *gai_msg = g != 0 ? gai_strerror(g) : "no address";
    return EHOSTUNREACH;
  }
  int err = EHOSTUNREACH;
  for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
    int sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (sock < 0) {
      err = errno;
      continue;
    }
    err = connect_timeout(sock, ai->ai_addr, ai->ai_addrlen, ms);
    close(sock);
    if (err == 0) {
      break;
    }
  }
  freeaddrinfo(res);
  return err;
}

static int cmd_nc(int argc, char **argv, struct shell_ctx *ctx) {
  struct nc_args a;
  const char *perr = NULL;
  if (nc_parse(argc, argv, &a, &perr) != 0) {
    cerror(ctx, "nc: %s\n", perr);
    cerror(ctx, "nc: usage: nc -z [-v] [-w secs] <host> <port|lo-hi>\n");
    return 1;
  }
  int any = 0;
  for (int port = a.port_lo; port <= a.port_hi; port++) {
    const char *gai = NULL;
    int err = nc_try_port(a.host, port, a.timeout * 1000, &gai);
    if (err == 0) {
      any = 1;
      if (a.verbose) {
        cprintf(ctx, "Connection to %s %d port [tcp] succeeded!\n", a.host,
                port);
      }
    } else if (a.verbose) {
      cprintf(ctx, "Connection to %s %d port [tcp] failed: %s\n", a.host, port,
              gai != NULL ? gai : strerror(err));
    }
  }
  return any ? 0 : 1;
}

/* shell.c 2968-3249: ping_*, cmd_ping, sntp_*, cmd_sntp */
static long long ping_now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (long long)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

/* Wait up to deadline_us (ping_now_us time) for the echo reply to id/seq from
 * dst on raw ICMP socket fd. Returns the round trip in microseconds with
 * *ttl set, or -1 on timeout or a socket error. Other ICMP traffic, replies
 * from other hosts and other processes' replies are skipped. */
static long ping_wait_reply(int fd, const struct in_addr *dst, uint16_t id,
                            uint16_t seq, long long t0_us,
                            long long deadline_us, int *ttl) {
  uint8_t buf[512];
  for (;;) {
    long long left = deadline_us - ping_now_us();
    if (left <= 0) {
      return -1;
    }
    struct pollfd pf = {fd, POLLIN, 0};
    int r = poll(&pf, 1, (int)((left + 999) / 1000));
    if (r < 0 && errno == EINTR) {
      continue;
    }
    if (r <= 0) {
      return -1;
    }
    struct sockaddr_in from;
    socklen_t flen = sizeof(from);
    ssize_t n =
        recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      return -1;
    }
    long long t1 = ping_now_us();
    if (from.sin_addr.s_addr == dst->s_addr &&
        ping_match_reply(buf, (size_t)n, id, seq, ttl, NULL)) {
      return (long)(t1 - t0_us);
    }
  }
}

/* ping [-c N] [-W secs] <host>: ICMP echo over a raw socket (the console
 * allows SOCK_RAW/IPPROTO_ICMP as loaded, no credential raise; SOCK_DGRAM ICMP
 * is refused, errno 43). IPv4 only. One request a second, each prints a line
 * when it is answered or times out, so output never goes quiet for longer than
 * -W (at most 10 s) and the silence limit is not reached. Exit 0 if any reply
 * arrived, else 1. The pure parts are in ping.c. */
static int cmd_ping(int argc, char **argv, struct shell_ctx *ctx) {
  struct ping_args a;
  const char *perr = NULL;
  if (ping_parse(argc, argv, &a, &perr) != 0) {
    cerror(ctx, "ping: %s\n", perr);
    cerror(ctx, "ping: usage: ping [-c count] [-W secs] <host>\n");
    return 2;
  }
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  struct addrinfo *res = NULL;
  int g = getaddrinfo(a.host, NULL, &hints, &res);
  if (g != 0 || res == NULL) {
    cerror(ctx, "ping: cannot resolve %s: %s\n", a.host,
           g != 0 ? gai_strerror(g) : "no address");
    return 2;
  }
  struct in_addr dst = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
  freeaddrinfo(res);
  char dstr[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &dst, dstr, sizeof(dstr));

  int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
  if (fd < 0) {
    cerror(ctx, "ping: socket: %s\n", strerror(errno));
    return 2;
  }
  uint16_t id = (uint16_t)getpid();
  struct ping_stats st;
  ping_stats_init(&st);
  cprintf(ctx, "PING %s (%s): %d data bytes\n", a.host, dstr, PING_PAYLOAD);
  for (int i = 1; i <= a.count; i++) {
    uint8_t pkt[PING_PACKET_MAX];
    size_t plen = ping_build_echo(pkt, sizeof(pkt), id, (uint16_t)i);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr = dst;
    long long t0 = ping_now_us();
    ping_stats_sent(&st);
    if (sendto(fd, pkt, plen, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
      cprintf(ctx, "ping: sendto: %s\n", strerror(errno));
    } else {
      int ttl = 0;
      long rtt = ping_wait_reply(fd, &dst, id, (uint16_t)i, t0,
                                 t0 + (long long)a.timeout * 1000000LL, &ttl);
      if (rtt >= 0) {
        char ms[24];
        ping_stats_reply(&st, rtt);
        ping_fmt_ms(ms, sizeof(ms), rtt);
        cprintf(ctx, "%d bytes from %s: icmp_seq=%d ttl=%d time=%s ms\n",
                PING_PACKET_MAX, dstr, i, ttl, ms);
      } else {
        cprintf(ctx, "Request timeout for icmp_seq %d\n", i);
      }
    }
    if (i < a.count) {
      long long rest = t0 + 1000000LL - ping_now_us();
      if (rest > 0) {
        poll(NULL, 0, (int)((rest + 999) / 1000));
      }
    }
  }
  close(fd);
  char sum[160];
  ping_summary(&st, sum, sizeof(sum));
  cprintf(ctx, "--- %s ping statistics ---\n%s", a.host, sum);
  return st.received > 0 ? 0 : 1;
}

/* Format a Unix time as local "YYYY-MM-DD HH:MM:SS.mmm +zzzz". */
static void sntp_fmt_time(char *out, size_t n, time_t t, long usec) {
  struct tm tmv;
  char base[32], zone[8];
  if (localtime_r(&t, &tmv) == NULL ||
      strftime(base, sizeof(base), "%Y-%m-%d %H:%M:%S", &tmv) == 0 ||
      strftime(zone, sizeof(zone), "%z", &tmv) == 0) {
    snprintf(out, n, "%lld.%03ld", (long long)t, usec / 1000);
    return;
  }
  snprintf(out, n, "%s.%03ld %s", base, usec / 1000, zone);
}

/* sntp -S: step CLOCK_REALTIME by the measured offset, once. Nothing runs at
 * start or in the background; the server is always an argument.
 *
 * Privilege: settimeofday(2) is super-user only (EPERM otherwise). The ELF
 * loader gives the payload uid 0 and full caps, but leaves the ucred's prison
 * as it was, and whether that prison refuses PRIV_SETTIMEOFDAY is not known.
 * On EPERM this reports and fails; it does NOT raise credentials. A raise
 * would mean reusing reboot_elevate/reboot_restore around the call: in-process
 * kernel_set_ucred_* writes on the daemon's own (shared, multi-threaded)
 * ucred, with a restore that can itself fail, for a raise (system authid +
 * caps) not shown to be what the settimeofday privilege check looks at. It
 * would also pin `sntp -S` in-process, because sntp runs in a builtin child
 * and that child makes no kernel read or write. That belongs in its own
 * change, after the console shows EPERM. Without the raise, running in the
 * child needs no special case: settimeofday sets the system-wide clock
 * whichever process calls it.
 *
 * Console check for this path (not provable on the host): after `sntp -S
 * <server>`, `sntp <server>` reports an offset under 1 s; `date` matches a
 * reference clock; whether the PS5 Settings date/time screen follows (it may
 * need reopening); `sysctl kern.securelevel` -- at securelevel >= 2 FreeBSD
 * lets settimeofday move the clock at most 1 s per call, so a large step
 * would fail or be clamped there; and the errno on failure (EPERM means the
 * privilege raise above is needed). */
/* The caller has already passed the measurement through sntp_step_check. */
static int sntp_step(struct shell_ctx *ctx, int64_t off) {
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  int64_t ns;
  long nus;
  sntp_add_offset((int64_t)now.tv_sec, now.tv_nsec / 1000, off, &ns, &nus);
  struct timeval tv;
  tv.tv_sec = (time_t)ns;
  tv.tv_usec = (suseconds_t)nus;
  char before[64], after[64], step[32];
  sntp_fmt_time(before, sizeof(before), now.tv_sec, now.tv_nsec / 1000);
  if (settimeofday(&tv, NULL) != 0) {
    int e = errno;
    cerror(ctx, "sntp: settimeofday: %s%s\n", strerror(e),
           e == EPERM ? " (not permitted for this process; clock unchanged)"
                      : " (clock unchanged)");
    return 1;
  }
  struct timespec then;
  clock_gettime(CLOCK_REALTIME, &then);
  sntp_fmt_time(after, sizeof(after), then.tv_sec, then.tv_nsec / 1000);
  sntp_format_secs(step, sizeof(step), off, 1);
  cprintf(ctx, "before: %s\nafter:  %s\nclock stepped by %s s\n", before,
          after, step);
  return 0;
}

/* sntp [-S] [-w secs] <server>: one SNTP exchange over UDP, report the offset
 * and delay; with -S, also step the clock by the offset once (sntp_step). All
 * packet and maths logic is in sntp.c; this is only the I/O. */
static int cmd_sntp(int argc, char **argv, struct shell_ctx *ctx) {
  struct sntp_args a;
  const char *perr = NULL;
  if (sntp_parse(argc, argv, &a, &perr) != 0) {
    cerror(ctx, "sntp: %s\n", perr);
    cerror(ctx, "sntp: usage: sntp [-S] [-w secs] <server>\n");
    return 1;
  }
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  struct addrinfo *res = NULL;
  int g = getaddrinfo(a.host, "123", &hints, &res);
  if (g != 0 || res == NULL) {
    cerror(ctx, "sntp: %s: %s\n", a.host,
           g != 0 ? gai_strerror(g) : "no address");
    return 1;
  }
  char ip[INET6_ADDRSTRLEN] = "?";
  if (res->ai_family == AF_INET) {
    inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, ip,
              sizeof(ip));
  } else if (res->ai_family == AF_INET6) {
    inet_ntop(AF_INET6, &((struct sockaddr_in6 *)res->ai_addr)->sin6_addr, ip,
              sizeof(ip));
  }
  int sock = socket(res->ai_family, SOCK_DGRAM, 0);
  /* connect() on UDP drops datagrams from any other source. */
  if (sock < 0 || connect(sock, res->ai_addr, res->ai_addrlen) != 0) {
    cerror(ctx, "sntp: %s %s: %s\n", a.host, ip, strerror(errno));
    if (sock >= 0) {
      close(sock);
    }
    freeaddrinfo(res);
    return 1;
  }
  freeaddrinfo(res);

  uint8_t pkt[SNTP_PACKET_LEN];
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  struct sntp_ts t1 = sntp_ts_from_unix((int64_t)now.tv_sec, now.tv_nsec);
  sntp_build_request(pkt, t1);
  if (send(sock, pkt, sizeof(pkt), 0) != (ssize_t)sizeof(pkt)) {
    cerror(ctx, "sntp: %s %s: send: %s\n", a.host, ip, strerror(errno));
    close(sock);
    return 1;
  }
  struct pollfd pfd = {.fd = sock, .events = POLLIN, .revents = 0};
  int pr;
  do {
    pr = poll(&pfd, 1, a.timeout * 1000);
  } while (pr < 0 && errno == EINTR);
  if (pr <= 0) {
    cerror(ctx, "sntp: %s %s: %s\n", a.host, ip,
           pr == 0 ? "timed out" : strerror(errno));
    close(sock);
    return 1;
  }
  ssize_t n = recv(sock, pkt, sizeof(pkt), 0);
  int rerr = errno;
  clock_gettime(CLOCK_REALTIME, &now);
  close(sock);
  if (n < 0) {
    cerror(ctx, "sntp: %s %s: recv: %s\n", a.host, ip, strerror(rerr));
    return 1;
  }
  struct sntp_ts t4 = sntp_ts_from_unix((int64_t)now.tv_sec, now.tv_nsec);
  struct sntp_ts t2, t3;
  const char *cerr = NULL;
  if (sntp_check_reply(pkt, (size_t)n, t1, &t2, &t3, &cerr) != 0) {
    cerror(ctx, "sntp: %s %s: reply rejected: %s\n", a.host, ip, cerr);
    return 1;
  }
  int64_t off, dly;
  sntp_offset_delay(t1, t2, t3, t4, &off, &dly);
  char os[32], ds[32];
  sntp_format_secs(os, sizeof(os), off, 1);
  sntp_format_secs(ds, sizeof(ds), dly, 0);
  cprintf(ctx, "offset %s s, delay %s s (%s %s)\n", os, ds, a.host, ip);
  if (!a.set) {
    return 0;
  }
  const char *serr = NULL;
  if (sntp_step_check(off, dly, (int64_t)now.tv_sec, &serr) != 0) {
    cerror(ctx, "sntp: not stepping the clock: %s\n", serr);
    return 1;
  }
  return sntp_step(ctx, off);
}

/* --- scp (167.2): zsshd's scp_exec on stdin/stdout via shim/libssh ---------------------------- */

/* Append a to out as one single-quoted word (' -> '\''), so scp_exec's own splitter reads back
 * exactly argv. Returns 0, or -1 when out (cap bytes) is too small. */
static int scp_quote(char *out, size_t cap, size_t *o, const char *a) {
  size_t need = *o + 3;
  for (const char *c = a; *c != '\0'; c++) {
    need += *c == '\'' ? 4 : 1;
  }
  if (need + 1 > cap) {
    return -1;
  }
  out[(*o)++] = '\'';
  for (const char *c = a; *c != '\0'; c++) {
    if (*c == '\'') {
      memcpy(out + *o, "'\\''", 4);
      *o += 4;
    } else {
      out[(*o)++] = *c;
    }
  }
  out[(*o)++] = '\'';
  out[(*o)++] = ' ';
  return 0;
}

/* scp -t <path> / scp -f <path> [-r -p -d -v ...]: the classic scp server end (what OpenSSH's
 * `scp -O` execs). Only server invocations; this is not a client. Exit 0, or 1 when scp_exec
 * reported any error to the peer (its own status). */
static int cmd_scp(int argc, char **argv, struct shell_ctx *ctx) {
  size_t cap = 64;
  for (int i = 1; i < argc; i++) {
    cap += strlen(argv[i]) * 4 + 4 + 4 * PATH_MAX;
  }
  char *cmd = malloc(cap);
  if (cmd == NULL) {
    cerror(ctx, "scp: out of memory\n");
    return 1;
  }
  size_t o = 0;
  memcpy(cmd, "scp ", 4);
  o = 4;
  /* zsshd's scp.c resolves a relative path against "/" (its exec shell started there). Here the
   * command runs in the user's working directory, so make each relative path absolute against it
   * first: `scp -O f host:` (which execs `scp -t .`) then lands where the user is, not in "/". The
   * words that are paths are the ones after the options, found the way scp_exec finds them. */
  char cwd[PATH_MAX];
  int have_cwd = getcwd(cwd, sizeof(cwd)) != NULL;
  int in_opts = 1;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    char joined[2 * PATH_MAX];
    if (in_opts && strcmp(a, "--") == 0) {
      in_opts = 0; /* the marker itself stays as it is */
    } else if (in_opts && (a[0] != '-' || a[1] == '\0')) {
      in_opts = 0; /* first path word */
      if (have_cwd && a[0] != '/' &&
          snprintf(joined, sizeof(joined), "%s/%s", cwd, a) < (int)sizeof(joined)) {
        a = joined;
      }
    } else if (!in_opts && have_cwd && a[0] != '/' &&
               snprintf(joined, sizeof(joined), "%s/%s", cwd, a) < (int)sizeof(joined)) {
      a = joined;
    }
    if (scp_quote(cmd, cap, &o, a) != 0) {
      free(cmd);
      cerror(ctx, "scp: out of memory\n");
      return 1;
    }
  }
  cmd[o] = '\0';
  /* A peer that closed the pipe must surface as a failed write (scp_exec's status 1), not kill us. */
  signal(SIGPIPE, SIG_IGN);
  int status = 1;
  int handled = scp_exec(net_shim_channel(), cmd, &status);
  free(cmd);
  if (!handled) {
    cerror(ctx, "scp: usage: scp -t|-f [-r] [-p] [-d] [-v] [--] <path>   (server end of scp -O; not a client)\n");
    return 1;
  }
  return status;
}

/* --- dispatch ----------------------------------------------------------------------------- */

struct net_cmd {
  const char *name;
  int (*fn)(int, char **, struct shell_ctx *);
};

static const struct net_cmd NET_CMDS[] = {
    {"ifconfig", cmd_ifconfig},
    {"nc", cmd_nc},
    {"ping", cmd_ping},
    {"scp", cmd_scp},
    {"sntp", cmd_sntp},
};

static int net_run(const char *name, int argc, char **argv) {
  for (size_t i = 0; i < sizeof(NET_CMDS) / sizeof(NET_CMDS[0]); i++) {
    if (strcmp(name, NET_CMDS[i].name) == 0) {
      struct shell_ctx ctx = {0};
      int rc = NET_CMDS[i].fn(argc, argv, &ctx);
      fflush(stdout);
      return rc;
    }
  }
  return -1;
}

int main(int argc, char **argv) {
  /* zsshd's cprintf wrote straight to the channel; line buffering keeps ping's one-line-a-second
   * output live when stdout is a pipe (an exec channel) and not only on a tty. */
  setvbuf(stdout, NULL, _IOLBF, 0);
  const char *base = strrchr(argv[0], '/');
  base = base != NULL ? base + 1 : argv[0];
  int rc = net_run(base, argc, argv);
  if (rc >= 0) {
    return rc;
  }
  if (argc >= 2) {
    rc = net_run(argv[1], argc - 1, argv + 1);
    if (rc >= 0) {
      return rc;
    }
  }
  fputs("usage: net <command> [args]   (or run under the name: ", stderr);
  for (size_t i = 0; i < sizeof(NET_CMDS) / sizeof(NET_CMDS[0]); i++) {
    fprintf(stderr, "%s%s", i ? " " : "", NET_CMDS[i].name);
  }
  fputs(")\n", stderr);
  return 2;
}
