#include "ping.h"

#include <stdio.h>
#include <string.h>

static int fails = 0;
static int cases = 0;

static void ieq(const char *name, long long got, long long want) {
  cases++;
  if (got != want) {
    printf("FAIL: %s: got %lld, want %lld\n", name, got, want);
    fails++;
  }
}

static void seq(const char *name, const char *got, const char *want) {
  cases++;
  if (strcmp(got, want) != 0) {
    printf("FAIL: %s: got '%s', want '%s'\n", name, got, want);
    fails++;
  }
}

static void ok(const char *name, int argc, char **argv, int count, int timeout,
               const char *host) {
  struct ping_args a;
  const char *err = NULL;
  cases++;
  int r = ping_parse(argc, argv, &a, &err);
  if (r != 0 || a.count != count || a.timeout != timeout ||
      strcmp(a.host, host) != 0) {
    printf("FAIL: %s: r=%d err=%s c=%d W=%d host=%s\n", name, r,
           err ? err : "-", a.count, a.timeout, a.host ? a.host : "-");
    fails++;
  }
}

static void bad(const char *name, int argc, char **argv) {
  struct ping_args a;
  const char *err = NULL;
  cases++;
  if (ping_parse(argc, argv, &a, &err) == 0 || err == NULL) {
    printf("FAIL: %s: expected error\n", name);
    fails++;
  }
}

#define N(a) ((int)(sizeof(a) / sizeof(a[0])))

/* Wrap an ICMP message in a 20-byte IPv4 header (as a raw socket delivers). */
static size_t with_ip(uint8_t *out, const uint8_t *icmp, size_t n, int ttl) {
  memset(out, 0, 20);
  out[0] = 0x45;
  out[8] = (uint8_t)ttl;
  out[9] = 1;
  memcpy(out + 20, icmp, n);
  return 20 + n;
}

/* Recompute the ICMP checksum in place. */
static void refresh_cksum(uint8_t *icmp, size_t n) {
  icmp[2] = icmp[3] = 0;
  uint16_t c = ping_cksum(icmp, n);
  icmp[2] = (uint8_t)(c >> 8);
  icmp[3] = (uint8_t)c;
}

int main(void) {
  /* parsing */
  char *d[] = {"ping", "h"};
  ok("defaults", N(d), d, PING_DEFAULT_COUNT, PING_DEFAULT_TIMEOUT, "h");
  char *c[] = {"ping", "-c", "3", "h"};
  ok("-c 3", N(c), c, 3, PING_DEFAULT_TIMEOUT, "h");
  char *c2[] = {"ping", "-c3", "-W", "7", "h"};
  ok("-c3 -W 7", N(c2), c2, 3, 7, "h");
  char *w[] = {"ping", "-W5", "192.0.2.1"};
  ok("-W5", N(w), w, PING_DEFAULT_COUNT, 5, "192.0.2.1");
  char *mx[] = {"ping", "-c", "100", "-W", "10", "h"};
  ok("max bounds", N(mx), mx, 100, 10, "h");
  char *e0[] = {"ping"};
  bad("no host", N(e0), e0);
  char *e1[] = {"ping", "-c", "0", "h"};
  bad("count 0", N(e1), e1);
  char *e2[] = {"ping", "-c", "101", "h"};
  bad("count 101", N(e2), e2);
  char *e3[] = {"ping", "-W", "0", "h"};
  bad("timeout 0", N(e3), e3);
  char *e4[] = {"ping", "-W", "11", "h"};
  bad("timeout 11", N(e4), e4);
  char *e5[] = {"ping", "-c", "x", "h"};
  bad("count text", N(e5), e5);
  char *e6[] = {"ping", "-c"};
  bad("-c no arg", N(e6), e6);
  char *e7[] = {"ping", "-x", "h"};
  bad("unknown option", N(e7), e7);
  char *e8[] = {"ping", "a", "b"};
  bad("two hosts", N(e8), e8);
  char *e9[] = {"ping", "-c", "-1", "h"};
  bad("negative count", N(e9), e9);

  /* checksum: RFC 1071 example words 0001 f203 f4f5 f6f7 -> ~ddf2 = 220d */
  static const uint8_t rfc[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  ieq("rfc1071", ping_cksum(rfc, sizeof(rfc)), 0x220d);
  static const uint8_t odd[] = {0x01, 0x02, 0x03};
  ieq("odd length", ping_cksum(odd, 3), (uint16_t)~(0x0102 + 0x0300));

  /* echo build */
  uint8_t req[PING_PACKET_MAX];
  ieq("build short cap", (long long)ping_build_echo(req, 10, 1, 1), 0);
  ieq("build len", (long long)ping_build_echo(req, sizeof(req), 0x4931, 0x0102),
      PING_PACKET_MAX);
  ieq("type", req[0], 8);
  ieq("id hi", req[4], 0x49);
  ieq("id lo", req[5], 0x31);
  ieq("seq hi", req[6], 0x01);
  ieq("seq lo", req[7], 0x02);
  ieq("request checksum verifies", ping_cksum(req, sizeof(req)), 0);

  /* reply matching */
  uint8_t icmp[PING_PACKET_MAX], pkt[20 + PING_PACKET_MAX + 8];
  int ttl = 0;
  size_t il = 0;
  memcpy(icmp, req, sizeof(icmp));
  icmp[0] = 0; /* echo reply */
  refresh_cksum(icmp, sizeof(icmp));
  size_t pn = with_ip(pkt, icmp, sizeof(icmp), 57);
  ieq("reply matches", ping_match_reply(pkt, pn, 0x4931, 0x0102, &ttl, &il), 1);
  ieq("reply ttl", ttl, 57);
  ieq("reply icmp len", (long long)il, PING_PACKET_MAX);
  ieq("reply, NULL outs",
      ping_match_reply(pkt, pn, 0x4931, 0x0102, NULL, NULL), 1);
  ieq("wrong id", ping_match_reply(pkt, pn, 0x4932, 0x0102, &ttl, &il), 0);
  ieq("wrong seq", ping_match_reply(pkt, pn, 0x4931, 0x0103, &ttl, &il), 0);
  size_t rn = with_ip(pkt, req, sizeof(req), 64);
  ieq("request is not a reply",
      ping_match_reply(pkt, rn, 0x4931, 0x0102, &ttl, &il), 0);
  pn = with_ip(pkt, icmp, sizeof(icmp), 57);
  pkt[20 + 30] ^= 0xff;
  ieq("corrupt payload",
      ping_match_reply(pkt, pn, 0x4931, 0x0102, &ttl, &il), 0);
  pn = with_ip(pkt, icmp, sizeof(icmp), 57);
  pkt[9] = 6;
  ieq("not icmp proto", ping_match_reply(pkt, pn, 0x4931, 0x0102, &ttl, &il),
      0);
  pn = with_ip(pkt, icmp, sizeof(icmp), 57);
  ieq("truncated", ping_match_reply(pkt, 25, 0x4931, 0x0102, &ttl, &il), 0);
  ieq("empty", ping_match_reply(pkt, 0, 0x4931, 0x0102, &ttl, &il), 0);
  /* destination unreachable (type 3) is not a reply */
  memcpy(icmp, req, sizeof(icmp));
  icmp[0] = 3;
  refresh_cksum(icmp, sizeof(icmp));
  pn = with_ip(pkt, icmp, sizeof(icmp), 64);
  ieq("unreachable", ping_match_reply(pkt, pn, 0x4931, 0x0102, &ttl, &il), 0);
  /* IP options: header length 24 */
  memcpy(icmp, req, sizeof(icmp));
  icmp[0] = 0;
  refresh_cksum(icmp, sizeof(icmp));
  memset(pkt, 0, 24);
  pkt[0] = 0x46;
  pkt[8] = 5;
  pkt[9] = 1;
  memcpy(pkt + 24, icmp, sizeof(icmp));
  ieq("ip options",
      ping_match_reply(pkt, 24 + sizeof(icmp), 0x4931, 0x0102, &ttl, &il), 1);

  /* stats and output */
  char b[24], s[200];
  ping_fmt_ms(b, sizeof(b), 1234);
  seq("fmt 1234", b, "1.234");
  ping_fmt_ms(b, sizeof(b), 7);
  seq("fmt 7", b, "0.007");
  ping_fmt_ms(b, sizeof(b), 123456);
  seq("fmt 123456", b, "123.456");
  struct ping_stats st;
  ping_stats_init(&st);
  ping_summary(&st, s, sizeof(s));
  seq("empty summary", s, "0 packets transmitted, 0 received, 0% packet loss\n");
  for (int i = 0; i < 4; i++) {
    ping_stats_sent(&st);
  }
  ping_summary(&st, s, sizeof(s));
  seq("all lost", s, "4 packets transmitted, 0 received, 100% packet loss\n");
  ping_stats_reply(&st, 2000);
  ping_stats_reply(&st, 1000);
  ping_stats_reply(&st, 3500);
  ping_summary(&st, s, sizeof(s));
  seq("partial", s,
      "4 packets transmitted, 3 received, 25% packet loss\n"
      "round-trip min/avg/max = 1.000/2.166/3.500 ms\n");
  ping_summary(&st, s, 20);
  ieq("summary truncates", (long long)strlen(s), 19);

  printf("ping: %d cases, %d failed\n", cases, fails);
  return fails != 0;
}
