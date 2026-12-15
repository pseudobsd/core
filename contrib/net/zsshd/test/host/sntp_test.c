#include "sntp.h"

#include <stdio.h>
#include <string.h>

static int fails = 0;
static int cases = 0;

#define N(a) ((int)(sizeof(a) / sizeof(a[0])))

static void check(const char *name, int cond) {
  cases++;
  if (!cond) {
    printf("FAIL: %s\n", name);
    fails++;
  }
}

static void parse_ok(const char *name, int argc, char **argv, int timeout,
                     const char *host) {
  struct sntp_args a;
  const char *err = NULL;
  int r = sntp_parse(argc, argv, &a, &err);
  check(name, r == 0 && a.timeout == timeout && strcmp(a.host, host) == 0);
}

static void parse_bad(const char *name, int argc, char **argv) {
  struct sntp_args a;
  const char *err = NULL;
  check(name, sntp_parse(argc, argv, &a, &err) != 0 && err != NULL);
}

static struct sntp_ts ts(uint32_t sec, uint32_t frac) {
  struct sntp_ts t;
  t.sec = sec;
  t.frac = frac;
  return t;
}

static void put32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

/* A well-formed reply to a request sent at `sent`. */
static void make_reply(uint8_t *b, struct sntp_ts sent, struct sntp_ts t2,
                       struct sntp_ts t3) {
  memset(b, 0, SNTP_PACKET_LEN);
  b[0] = (0 << 6) | (4 << 3) | 4; /* LI 0, VN 4, mode 4 */
  b[1] = 2;
  put32(b + 24, sent.sec);
  put32(b + 28, sent.frac);
  put32(b + 32, t2.sec);
  put32(b + 36, t2.frac);
  put32(b + 40, t3.sec);
  put32(b + 44, t3.frac);
}

static void reply_bad(const char *name, const uint8_t *b, size_t len,
                      struct sntp_ts sent) {
  struct sntp_ts t2, t3;
  const char *err = NULL;
  check(name, sntp_check_reply(b, len, sent, &t2, &t3, &err) != 0 &&
                  err != NULL);
}

int main(void) {
  /* argument parser */
  char *s[] = {"sntp", "h"};
  char *sw[] = {"sntp", "-w", "2", "h"};
  char *sw_att[] = {"sntp", "-w2", "h"};
  char *wmax[] = {"sntp", "-w", "29", "h"};
  char *none[] = {"sntp"};
  char *nohost[] = {"sntp", "-w", "2"};
  char *extra[] = {"sntp", "h", "i"};
  char *ehost[] = {"sntp", ""};
  char *w0[] = {"sntp", "-w", "0", "h"};
  char *w301[] = {"sntp", "-w", "301", "h"};
  char *w30[] = {"sntp", "-w", "30", "h"};
  char *wabc[] = {"sntp", "-w", "abc", "h"};
  char *wmiss[] = {"sntp", "-w"};
  char *unk[] = {"sntp", "-x", "h"};
  char *unkz[] = {"sntp", "-z", "h"};

  parse_ok("default timeout", N(s), s, SNTP_DEFAULT_TIMEOUT, "h");
  parse_ok("-w secs", N(sw), sw, 2, "h");
  parse_ok("-wN attached", N(sw_att), sw_att, 2, "h");
  parse_ok("-w 29 (max)", N(wmax), wmax, 29, "h");
  check("max timeout under 30 s", SNTP_MAX_TIMEOUT < 30);
  parse_bad("no args", N(none), none);
  parse_bad("no server", N(nohost), nohost);
  parse_bad("extra arg", N(extra), extra);
  parse_bad("empty server", N(ehost), ehost);
  parse_bad("timeout 0", N(w0), w0);
  parse_bad("timeout 30 (silence limit)", N(w30), w30);
  parse_bad("timeout 301", N(w301), w301);
  parse_bad("timeout text", N(wabc), wabc);
  parse_bad("-w no value", N(wmiss), wmiss);
  parse_bad("unknown option", N(unk), unk);
  parse_bad("-z not an option here", N(unkz), unkz);

  /* -S */
  {
    char *sS[] = {"sntp", "-S", "h"};
    char *sSw[] = {"sntp", "-S", "-w", "3", "h"};
    char *swS[] = {"sntp", "-w", "3", "-S", "h"};
    char *sSx[] = {"sntp", "-Sx", "h"};
    char *sSonly[] = {"sntp", "-S"};
    char *sSafter[] = {"sntp", "h", "-S"};
    struct sntp_args a;
    const char *e = NULL;
    check("-S sets set", sntp_parse(N(sS), sS, &a, &e) == 0 && a.set == 1 &&
                             strcmp(a.host, "h") == 0 &&
                             a.timeout == SNTP_DEFAULT_TIMEOUT);
    check("no -S leaves set 0", sntp_parse(N(s), s, &a, &e) == 0 && a.set == 0);
    check("-S -w 3", sntp_parse(N(sSw), sSw, &a, &e) == 0 && a.set == 1 &&
                         a.timeout == 3);
    check("-w 3 -S", sntp_parse(N(swS), swS, &a, &e) == 0 && a.set == 1 &&
                         a.timeout == 3);
    parse_bad("-Sx unknown", N(sSx), sSx);
    parse_bad("-S without server", N(sSonly), sSonly);
    parse_bad("-S after server", N(sSafter), sSafter);
  }

  /* step plausibility: now = 2026-11-01 (1793491200) */
  {
    const int64_t NOW = 1793491200LL;
    const char *e = NULL;
    check("54 min ahead, 12 ms delay: step ok",
          sntp_step_check(-3259123000LL, 12000, NOW, &e) == 0);
    check("54 min behind, 12 ms delay: step ok",
          sntp_step_check(3259123000LL, 12000, NOW, &e) == 0);
    e = NULL;
    check("negative delay refused",
          sntp_step_check(5000000, -1, NOW, &e) != 0 && e != NULL);
    e = NULL;
    check("delay just over 1 s refused",
          sntp_step_check(3259123000LL, SNTP_MAX_STEP_DELAY_US + 1, NOW, &e) !=
                  0 &&
              e != NULL);
    check("delay exactly 1 s, offset 54 min: ok",
          sntp_step_check(3259123000LL, SNTP_MAX_STEP_DELAY_US, NOW, &e) == 0);
    e = NULL;
    check("offset below delay refused",
          sntp_step_check(3000, 12000, NOW, &e) != 0 && e != NULL);
    e = NULL;
    check("negative offset below delay refused",
          sntp_step_check(-11999, 12000, NOW, &e) != 0 && e != NULL);
    check("offset equal to delay ok",
          sntp_step_check(12000, 12000, NOW, &e) == 0);
    check("zero offset, zero delay ok (no-op)",
          sntp_step_check(0, 0, NOW, &e) == 0);
    e = NULL;
    check("target before 2024 refused",
          sntp_step_check(-(NOW - SNTP_MIN_UNIX + 1) * 1000000LL, 0, NOW, &e) !=
                  0 &&
              e != NULL);
    check("target exactly 2024-01-01 ok",
          sntp_step_check(-(NOW - SNTP_MIN_UNIX) * 1000000LL, 0, NOW, &e) == 0);
    e = NULL;
    check("target past NTP era 0 refused",
          sntp_step_check((SNTP_MAX_UNIX - NOW + 1) * 1000000LL, 0, NOW, &e) !=
                  0 &&
              e != NULL);
    check("target at era-0 end ok",
          sntp_step_check((SNTP_MAX_UNIX - NOW) * 1000000LL, 0, NOW, &e) == 0);
    e = NULL;
    check("half-second negative step rounds down across the 2024 floor",
          sntp_step_check(-500000, 0, SNTP_MIN_UNIX, &e) != 0 && e != NULL);
  }

  /* add offset, normalised */
  {
    int64_t os;
    long ou;
    sntp_add_offset(100, 500000, 250000, &os, &ou);
    check("add +0.25 s", os == 100 && ou == 750000);
    sntp_add_offset(100, 900000, 200000, &os, &ou);
    check("add carries into seconds", os == 101 && ou == 100000);
    sntp_add_offset(100, 100000, -200000, &os, &ou);
    check("subtract borrows from seconds", os == 99 && ou == 900000);
    sntp_add_offset(1793491200LL, 0, -3259123456LL, &os, &ou);
    check("54 min back", os == 1793491200LL - 3260 && ou == 876544);
    sntp_add_offset(100, 0, 0, &os, &ou);
    check("zero offset", os == 100 && ou == 0);
    sntp_add_offset(100, 999999, 1, &os, &ou);
    check("999999 + 1 us", os == 101 && ou == 0);
  }

  /* seconds formatter */
  {
    char b[32];
    sntp_format_secs(b, sizeof(b), 3259123456LL, 1);
    check("format +3259.123", strcmp(b, "+3259.123") == 0);
    sntp_format_secs(b, sizeof(b), -3259123456LL, 1);
    check("format -3259.123", strcmp(b, "-3259.123") == 0);
    sntp_format_secs(b, sizeof(b), 12000, 0);
    check("format delay 0.012 unsigned", strcmp(b, "0.012") == 0);
    sntp_format_secs(b, sizeof(b), 999500, 1);
    check("format rounds to +1.000", strcmp(b, "+1.000") == 0);
    sntp_format_secs(b, sizeof(b), -4000, 0);
    check("format -0.004", strcmp(b, "-0.004") == 0);
    sntp_format_secs(b, sizeof(b), 0, 1);
    check("format +0.000", strcmp(b, "+0.000") == 0);
  }

  /* request: LI 0 (bits 7-6), version 4 (5-3), mode 3 (2-0) */
  uint8_t req[SNTP_PACKET_LEN];
  memset(req, 0xAA, sizeof(req));
  sntp_build_request(req, ts(0x01020304u, 0x0A0B0C0Du));
  check("request byte 0 is 0x23", req[0] == 0x23);
  check("request mode 3", (req[0] & 7) == 3);
  check("request version 4", ((req[0] >> 3) & 7) == 4);
  check("request leap 0", (req[0] >> 6) == 0);
  check("request transmit timestamp big-endian",
        req[40] == 1 && req[41] == 2 && req[42] == 3 && req[43] == 4 &&
            req[44] == 0x0A && req[45] == 0x0B && req[46] == 0x0C &&
            req[47] == 0x0D);
  {
    int zero = 1, i;
    for (i = 1; i < 40; i++) {
      if (req[i] != 0) {
        zero = 0;
      }
    }
    check("request other fields zero", zero);
  }

  /* reply validator */
  struct sntp_ts sent = ts(3900000000u, 0x80000000u);
  struct sntp_ts r2 = ts(3900000001u, 0x40000000u);
  struct sntp_ts r3 = ts(3900000001u, 0x50000000u);
  uint8_t rep[SNTP_PACKET_LEN];
  struct sntp_ts g2, g3;
  const char *err = NULL;

  make_reply(rep, sent, r2, r3);
  check("good reply accepted and t2/t3 returned",
        sntp_check_reply(rep, sizeof(rep), sent, &g2, &g3, &err) == 0 &&
            g2.sec == r2.sec && g2.frac == r2.frac && g3.sec == r3.sec &&
            g3.frac == r3.frac);
  make_reply(rep, sent, r2, r3);
  reply_bad("short reply", rep, SNTP_PACKET_LEN - 1, sent);
  make_reply(rep, sent, r2, r3);
  rep[0] = (3 << 6) | (4 << 3) | 4;
  reply_bad("leap indicator 3", rep, sizeof(rep), sent);
  make_reply(rep, sent, r2, r3);
  rep[0] = (0 << 6) | (4 << 3) | 3;
  reply_bad("mode 3 (not server)", rep, sizeof(rep), sent);
  make_reply(rep, sent, r2, r3);
  rep[0] = (0 << 6) | (4 << 3) | 5;
  reply_bad("mode 5 (broadcast)", rep, sizeof(rep), sent);
  make_reply(rep, sent, r2, r3);
  rep[1] = 0;
  reply_bad("stratum 0 (kiss-o'-death)", rep, sizeof(rep), sent);
  make_reply(rep, sent, r2, r3);
  rep[1] = 16;
  reply_bad("stratum 16", rep, sizeof(rep), sent);
  make_reply(rep, sent, r2, r3);
  rep[1] = 1;
  check("stratum 1 accepted",
        sntp_check_reply(rep, sizeof(rep), sent, &g2, &g3, &err) == 0);
  make_reply(rep, sent, r2, r3);
  rep[1] = 15;
  check("stratum 15 accepted",
        sntp_check_reply(rep, sizeof(rep), sent, &g2, &g3, &err) == 0);
  make_reply(rep, ts(sent.sec + 1, sent.frac), r2, r3);
  reply_bad("origin seconds differ", rep, sizeof(rep), sent);
  make_reply(rep, ts(sent.sec, sent.frac + 1), r2, r3);
  reply_bad("origin fraction differs", rep, sizeof(rep), sent);
  make_reply(rep, sent, r2, ts(0, 0));
  reply_bad("zero transmit timestamp", rep, sizeof(rep), sent);

  /* unix -> NTP timestamp */
  {
    struct sntp_ts t = sntp_ts_from_unix(0, 0);
    check("unix epoch is 2208988800", t.sec == 2208988800u && t.frac == 0);
    t = sntp_ts_from_unix(1, 500000000);
    check("unix 1.5 s", t.sec == 2208988801u && t.frac == 0x80000000u);
  }

  /* Offset and delay, hand computed (seconds), base B = 3900000000.
   * Vector 1, server AHEAD by 5 s, 10 ms each way, 1 ms server hold:
   *   t1 = B+0.000, t2 = B+5.010, t3 = B+5.011, t4 = B+0.021
   *   offset = ((5.010 - 0.000) + (5.011 - 0.021)) / 2 = (5.010 + 4.990) / 2
   *          = +5.000;  delay = (0.021 - 0.000) - (5.011 - 5.010) = 0.020
   * Fractions are ms * 2^32 / 1000 truncated, so allow +-10 us. */
  {
    uint32_t B = 3900000000u;
    struct sntp_ts t1 = ts(B, 0);
    struct sntp_ts t2 = ts(B + 5, 42949673u); /* .010 */
    struct sntp_ts t3 = ts(B + 5, 47244640u); /* .011 */
    struct sntp_ts t4 = ts(B, 90194313u);     /* .021 */
    int64_t off, dly;
    sntp_offset_delay(t1, t2, t3, t4, &off, &dly);
    check("positive offset +5.000 s (server ahead)",
          off >= 4999990 && off <= 5000010);
    check("delay 0.020 s", dly >= 19990 && dly <= 20010);
  }
  /* Vector 2, server BEHIND by 3.25 s, 50 ms each way, no hold:
   *   t1 = B+10.000, t2 = t3 = B+6.800, t4 = B+10.100
   *   offset = ((6.800 - 10.000) + (6.800 - 10.100)) / 2
   *          = (-3.200 + -3.300) / 2 = -3.250;  delay = 0.100 - 0 = 0.100 */
  {
    uint32_t B = 3900000000u;
    struct sntp_ts t1 = ts(B + 10, 0);
    struct sntp_ts t2 = ts(B + 6, 0xCCCCCCCDu); /* .800 */
    struct sntp_ts t3 = t2;
    struct sntp_ts t4 = ts(B + 10, 429496730u); /* .100 */
    int64_t off, dly;
    sntp_offset_delay(t1, t2, t3, t4, &off, &dly);
    check("negative offset -3.250 s (server behind)",
          off >= -3250010 && off <= -3249990);
    check("delay 0.100 s", dly >= 99990 && dly <= 100010);
  }
  /* Vector 3, whole seconds, exact: t1=100, t2=t3=101, t4=102.
   *   offset = ((101-100) + (101-102)) / 2 = 0;  delay = 2 - 0 = 2 */
  {
    int64_t off, dly;
    sntp_offset_delay(ts(100, 0), ts(101, 0), ts(101, 0), ts(102, 0), &off,
                      &dly);
    check("zero offset", off == 0);
    check("delay 2 s exact", dly == 2000000);
  }

  if (fails == 0) {
    printf("PASS: sntp (%d cases)\n", cases);
    return 0;
  }
  return 1;
}
