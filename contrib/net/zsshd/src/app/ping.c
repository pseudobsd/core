#include "ping.h"

#include <stdio.h>
#include <string.h>

/* Parse a decimal integer in [min, max] occupying all of s. -1 on failure. */
static int parse_num(const char *s, int min, int max) {
  if (s == NULL || *s < '0' || *s > '9') {
    return -1;
  }
  long v = 0;
  for (; *s != '\0'; s++) {
    if (*s < '0' || *s > '9') {
      return -1;
    }
    v = v * 10 + (*s - '0');
    if (v > max) {
      return -1;
    }
  }
  return v < min ? -1 : (int)v;
}

int ping_parse(int argc, char **argv, struct ping_args *out, const char **err) {
  int i = 1;
  memset(out, 0, sizeof(*out));
  out->count = PING_DEFAULT_COUNT;
  out->timeout = PING_DEFAULT_TIMEOUT;
  for (; i < argc && argv[i] != NULL && argv[i][0] == '-' && argv[i][1] != '\0';
       i++) {
    char opt = argv[i][1];
    if (opt != 'c' && opt != 'W') {
      *err = "unknown option";
      return -1;
    }
    const char *val = argv[i][2] != '\0' ? argv[i] + 2 : NULL;
    if (val == NULL) {
      if (i + 1 >= argc) {
        *err = opt == 'c' ? "option -c requires an argument"
                          : "option -W requires an argument";
        return -1;
      }
      val = argv[++i];
    }
    if (opt == 'c') {
      int c = parse_num(val, 1, PING_MAX_COUNT);
      if (c < 0) {
        *err = "bad count (1..100)";
        return -1;
      }
      out->count = c;
    } else {
      int t = parse_num(val, 1, PING_MAX_TIMEOUT);
      if (t < 0) {
        *err = "bad timeout (1..10 seconds)";
        return -1;
      }
      out->timeout = t;
    }
  }
  if (i >= argc || argv[i] == NULL || argv[i][0] == '\0') {
    *err = "missing host";
    return -1;
  }
  if (i + 1 != argc) {
    *err = "too many arguments";
    return -1;
  }
  out->host = argv[i];
  return 0;
}

uint16_t ping_cksum(const void *p, size_t n) {
  const uint8_t *b = p;
  uint32_t s = 0;
  for (; n > 1; n -= 2, b += 2) {
    s += (uint32_t)(b[0] << 8 | b[1]);
  }
  if (n) {
    s += (uint32_t)b[0] << 8;
  }
  while (s >> 16) {
    s = (s & 0xffff) + (s >> 16);
  }
  return (uint16_t)~s;
}

size_t ping_build_echo(uint8_t *buf, size_t cap, uint16_t id, uint16_t seq) {
  if (cap < PING_PACKET_MAX) {
    return 0;
  }
  memset(buf, 0, PING_PACKET_MAX);
  buf[0] = 8; /* echo request */
  buf[4] = (uint8_t)(id >> 8);
  buf[5] = (uint8_t)id;
  buf[6] = (uint8_t)(seq >> 8);
  buf[7] = (uint8_t)seq;
  for (int i = 0; i < PING_PAYLOAD; i++) {
    buf[8 + i] = (uint8_t)(0x10 + i);
  }
  uint16_t c = ping_cksum(buf, PING_PACKET_MAX);
  buf[2] = (uint8_t)(c >> 8);
  buf[3] = (uint8_t)c;
  return PING_PACKET_MAX;
}

int ping_match_reply(const uint8_t *buf, size_t n, uint16_t id, uint16_t seq,
                     int *ttl, size_t *icmp_len) {
  if (n < 20 || (buf[0] >> 4) != 4) {
    return 0;
  }
  size_t ihl = (size_t)(buf[0] & 0x0f) * 4;
  if (ihl < 20 || n < ihl + 8 || buf[9] != 1 /* ICMP */) {
    return 0;
  }
  const uint8_t *icmp = buf + ihl;
  size_t len = n - ihl;
  if (icmp[0] != 0 || icmp[1] != 0) {
    return 0;
  }
  if (icmp[4] != (uint8_t)(id >> 8) || icmp[5] != (uint8_t)id ||
      icmp[6] != (uint8_t)(seq >> 8) || icmp[7] != (uint8_t)seq) {
    return 0;
  }
  if (ping_cksum(icmp, len) != 0) {
    return 0;
  }
  if (ttl != NULL) {
    *ttl = buf[8];
  }
  if (icmp_len != NULL) {
    *icmp_len = len;
  }
  return 1;
}

void ping_stats_init(struct ping_stats *s) { memset(s, 0, sizeof(*s)); }

void ping_stats_sent(struct ping_stats *s) { s->sent++; }

void ping_stats_reply(struct ping_stats *s, long rtt_us) {
  if (rtt_us < 0) {
    rtt_us = 0;
  }
  if (s->received == 0 || rtt_us < s->min_us) {
    s->min_us = rtt_us;
  }
  if (s->received == 0 || rtt_us > s->max_us) {
    s->max_us = rtt_us;
  }
  s->sum_us += rtt_us;
  s->received++;
}

void ping_fmt_ms(char *out, size_t n, long us) {
  if (us < 0) {
    us = 0;
  }
  snprintf(out, n, "%ld.%03ld", us / 1000, us % 1000);
}

void ping_summary(const struct ping_stats *s, char *out, size_t n) {
  int loss = s->sent > 0 ? (int)(100LL * (s->sent - s->received) / s->sent) : 0;
  int w = snprintf(out, n,
                   "%d packets transmitted, %d received, %d%% packet loss\n",
                   s->sent, s->received, loss);
  if (s->received > 0 && w > 0 && (size_t)w < n) {
    char a[24], b[24], c[24];
    ping_fmt_ms(a, sizeof(a), s->min_us);
    ping_fmt_ms(b, sizeof(b), (long)(s->sum_us / s->received));
    ping_fmt_ms(c, sizeof(c), s->max_us);
    snprintf(out + w, n - (size_t)w, "round-trip min/avg/max = %s/%s/%s ms\n", a,
             b, c);
  }
}
