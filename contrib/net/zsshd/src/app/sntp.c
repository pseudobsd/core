#include "sntp.h"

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

int sntp_parse(int argc, char **argv, struct sntp_args *out, const char **err) {
  int i = 1;
  memset(out, 0, sizeof(*out));
  out->timeout = SNTP_DEFAULT_TIMEOUT;
  for (; i < argc && argv[i] != NULL && argv[i][0] == '-' && argv[i][1] != '\0';
       i++) {
    const char *a = argv[i] + 1;
    if (strcmp(a, "S") == 0) {
      out->set = 1;
      continue;
    }
    if (*a != 'w') {
      *err = "unknown option";
      return -1;
    }
    const char *val = a[1] != '\0' ? a + 1 : NULL;
    if (val == NULL) {
      if (i + 1 >= argc) {
        *err = "option -w requires an argument";
        return -1;
      }
      val = argv[++i];
    }
    int t = parse_num(val, 1, SNTP_MAX_TIMEOUT);
    if (t < 0) {
      *err = "bad timeout (1..29 seconds)";
      return -1;
    }
    out->timeout = t;
  }
  if (argc - i != 1 || argv[i] == NULL || argv[i][0] == '\0') {
    *err = "expected <server>";
    return -1;
  }
  out->host = argv[i];
  return 0;
}

struct sntp_ts sntp_ts_from_unix(int64_t sec, long nsec) {
  struct sntp_ts ts;
  ts.sec = (uint32_t)(sec + (int64_t)SNTP_UNIX_OFFSET);
  ts.frac = (uint32_t)(((uint64_t)nsec << 32) / 1000000000u);
  return ts;
}

int64_t sntp_ts_to_us(struct sntp_ts ts) {
  return (int64_t)ts.sec * 1000000 +
         (int64_t)(((uint64_t)ts.frac * 1000000u) >> 32);
}

static void put32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

void sntp_build_request(uint8_t *buf, struct sntp_ts xmit) {
  memset(buf, 0, SNTP_PACKET_LEN);
  buf[0] = (0 << 6) | (4 << 3) | 3; /* LI 0, VN 4, mode 3 (client) */
  put32(buf + 40, xmit.sec);
  put32(buf + 44, xmit.frac);
}

int sntp_check_reply(const uint8_t *buf, size_t len, struct sntp_ts sent,
                     struct sntp_ts *t2, struct sntp_ts *t3,
                     const char **err) {
  if (len < SNTP_PACKET_LEN) {
    *err = "short reply";
    return -1;
  }
  if ((buf[0] >> 6) == 3) {
    *err = "server clock unsynchronised (leap indicator 3)";
    return -1;
  }
  if ((buf[0] & 7) != 4) {
    *err = "reply is not a server-mode packet";
    return -1;
  }
  if (buf[1] < 1 || buf[1] > 15) {
    *err = "bad stratum (kiss-o'-death or unsynchronised)";
    return -1;
  }
  if (get32(buf + 24) != sent.sec || get32(buf + 28) != sent.frac) {
    *err = "origin timestamp does not match our request";
    return -1;
  }
  t3->sec = get32(buf + 40);
  t3->frac = get32(buf + 44);
  if (t3->sec == 0 && t3->frac == 0) {
    *err = "zero transmit timestamp";
    return -1;
  }
  t2->sec = get32(buf + 32);
  t2->frac = get32(buf + 36);
  return 0;
}

void sntp_offset_delay(struct sntp_ts t1, struct sntp_ts t2, struct sntp_ts t3,
                       struct sntp_ts t4, int64_t *offset_us,
                       int64_t *delay_us) {
  int64_t a = sntp_ts_to_us(t1), b = sntp_ts_to_us(t2);
  int64_t c = sntp_ts_to_us(t3), d = sntp_ts_to_us(t4);
  *offset_us = ((b - a) + (c - d)) / 2;
  *delay_us = (d - a) - (c - b);
}

int sntp_step_check(int64_t offset_us, int64_t delay_us, int64_t now_sec,
                    const char **err) {
  if (delay_us < 0) {
    *err = "negative round-trip delay (inconsistent timestamps)";
    return -1;
  }
  if (delay_us > SNTP_MAX_STEP_DELAY_US) {
    *err = "round-trip delay over 1 s";
    return -1;
  }
  int64_t ao = offset_us < 0 ? -offset_us : offset_us;
  if (ao < delay_us) {
    *err = "offset is within the measurement error (smaller than the delay)";
    return -1;
  }
  /* Floor division so a negative remainder rounds toward -infinity. */
  int64_t step_sec = offset_us >= 0 ? offset_us / 1000000
                                    : -((-offset_us + 999999) / 1000000);
  int64_t target = now_sec + step_sec;
  if (target < SNTP_MIN_UNIX || target > SNTP_MAX_UNIX) {
    *err = "new time out of range (before 2024 or past 2036-02-07)";
    return -1;
  }
  return 0;
}

void sntp_add_offset(int64_t sec, long usec, int64_t offset_us,
                     int64_t *out_sec, long *out_usec) {
  int64_t total = (int64_t)usec + offset_us % 1000000;
  int64_t s = sec + offset_us / 1000000;
  if (total < 0) {
    total += 1000000;
    s -= 1;
  } else if (total >= 1000000) {
    total -= 1000000;
    s += 1;
  }
  *out_sec = s;
  *out_usec = (long)total;
}

void sntp_format_secs(char *buf, size_t n, int64_t us, int plus) {
  int64_t a = us < 0 ? -us : us;
  int64_t ms = (a + 500) / 1000;
  const char *sign = us < 0 ? "-" : (plus ? "+" : "");
  snprintf(buf, n, "%s%lld.%03lld", sign, (long long)(ms / 1000),
           (long long)(ms % 1000));
}
