#include "nc.h"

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

static int parse_ports(const char *s, struct nc_args *out) {
  const char *dash = strchr(s, '-');
  if (dash == NULL) {
    int p = parse_num(s, 1, 65535);
    if (p < 0) {
      return -1;
    }
    out->port_lo = out->port_hi = p;
    return 0;
  }
  char lo[8];
  size_t n = (size_t)(dash - s);
  if (n == 0 || n >= sizeof(lo)) {
    return -1;
  }
  memcpy(lo, s, n);
  lo[n] = '\0';
  int a = parse_num(lo, 1, 65535);
  int b = parse_num(dash + 1, 1, 65535);
  if (a < 0 || b < 0 || a > b) {
    return -1;
  }
  out->port_lo = a;
  out->port_hi = b;
  return 0;
}

int nc_parse(int argc, char **argv, struct nc_args *out, const char **err) {
  int zflag = 0;
  int i = 1;
  memset(out, 0, sizeof(*out));
  out->timeout = NC_DEFAULT_TIMEOUT;
  for (; i < argc && argv[i] != NULL && argv[i][0] == '-' && argv[i][1] != '\0';
       i++) {
    const char *a = argv[i] + 1;
    for (; *a != '\0'; a++) {
      if (*a == 'z') {
        zflag = 1;
      } else if (*a == 'v') {
        out->verbose = 1;
      } else if (*a == 'w') {
        const char *val = a[1] != '\0' ? a + 1 : NULL;
        if (val == NULL) {
          if (i + 1 >= argc) {
            *err = "option -w requires an argument";
            return -1;
          }
          val = argv[++i];
        }
        int t = parse_num(val, 1, NC_MAX_TIMEOUT);
        if (t < 0) {
          *err = "bad timeout (1..300 seconds)";
          return -1;
        }
        out->timeout = t;
        break; /* rest of this word was the value */
      } else {
        *err = "unknown option";
        return -1;
      }
    }
  }
  if (!zflag) {
    *err = "only port scan mode is supported; -z is required";
    return -1;
  }
  if (argc - i != 2 || argv[i] == NULL || argv[i][0] == '\0') {
    *err = "expected <host> <port|lo-hi>";
    return -1;
  }
  out->host = argv[i];
  if (parse_ports(argv[i + 1], out) != 0) {
    *err = "bad port (1..65535, or lo-hi with lo <= hi)";
    return -1;
  }
  return 0;
}
