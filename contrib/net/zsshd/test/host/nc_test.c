#include "nc.h"

#include <stdio.h>
#include <string.h>

static int fails = 0;
static int cases = 0;

/* Expect success with the given fields. */
static void ok(const char *name, int argc, char **argv, int verbose,
               int timeout, const char *host, int lo, int hi) {
  struct nc_args a;
  const char *err = NULL;
  cases++;
  int r = nc_parse(argc, argv, &a, &err);
  if (r != 0 || a.verbose != verbose || a.timeout != timeout ||
      strcmp(a.host, host) != 0 || a.port_lo != lo || a.port_hi != hi) {
    printf("FAIL: %s: r=%d err=%s v=%d t=%d host=%s %d-%d\n", name, r,
           err ? err : "-", a.verbose, a.timeout, a.host ? a.host : "-",
           a.port_lo, a.port_hi);
    fails++;
  }
}

static void bad(const char *name, int argc, char **argv) {
  struct nc_args a;
  const char *err = NULL;
  cases++;
  if (nc_parse(argc, argv, &a, &err) == 0 || err == NULL) {
    printf("FAIL: %s: expected error\n", name);
    fails++;
  }
}

#define N(a) ((int)(sizeof(a) / sizeof(a[0])))

int main(void) {
  char *z[] = {"nc", "-z", "h", "80"};
  char *zv[] = {"nc", "-zv", "h", "80"};
  char *z_v[] = {"nc", "-z", "-v", "h", "80"};
  char *zw[] = {"nc", "-z", "-w", "2", "h", "80"};
  char *zw_att[] = {"nc", "-z", "-w2", "h", "80"};
  char *zvw[] = {"nc", "-zvw", "7", "1.2.3.4", "9021"};
  char *rng[] = {"nc", "-z", "h", "20-25"};
  char *same[] = {"nc", "-z", "h", "22-22"};
  char *edge[] = {"nc", "-z", "h", "1-65535"};
  char *wmax[] = {"nc", "-z", "-w", "300", "h", "1"};

  ok("-z", N(z), z, 0, 5, "h", 80, 80);
  ok("-zv", N(zv), zv, 1, 5, "h", 80, 80);
  ok("-z -v", N(z_v), z_v, 1, 5, "h", 80, 80);
  ok("-z -w 2", N(zw), zw, 0, 2, "h", 80, 80);
  ok("-w2 attached", N(zw_att), zw_att, 0, 2, "h", 80, 80);
  ok("-zvw 7", N(zvw), zvw, 1, 7, "1.2.3.4", 9021, 9021);
  ok("range", N(rng), rng, 0, 5, "h", 20, 25);
  ok("range lo==hi", N(same), same, 0, 5, "h", 22, 22);
  ok("range full", N(edge), edge, 0, 5, "h", 1, 65535);
  ok("timeout max", N(wmax), wmax, 0, 300, "h", 1, 1);

  char *nz[] = {"nc", "h", "80"};
  char *nzv[] = {"nc", "-v", "h", "80"};
  char *rev[] = {"nc", "-z", "h", "30-20"};
  char *p0[] = {"nc", "-z", "h", "0"};
  char *p65536[] = {"nc", "-z", "h", "65536"};
  char *pabc[] = {"nc", "-z", "h", "abc"};
  char *pdash[] = {"nc", "-z", "h", "-5"};
  char *ptrail[] = {"nc", "-z", "h", "20-"};
  char *pempty[] = {"nc", "-z", "h", ""};
  char *w0[] = {"nc", "-z", "-w", "0", "h", "80"};
  char *w301[] = {"nc", "-z", "-w", "301", "h", "80"};
  char *wabc[] = {"nc", "-z", "-w", "x", "h", "80"};
  char *wmiss[] = {"nc", "-z", "-w"};
  char *unk[] = {"nc", "-z", "-q", "h", "80"};
  char *nohost[] = {"nc", "-z"};
  char *noport[] = {"nc", "-z", "h"};
  char *extra[] = {"nc", "-z", "h", "80", "81"};
  char *ehost[] = {"nc", "-z", "", "80"};
  char *only[] = {"nc"};

  bad("missing -z", N(nz), nz);
  bad("-v without -z", N(nzv), nzv);
  bad("reversed range", N(rev), rev);
  bad("port 0", N(p0), p0);
  bad("port 65536", N(p65536), p65536);
  bad("port text", N(pabc), pabc);
  bad("negative port", N(pdash), pdash);
  bad("open range", N(ptrail), ptrail);
  bad("empty port", N(pempty), pempty);
  bad("timeout 0", N(w0), w0);
  bad("timeout 301", N(w301), w301);
  bad("timeout text", N(wabc), wabc);
  bad("-w no value", N(wmiss), wmiss);
  bad("unknown option", N(unk), unk);
  bad("no host", N(nohost), nohost);
  bad("no port", N(noport), noport);
  bad("extra arg", N(extra), extra);
  bad("empty host", N(ehost), ehost);
  bad("no args", N(only), only);

  if (fails == 0) {
    printf("PASS: nc_parse (%d cases)\n", cases);
    return 0;
  }
  return 1;
}
