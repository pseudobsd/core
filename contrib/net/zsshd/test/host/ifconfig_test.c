#include "ifconfig.h"

#include <net/if.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
static int cases = 0;

static void seq(const char *name, const char *got, const char *want) {
  cases++;
  if (strcmp(got, want) != 0) {
    printf("FAIL: %s: got '%s', want '%s'\n", name, got, want);
    fails++;
  }
}

static void ieq(const char *name, long long got, long long want) {
  cases++;
  if (got != want) {
    printf("FAIL: %s: got %lld, want %lld\n", name, got, want);
    fails++;
  }
}

int main(void) {
  char b[128];
  unsigned int f = IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_SIMPLEX | IFF_MULTICAST;
  char want[128];
  ifconfig_flags_str(f, b, sizeof(b));
  snprintf(want, sizeof(want), "%x<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>", f);
  seq("flags", b, want);
  ifconfig_flags_str(0, b, sizeof(b));
  seq("flags none", b, "0<>");
  ifconfig_flags_str(IFF_UP | IFF_LOOPBACK, b, sizeof(b));
  snprintf(want, sizeof(want), "%x<UP,LOOPBACK>", IFF_UP | IFF_LOOPBACK);
  seq("flags loopback", b, want);
  /* A small buffer truncates and still terminates. */
  ifconfig_flags_str(f, b, 8);
  ieq("flags trunc len", (long long)strlen(b), 7);
  ifconfig_flags_str(f, b, 1);
  ieq("flags tiny", b[0], 0);

  /* 255.255.255.0 in network byte order. */
  unsigned char m24[4] = {255, 255, 255, 0};
  uint32_t m;
  memcpy(&m, m24, 4);
  ifconfig_mask4_str(m, b, sizeof(b));
  seq("mask4 /24", b, "0xffffff00");
  unsigned char m0[4] = {0, 0, 0, 0};
  memcpy(&m, m0, 4);
  ifconfig_mask4_str(m, b, sizeof(b));
  seq("mask4 /0", b, "0x00000000");

  uint8_t v6[16];
  memset(v6, 0, 16);
  ieq("prefix 0", ifconfig_prefixlen6(v6), 0);
  memset(v6, 0xff, 8);
  ieq("prefix 64", ifconfig_prefixlen6(v6), 64);
  memset(v6, 0xff, 16);
  ieq("prefix 128", ifconfig_prefixlen6(v6), 128);
  memset(v6, 0, 16);
  v6[0] = 0xff;
  v6[1] = 0xe0;
  ieq("prefix 11", ifconfig_prefixlen6(v6), 11);
  v6[1] = 0xa0;
  ieq("prefix non-contiguous", ifconfig_prefixlen6(v6), -1);
  memset(v6, 0, 16);
  v6[15] = 1;
  ieq("prefix stray low bit", ifconfig_prefixlen6(v6), -1);

  uint8_t mac[6] = {0x00, 0x1a, 0x2b, 0xff, 0x0c, 0x5d};
  ifconfig_mac_str(mac, 6, b, sizeof(b));
  seq("mac", b, "00:1a:2b:ff:0c:5d");
  ifconfig_mac_str(mac, 6, b, 6);
  ieq("mac trunc terminated", (long long)strlen(b) < 6, 1);

  printf("ifconfig: %d cases, %d failures\n", cases, fails);
  return fails ? 1 : 0;
}
