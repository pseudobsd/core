#include "ifconfig.h"

#include <net/if.h>
#include <stdio.h>
#include <string.h>

static const struct {
  unsigned int bit;
  const char *name;
} FLAGS[] = {
    {IFF_UP, "UP"},
    {IFF_BROADCAST, "BROADCAST"},
    {IFF_DEBUG, "DEBUG"},
    {IFF_LOOPBACK, "LOOPBACK"},
    {IFF_POINTOPOINT, "POINTOPOINT"},
    {IFF_RUNNING, "RUNNING"},
    {IFF_NOARP, "NOARP"},
    {IFF_PROMISC, "PROMISC"},
    {IFF_ALLMULTI, "ALLMULTI"},
    {IFF_OACTIVE, "OACTIVE"},
    {IFF_SIMPLEX, "SIMPLEX"},
    {IFF_LINK0, "LINK0"},
    {IFF_LINK1, "LINK1"},
    {IFF_LINK2, "LINK2"},
    {IFF_MULTICAST, "MULTICAST"},
};

void ifconfig_flags_str(unsigned int flags, char *buf, size_t buflen) {
  if (buflen == 0) {
    return;
  }
  int n = snprintf(buf, buflen, "%x<", flags);
  size_t len = n < 0 ? 0 : (size_t)n;
  int first = 1;
  for (size_t i = 0; i < sizeof(FLAGS) / sizeof(FLAGS[0]); i++) {
    if ((flags & FLAGS[i].bit) == 0 || len >= buflen) {
      continue;
    }
    n = snprintf(buf + len, buflen - len, "%s%s", first ? "" : ",",
                 FLAGS[i].name);
    first = 0;
    len += n < 0 ? 0 : (size_t)n;
  }
  if (len < buflen) {
    snprintf(buf + len, buflen - len, ">");
  } else {
    buf[buflen - 1] = '\0';
  }
}

void ifconfig_mask4_str(uint32_t mask_be, char *buf, size_t buflen) {
  const uint8_t *b = (const uint8_t *)&mask_be;
  snprintf(buf, buflen, "0x%02x%02x%02x%02x", b[0], b[1], b[2], b[3]);
}

int ifconfig_prefixlen6(const uint8_t mask[16]) {
  int n = 0, i = 0;
  while (i < 16 && mask[i] == 0xff) {
    n += 8;
    i++;
  }
  if (i < 16) {
    uint8_t m = mask[i];
    while (m & 0x80) {
      n++;
      m = (uint8_t)(m << 1);
    }
    if (m != 0) {
      return -1;
    }
    i++;
  }
  for (; i < 16; i++) {
    if (mask[i] != 0) {
      return -1;
    }
  }
  return n;
}

void ifconfig_mac_str(const uint8_t *mac, size_t len, char *buf, size_t buflen) {
  size_t o = 0;
  if (buflen == 0) {
    return;
  }
  buf[0] = '\0';
  for (size_t i = 0; i < len && o + 3 < buflen; i++) {
    int n = snprintf(buf + o, buflen - o, "%s%02x", i ? ":" : "", mac[i]);
    if (n < 0) {
      break;
    }
    o += (size_t)n;
  }
}
