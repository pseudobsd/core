#ifndef ZSSHD_IFCONFIG_H
#define ZSSHD_IFCONFIG_H

#include <stddef.h>
#include <stdint.h>

/* Pure formatting helpers for the `ifconfig` builtin, split out (no I/O, no
 * PS5 calls) so they can be unit-tested on the host. */

/* Write the interface flags the way FreeBSD ifconfig does: "<hex>" followed by
 * the names of the set flags in angle brackets, e.g.
 * "8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST>". Truncates safely. */
void ifconfig_flags_str(unsigned int flags, char *buf, size_t buflen);

/* Write an IPv4 netmask (network byte order) as "0xffffff00". */
void ifconfig_mask4_str(uint32_t mask_be, char *buf, size_t buflen);

/* Number of leading one bits in a 16-byte IPv6 netmask, or -1 when the mask is
 * not a contiguous run of ones from the top. */
int ifconfig_prefixlen6(const uint8_t mask[16]);

/* Write a link-layer address as "aa:bb:cc:dd:ee:ff". */
void ifconfig_mac_str(const uint8_t *mac, size_t len, char *buf, size_t buflen);

#endif /* ZSSHD_IFCONFIG_H */
