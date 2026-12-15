#ifndef ZSSHD_PING_H
#define ZSSHD_PING_H

#include <stddef.h>
#include <stdint.h>

/* Pure helpers for the `ping` builtin (argument parsing, ICMP echo build and
 * reply matching, rtt statistics), split out with no I/O so they can be unit
 * tested on the host, where shell.c does not build and a raw ICMP socket needs
 * root. The socket loop is in shell.c. */
#define PING_DEFAULT_COUNT 4
#define PING_MAX_COUNT 100
#define PING_DEFAULT_TIMEOUT 2 /* seconds to wait for each reply */
#define PING_MAX_TIMEOUT 10
#define PING_PAYLOAD 56 /* data bytes after the 8-byte ICMP header */
#define PING_PACKET_MAX (8 + PING_PAYLOAD)

struct ping_args {
  int count;        /* -c N, 1..PING_MAX_COUNT */
  int timeout;      /* -W secs, 1..PING_MAX_TIMEOUT */
  const char *host; /* points into argv */
};

/* Parse argv (argv[0] is the command name). Returns 0 and fills *out, or -1
 * and sets *err to a static message (no trailing newline). */
int ping_parse(int argc, char **argv, struct ping_args *out, const char **err);

/* Internet checksum (RFC 1071) of n bytes. */
uint16_t ping_cksum(const void *p, size_t n);

/* Build an ICMP echo request (type 8) with the checksum filled in. Returns
 * its length, PING_PACKET_MAX, or 0 if cap is too small. */
size_t ping_build_echo(uint8_t *buf, size_t cap, uint16_t id, uint16_t seq);

/* Is buf (n bytes as read from a raw IPv4 ICMP socket, IP header first) the
 * echo reply (type 0, code 0) to request id/seq, with a valid checksum? On
 * 1, *ttl is the reply's TTL and *icmp_len the ICMP message length. Anything
 * else (other ICMP, another process's id, a short or corrupt packet) is 0. */
int ping_match_reply(const uint8_t *buf, size_t n, uint16_t id, uint16_t seq,
                     int *ttl, size_t *icmp_len);

struct ping_stats {
  int sent;
  int received;
  long min_us;
  long max_us;
  long long sum_us;
};

void ping_stats_init(struct ping_stats *s);
void ping_stats_sent(struct ping_stats *s);
void ping_stats_reply(struct ping_stats *s, long rtt_us);

/* "1.234" for microseconds (milliseconds with three decimals). */
void ping_fmt_ms(char *out, size_t n, long us);

/* The summary: "N packets transmitted, M received, P% packet loss" and, when
 * M > 0, a second line "round-trip min/avg/max = a/b/c ms". Both end in a
 * newline. */
void ping_summary(const struct ping_stats *s, char *out, size_t n);

#endif /* ZSSHD_PING_H */
