#ifndef ZSSHD_SNTP_H
#define ZSSHD_SNTP_H

#include <stddef.h>
#include <stdint.h>

/* Pure SNTP (RFC 4330) helpers for the `sntp` builtin, split out (no I/O, no
 * PS5 calls) so they can be unit-tested on the host, where shell.c does not
 * build. NTP timestamps are seconds since 1900-01-01 plus a 32-bit binary
 * fraction, era 0 only (valid until 2036-02-07). */
#define SNTP_DEFAULT_TIMEOUT 5
/* Kept under 30 s: builtins run in a child that is killed after 30 s of
 * silence. */
#define SNTP_MAX_TIMEOUT 29
#define SNTP_PACKET_LEN 48

/* Seconds from the NTP epoch (1900) to the Unix epoch (1970). */
#define SNTP_UNIX_OFFSET 2208988800u

struct sntp_ts {
  uint32_t sec;  /* seconds since 1900-01-01 */
  uint32_t frac; /* fraction of a second, units of 2^-32 s */
};

struct sntp_args {
  int timeout;      /* -w secs, 1..SNTP_MAX_TIMEOUT (29); SNTP_DEFAULT_TIMEOUT if absent */
  int set;          /* -S: step the clock by the measured offset, once */
  const char *host; /* points into argv */
};

/* Parse `sntp [-S] [-w secs] <server>` (argv[0] is the command name). Options
 * may come in any order before the server. Returns 0 and fills *out, or -1 and
 * sets *err to a static message (no trailing newline). */
int sntp_parse(int argc, char **argv, struct sntp_args *out, const char **err);

/* Convert a Unix time (sec, nsec in 0..999999999) to an NTP timestamp. */
struct sntp_ts sntp_ts_from_unix(int64_t sec, long nsec);

/* Convert an NTP timestamp to microseconds since 1900-01-01 (rounded down). */
int64_t sntp_ts_to_us(struct sntp_ts ts);

/* Fill buf (SNTP_PACKET_LEN bytes) with a client request: LI 0, version 4,
 * mode 3, everything else zero except the transmit timestamp, which is
 * `xmit` (our t1; the server echoes it back as the origin timestamp). */
void sntp_build_request(uint8_t *buf, struct sntp_ts xmit);

/* Validate a server reply against the request sent with transmit timestamp
 * `sent`. Rejects: short packet, leap indicator 3 (unsynchronised), mode != 4,
 * stratum outside 1..15 (kiss-o'-death is stratum 0), origin timestamp not
 * equal to `sent`, zero transmit timestamp. On success returns 0 and fills
 * *t2 (server receive) and *t3 (server transmit); otherwise returns -1 and
 * sets *err to a static message. */
int sntp_check_reply(const uint8_t *buf, size_t len, struct sntp_ts sent,
                     struct sntp_ts *t2, struct sntp_ts *t3,
                     const char **err);

/* RFC 4330 clock offset and round-trip delay, in microseconds, from t1 (client
 * transmit), t2 (server receive), t3 (server transmit), t4 (client receive):
 *   offset = ((t2 - t1) + (t3 - t4)) / 2   (positive: the server is ahead)
 *   delay  = (t4 - t1) - (t3 - t2) */
void sntp_offset_delay(struct sntp_ts t1, struct sntp_ts t2, struct sntp_ts t3,
                       struct sntp_ts t4, int64_t *offset_us,
                       int64_t *delay_us);

/* Plausibility limits for `sntp -S` (see sntp_step_check).
 * SNTP_MAX_STEP_DELAY_US: a round trip over 1 s is far outside any LAN or
 * sane WAN path (milliseconds to ~300 ms), so the reply is stale or the path is
 * congested; refuse rather than step on it.
 * SNTP_MIN_UNIX / SNTP_MAX_UNIX: the clock is never stepped to before
 * 2024-01-01 00:00:00 UTC (older than this code) or past the end of NTP era 0
 * (2036-02-07 06:28:16 UTC), which the era-0 timestamp maths cannot express. */
#define SNTP_MAX_STEP_DELAY_US 1000000
#define SNTP_MIN_UNIX 1704067200LL
#define SNTP_MAX_UNIX 2085978495LL

/* Decide whether a measured offset is safe to apply as a clock step. The
 * reply has already passed sntp_check_reply. `now_sec` is the current Unix
 * time (seconds) on the local clock. Refuses (returns -1, sets *err):
 *   - delay < 0: t1..t4 are inconsistent (server hold longer than our round
 *     trip), so the timestamps cannot be trusted;
 *   - delay > SNTP_MAX_STEP_DELAY_US: see above;
 *   - |offset| < delay: the offset's error bound is +-delay/2, so the step
 *     would be no more than twice its own uncertainty -- it could move the
 *     clock the wrong way, and a clock already this close needs no step
 *     (a zero offset with zero delay is accepted as a no-op step);
 *   - now_sec + offset outside [SNTP_MIN_UNIX, SNTP_MAX_UNIX].
 * Returns 0 when the step may be applied. */
int sntp_step_check(int64_t offset_us, int64_t delay_us, int64_t now_sec,
                    const char **err);

/* Add offset_us to the time (sec, usec in 0..999999), normalising the result
 * so *out_usec is in 0..999999 (for settimeofday's struct timeval). */
void sntp_add_offset(int64_t sec, long usec, int64_t offset_us,
                     int64_t *out_sec, long *out_usec);

/* Format microseconds as seconds with 3 decimals, rounded to the nearest ms:
 * "+3259.123" / "-0.004" (always signed when `plus`, else a sign only when
 * negative: "0.012"). buf should hold at least 32 bytes. */
void sntp_format_secs(char *buf, size_t n, int64_t us, int plus);

#endif /* ZSSHD_SNTP_H */
