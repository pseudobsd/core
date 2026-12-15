#ifndef ZSSHD_NC_H
#define ZSSHD_NC_H

/* Argument parsing for the `nc` builtin, split out as a pure function (no I/O,
 * no PS5 calls) so it can be unit-tested on the host, where shell.c does not
 * build. Only the port-probe form is supported: nc -z [-v] [-w secs] host
 * port|lo-hi. */
#define NC_DEFAULT_TIMEOUT 5
#define NC_MAX_TIMEOUT 300

struct nc_args {
  int verbose;      /* -v */
  int timeout;      /* -w secs, 1..NC_MAX_TIMEOUT; NC_DEFAULT_TIMEOUT if absent */
  const char *host; /* points into argv */
  int port_lo;      /* 1..65535 */
  int port_hi;      /* port_lo..65535; equals port_lo for a single port */
};

/* Parse argv (argv[0] is the command name). Returns 0 and fills *out, or -1
 * and sets *err to a static message (no trailing newline). */
int nc_parse(int argc, char **argv, struct nc_args *out, const char **err);

#endif /* ZSSHD_NC_H */
