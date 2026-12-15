/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* case (g) payload: sleep N milliseconds then exit(0), no stdio.
 *
 * ITEM-023 sub-item 23.1. argv[1] is a decimal millisecond count
 * (default 5000 if absent or unparseable). Used to give case (g) a
 * live running child for its kill(SIGKILL) and kill(SIGTERM) sub-rows
 * without carrying hello.elf's full argv/env/cwd echo machinery. No
 * sentinel byte is written on any fd; the child exits silently if it
 * reaches the end of its sleep.
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
  long ms = 5000;
  if (argc >= 2) {
    char *end = NULL;
    long v = strtol(argv[1], &end, 10);
    if (end && *end == 0 && v > 0 && v < 600000) {
      ms = v;
    }
  }
  struct timespec ts;
  ts.tv_sec  = ms / 1000;
  ts.tv_nsec = (ms % 1000) * 1000000L;
  (void)nanosleep(&ts, NULL);
  _exit(0);
}
