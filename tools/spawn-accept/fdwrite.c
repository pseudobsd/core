/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* ITEM-048 #48.3: extra-descriptor sentinel payload.
 *
 * Writes one marker byte (0xC3) to the descriptor number given in
 * argv[1], then the SAME stderr sentinel clean_exit.c uses (spec
 * sections 9 and 11(b): { 0xA5, status }) immediately before `_exit`.
 *
 * The stderr sentinel is the "reached main and exited cleanly" signal:
 * a child that SIGILLs inside the vehicle's post-detach startup before
 * `main()` (the known fd-3 case, docs/spawn-mechanism.md section 9.1.B)
 * never runs this code, so neither byte is ever written -- the driver
 * tells "reached main" apart from "crashed before main" exactly the
 * way case (b) already does, not by inventing a new signal.
 *
 * A missing or malformed argv[1] writes no marker (fd stays -1, the
 * write is skipped) but still writes the stderr sentinel, so a
 * caller-side bug shows up as "reached_main=yes marker=no" rather than
 * a payload crash.
 */
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char *argv[]) {
  int fd = (argc > 1) ? atoi(argv[1]) : -1;
  if (fd >= 0) {
    unsigned char marker = 0xC3;
    (void)write(fd, &marker, 1);
  }
  unsigned char sentinel[2] = { 0xA5, 0x00 };
  (void)write(2, sentinel, sizeof(sentinel));
  _exit(0);
}
