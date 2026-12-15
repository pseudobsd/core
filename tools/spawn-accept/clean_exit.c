/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Acceptance-matrix payload (b, clean side): exit(0) with a sentinel.
 *
 * Spec sections 9 and 11 (b): to tell a crash from exit(0) on this
 * firmware the loader/payload use a status-byte protocol on stderr --
 * the payload writes { 0xA5, status_code } immediately before `_exit`.
 * The driver reads stderr and treats the last two bytes as the status
 * marker.
 */
#include <unistd.h>

int main(void) {
  unsigned char msg[2] = { 0xA5, 0x00 };
  (void)write(2, msg, sizeof(msg));
  _exit(0);
}
