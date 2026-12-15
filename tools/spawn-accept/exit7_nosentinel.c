/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* case (g) payload: exit(7), writes nothing anywhere.
 *
 * ITEM-023 sub-item 23.1. The N bits of the raw wait4 shape for a
 * non-zero exit code are what distinguishes exit(N) from exit(0) on
 * this firmware; this file is here so case (g) can confirm that
 * independently of exit7.c (which already writes no stdio output,
 * but is kept under the matrix a/d invocations).
 */
#include <unistd.h>

int main(void) {
  _exit(7);
}
