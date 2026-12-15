/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* case (g) payload: exit(0), writes nothing anywhere.
 *
 * Used by ITEM-023 sub-item 23.1 to measure the raw wait4 shape of a
 * sentinel-less clean exit on this firmware. Distinct from clean_exit.c
 * (which writes the 0xA5 + 0x00 stderr sentinel); this file writes
 * zero bytes on any fd so the parent sees the exit status alone.
 */
#include <unistd.h>

int main(void) {
  _exit(0);
}
