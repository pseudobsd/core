/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Acceptance-matrix payload (a): exit with status 7.
 *
 * Spec section 11 (a): "A payload that calls `exit(7)` returns raw
 * `wait4` status equal to `WEXITSTATUS(7)`". No argv or env parsing,
 * no status-byte protocol; a non-zero exit code is distinguishable from
 * the console's `0x80` exit-0 quirk by `wait4` alone.
 */
#include <unistd.h>

int main(void) {
  _exit(7);
}
