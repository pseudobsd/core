/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Acceptance-matrix payload (b, crash side): deliberate SIGSEGV.
 *
 * Spec section 11 (b): on this console a crashed child is not
 * distinguishable from a clean exit 0 by `wait4` alone -- both yield
 * raw status `0x80`. This payload crashes and writes NO sentinel on
 * stderr, so the driver can tell it apart from clean_exit.c (which
 * writes the sentinel before `_exit`).
 */
int main(void) {
  volatile int *p = (int *)0;
  *p = 1;    /* SIGSEGV */
  return 2;  /* unreachable */
}
