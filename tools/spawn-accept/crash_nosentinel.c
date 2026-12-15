/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* case (g) payload: SIGSEGV, writes nothing anywhere.
 *
 * ITEM-023 sub-item 23.1. NULL-pointer store so the kernel delivers
 * SIGSEGV with no handler installed; the child dies before any stdio
 * byte is written, so the parent sees only whatever raw wait4 shape
 * (or ECHILD) this firmware produces for an uncaught fault.
 */
int main(void) {
  volatile int *p = (int *)0;
  *p = 1;    /* SIGSEGV */
  return 2;  /* unreachable */
}
