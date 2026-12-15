/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* ITEM-034 34.4c: a self-timing twin of exit7.c (same `_exit(7)` status,
 * so its wait4 shape stays comparable to case (a)/(d)'s own exit7.c).
 *
 * 34.4b-live found that `post_spawn_reap` (the driver's post-PT_DETACH
 * `wait_child` reap, right after `do_spawn` has already returned)
 * averages 229 ms/spawn -- 68.8% of the per-spawn total -- entirely
 * outside psshd's own loader code (do_spawn/finish_spawn). The
 * decision-rule's branch (b) asks whether that cost is the TARGET's own
 * startup/run/exit, or the kernel's own process-exit teardown plus the
 * parent's reap latency (the `BUDGET_FD_FILE` warning fires in this
 * exact window on every spawn, one lead).
 *
 * This payload marks three CLOCK_MONOTONIC nanosecond timestamps and
 * writes them as one 24-byte native-endian binary blob to stdout before
 * `_exit(7)`, so the driver (tools/spawn-accept/src/main.rs's
 * `target_startup_cost_one`) can read them back over a captured stdout
 * pipe:
 *   - g_ctor_ns: a `__attribute__((constructor))` mark -- the earliest
 *     userspace hook plain C has (runs from .init_array, before main()).
 *     This is AFTER the clean-room loader's own post-exec-stop work
 *     (dynlib relocate, the entry+58 breakpoint continue/wait-for-trap,
 *     detach -- all already measured as finish_spawn's own named
 *     segments, inside do_spawn, not post_spawn_reap).
 *   - main_ns: main() entry.
 *   - pre_exit_ns: immediately before `_exit(7)`.
 *
 * ctor_to_main (init_array/static init) and main_to_exit (this payload
 * does no real work, so this floor should be near zero) together give
 * target_total = pre_exit_ns - g_ctor_ns: the target's OWN measured
 * userspace cost. Whatever is left of post_spawn_reap once that is
 * subtracted is a lower bound on kernel exit-teardown + the parent's
 * wait_child poll latency -- NOT on this crate's own code, since
 * do_spawn has already returned by the time post_spawn_reap's window
 * starts.
 *
 * Does NOT capture: time before the constructor fires (whatever happens
 * between PT_DETACH and the first .init_array entry -- Inferred small,
 * not measured here) or time after `_exit(7)`'s syscall returns to the
 * kernel (the kernel's own teardown, by definition unobservable from
 * user space). Both gaps land in "the remainder of post_spawn_reap",
 * not in target_total, so target_total is a lower bound on the target's
 * own true cost and the derived kernel+reap remainder is an upper bound
 * on the kernel+reap cost -- stated this way (not claimed exact) in the
 * item/docs write-up.
 */
#include <unistd.h>
#include <time.h>
#include <stdint.h>

static int64_t mono_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static int64_t g_ctor_ns;

__attribute__((constructor))
static void mark_ctor(void) {
  g_ctor_ns = mono_ns();
}

int main(void) {
  int64_t main_ns = mono_ns();
  int64_t pre_exit_ns = mono_ns();
  int64_t marks[3] = { g_ctor_ns, main_ns, pre_exit_ns };
  (void)write(1, marks, sizeof(marks));
  _exit(7);
}
