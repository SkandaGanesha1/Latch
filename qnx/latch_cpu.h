/*
 * qnx/latch_cpu.h
 *
 * THE CPU THE SIGNED CONTRACT NAMES MUST EXIST ON THIS PLATFORM
 * ===============================================================
 *
 * WHAT THIS FILE IS FOR
 * ---------------------
 * Two processes in this tree pin themselves to a CPU that the SIGNED
 * contract names:
 *
 *   * the SAFETY SUPERVISOR (`qnx/latchd.c`) pins its decision loop to
 *     `decision.cpu`, and
 *   * the UNPRIVILEGED BRIDGE (`qnx/latch_ingest.c`) pins itself to
 *     `ingest.cpu`.
 *
 * Both of them used to answer "that CPU does not exist here" by MOVING
 * THEMSELVES -- and both reported SUCCESS:
 *
 *     the supervisor:  if (cpu_index >= num_cpu) { cpu_index = 0u; }
 *     the bridge:      if (target_cpu >= num_cpu) {
 *                          target_cpu = (num_cpu > 1u) ? 1u : 0u;
 *                      }
 *
 * That is a COMPILED-IN DEFAULT substituted for SIGNED data, and it is
 * the worst possible default in this tree: CPU 0 is where the safety
 * supervisor runs.  So the bridge, whose entire reason for existing on
 * `_cpu-1` is that it is NOT on `_cpu-0`, could be moved ONTO the
 * supervisor's CPU by a platform that does not have the CPU the contract
 * names -- and the supervisor could move ONTO CPU 0 and report that it
 * had been placed exactly where the contract asked.
 *
 * A silent substitution also HIDES the real fault.  "The contract names
 * a CPU this board does not have" is an integration fault with a name
 * and a fix; "the supervisor is on CPU 0" is a fact that looks fine.
 *
 * WHY A HEADER
 * ------------
 * The QNX path cannot be exercised off-target: `_syspage_ptr`, `RMSK_*`
 * and `ThreadCtl()` are QNX calls.  So the DECISION lives here, in a
 * header that both the supervisor and the bridge compile, and the host
 * test (`qnx/latch_cpu_test.c`) walks every row of the rule.
 *
 * IT FAILS CLOSED
 * ---------------
 * There is exactly one permissive answer -- "the CPU exists" -- and it is
 * not the zero value of a decision enum, because this rule is a BOOLEAN
 * predicate: there is no UNASSIGNED state to guard against.  A platform
 * with no CPUs at all is refused too: there is nothing to pin to.
 */

#ifndef LATCH_CPU_H_
#define LATCH_CPU_H_

#include <stdbool.h>

/*
 * DOES THE SIGNED CPU EXIST HERE?
 *
 * `cpu` is the CPU the SIGNED contract names and `num_cpu` is the number
 * of CPUs this platform has.  The rule is "the CPU must exist here", and
 * it is the SAME rule for the supervisor and for the bridge -- which is
 * why it is written down ONCE.
 *
 * A platform with no CPUs at all is refused: `num_cpu == 0` means there
 * is nothing to pin to, and "the CPU index is less than the number of
 * CPUs" would otherwise be true for a CPU index of 0 on a platform that
 * has no CPU 0.
 */
static inline bool latch_cpu_in_range(unsigned int cpu, unsigned int num_cpu) {
    return (num_cpu > 0u) && (cpu < num_cpu);
}

#endif /* LATCH_CPU_H_ */
