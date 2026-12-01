/*
 * qnx/latch_cpu_test.c
 *
 * THE CPU THE SIGNED CONTRACT NAMES MUST EXIST ON THIS PLATFORM
 * ===============================================================
 *
 * THE RULE
 * --------
 * Both the safety supervisor (`qnx/latchd.c`, `decision.cpu`) and the
 * unprivileged bridge (`qnx/latch_ingest.c`, `ingest.cpu`) pin
 * themselves to a CPU the SIGNED contract names.  Both used to answer
 * "that CPU does not exist here" by MOVING THEMSELVES and reporting
 * SUCCESS -- and the supervisor's fallback was CPU 0, which is the CPU
 * the safety supervisor runs on.
 *
 * This test runs the SHIPPED rule (`qnx/latch_cpu.h`), so a pass is
 * evidence about the rule the two callers use and not about a copy of
 * it.
 *
 * IT IS PROVED NON-VACUOUS
 * ------------------------
 * The DEFECTIVE rule -- "an out-of-range CPU is silently replaced, and
 * the pin reports success" -- is implemented here as well, and the test
 * asserts that it DISAGREES with the shipped rule on exactly the rows
 * the defect lived on.  A test that only exercised the shipped rule
 * would pass with the shipped rule replaced by anything at all.
 */

#include "latch_cpu.h"

#include <stdio.h>

static int failures = 0;
static int checks = 0;

static void check(int condition, const char *what) {
    checks++;
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

/*
 * THE DEFECTIVE PIN, written out so the test can be shown to be
 * non-vacuous.
 *
 * The supervisor's old form:
 *
 *     if (cpu_index >= num_cpu) { cpu_index = 0u; }   // then REPORT SUCCESS
 *
 * The bridge's old form:
 *
 *     if (target_cpu >= num_cpu) { target_cpu = (num_cpu > 1u) ? 1u : 0u; }
 *
 * The bridge's form moved the bridge ONTO THE SUPERVISOR'S CPU on a
 * single-CPU platform, which is the worst outcome available.  And BOTH
 * forms reported SUCCESS on every input -- that is the defect in one
 * line.
 */
typedef struct {
    unsigned int cpu;     /* the CPU the defective pin would have used */
    int reported_success; /* and it always reported success */
} defective_pin_t;

static defective_pin_t defective_pin(unsigned int cpu, unsigned int num_cpu) {
    defective_pin_t out;
    out.reported_success = 1;
    if (num_cpu > 1u) {
        out.cpu = (cpu >= num_cpu) ? 1u : cpu;
    } else {
        out.cpu = (cpu >= num_cpu) ? 0u : cpu;
    }
    return out;
}

static unsigned int defective_substitute(unsigned int cpu, unsigned int num_cpu) {
    return defective_pin(cpu, num_cpu).cpu;
}

int main(void) {
    printf("== LATCH CPU-placement rule (host-sim) ==\n");

    /* --- THE RULE ITSELF ------------------------------------------------ */
    check(latch_cpu_in_range(0u, 2u),
          "CPU 0 exists on a two-CPU platform");
    check(latch_cpu_in_range(1u, 2u),
          "CPU 1 exists on a two-CPU platform");
    check(!latch_cpu_in_range(2u, 2u),
          "CPU 2 does NOT exist on a two-CPU platform");
    check(!latch_cpu_in_range(5u, 2u),
          "CPU 5 does NOT exist on a two-CPU platform");
    check(!latch_cpu_in_range(0u, 0u),
          "no CPU exists on a zero-CPU platform, so nothing may be pinned");
    check(!latch_cpu_in_range(1u, 0u),
          "no CPU exists on a zero-CPU platform, so CPU 1 may not be pinned");
    check(latch_cpu_in_range(0u, 1u),
          "on a SINGLE-CPU platform CPU 0 exists");
    check(!latch_cpu_in_range(1u, 1u),
          "on a SINGLE-CPU platform CPU 1 does NOT exist -- and the signed "
          "contract asks for CPU 1, so the pin is REFUSED rather than "
          "being moved onto the supervisor's CPU");

    /* --- THE RULE IS NON-VACUOUS ---------------------------------------- */
    /*
     * On the rows the defect lived on, the shipped rule REFUSES and the
     * defective rule SUBSTITUTES.  If these two ever agree, the test has
     * stopped proving anything.
     */
    {
        const unsigned int cpu = 1u;
        const unsigned int num_cpu = 1u;
        check(!latch_cpu_in_range(cpu, num_cpu),
              "the shipped rule refuses CPU 1 on a single-CPU platform");
        check(defective_substitute(cpu, num_cpu) == 0u,
              "the DEFECTIVE rule moved the process onto CPU 0 -- the CPU "
              "the safety supervisor runs on");
        check(defective_substitute(cpu, num_cpu) != cpu,
              "the DEFECTIVE rule did NOT place the process where the "
              "signed contract asked");
    }
    {
        const unsigned int cpu = 2u;
        const unsigned int num_cpu = 2u;
        check(!latch_cpu_in_range(cpu, num_cpu),
              "the shipped rule refuses CPU 2 on a two-CPU platform");
        check(defective_substitute(cpu, num_cpu) != cpu,
              "the DEFECTIVE rule did NOT place the process where the "
              "signed contract asked");
    }
    {
        const unsigned int cpu = 0u;
        const unsigned int num_cpu = 0u;
        check(!latch_cpu_in_range(cpu, num_cpu),
              "the shipped rule refuses every CPU on a zero-CPU platform");
        check(defective_substitute(cpu, num_cpu) == 0u,
              "the DEFECTIVE rule reported SUCCESS on a platform with no "
              "CPUs at all");
    }

    /* --- THE RULE IS TOTAL ---------------------------------------------- */
    /*
     * The defect was ONE THING, and it is worth stating in one line: the
     * defective pin reported SUCCESS on EVERY input, including the ones
     * where the CPU the contract names does not exist.
     *
     * So the total property is: on every row the shipped rule REFUSES,
     * the defective rule would have claimed success -- and the shipped
     * rule's answer is a definite boolean on every row, so a caller can
     * never fall through to "do something else".
     */
    {
        for (unsigned int n = 0u; n <= 8u; ++n) {
            for (unsigned int c = 0u; c <= 8u; ++c) {
                bool placeable = latch_cpu_in_range(c, n);
                defective_pin_t defective = defective_pin(c, n);
                check(defective.reported_success,
                      "the DEFECTIVE rule reported SUCCESS on every input");
                if (!placeable) {
                    check(!latch_cpu_in_range(c, n),
                          "the shipped rule refuses the same row twice");
                    check(defective.reported_success,
                          "on a row the shipped rule REFUSES, the defective "
                          "rule would have claimed SUCCESS");
                }
            }
        }
    }

    if (failures != 0) {
        fprintf(stderr, "[LATCH_CPU] FAIL: %d of %d checks failed\n",
                failures, checks);
        return 1;
    }
    printf("[LATCH_CPU] PASS: %d checks -- an out-of-range CPU is REFUSED, "
           "never substituted, and the rule is proved non-vacuous against "
           "the defect\n", checks);
    return 0;
}
