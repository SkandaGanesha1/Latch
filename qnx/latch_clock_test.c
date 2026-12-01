/*
 * qnx/latch_clock_test.c
 *
 * THE MEASUREMENT CLOCK'S RATE: A PLATFORM FACT, NOT A DEFAULT
 * =============================================================
 *
 * THE RULE
 * --------
 * The supervisor converts a cycle delta into nanoseconds with the
 * platform's cycle rate.  The old code answered "the platform reported
 * zero" by ASSUMING 1 GHz -- a compiled-in default substituted for a
 * platform fact, substituted at exactly the moment the platform had said
 * it does not know its own clock rate.  Every latency reported afterwards
 * was then converted with a rate the platform never claimed, and the
 * error was in the direction that HIDES the miss: a 1 GHz assumption on
 * a 100 MHz part reports a latency 10x SMALLER than the real one.
 *
 * This test runs the SHIPPED rule (`qnx/latch_clock.h`), so a pass is
 * evidence about the rule the daemon uses and not about a copy of it.
 *
 * IT IS PROVED NON-VACUOUS
 * ------------------------
 * The DEFECTIVE rule -- "a zero rate becomes 1 GHz" -- is implemented
 * here as well, and the test asserts that it DISAGREES with the shipped
 * rule on exactly the row the defect lived on.  A test that only
 * exercised the shipped rule would pass with the shipped rule replaced
 * by anything at all.
 */

#include "latch_clock.h"

#include <errno.h>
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
 * THE DEFECTIVE RULE: "if the rate is zero, assume 1 GHz".
 */
static uint64_t defective_rate(uint64_t cycles_per_sec) {
    return (cycles_per_sec == 0u) ? 1000000000ULL : cycles_per_sec;
}

int main(void) {
    printf("== LATCH clock-rate rule (host-sim) ==\n");

    /* --- THE RULE ITSELF ------------------------------------------------ */
    check(latch_clock_rate_allowed(latch_clock_rate_decide(1000000000ULL)),
          "a 1 GHz rate is usable");
    check(latch_clock_rate_allowed(latch_clock_rate_decide(1ULL)),
          "a 1 Hz rate is usable -- it is SLOW, not ABSENT");
    check(latch_clock_rate_allowed(latch_clock_rate_decide(UINT64_MAX)),
          "an enormous rate is still a rate");
    check(!latch_clock_rate_allowed(latch_clock_rate_decide(0ULL)),
          "a ZERO rate is NOT usable: it is the absence of a rate, and a "
          "supervisor that cannot convert its own cycle deltas cannot "
          "report a decision latency");

    /* --- THE ZERO VALUE IS A REFUSAL ------------------------------------ */
    check(LATCH_CLOCK_RATE_REFUSE_UNKNOWN == 0,
          "the ZERO value of the decision enum is a REFUSAL, so an "
          "unassigned decision never starts the supervisor");
    check(LATCH_CLOCK_RATE_OK != 0,
          "the OK decision is NOT the zero value");

    /* --- EVERY UNKNOWN DECISION REFUSES --------------------------------- */
    check(!latch_clock_rate_allowed((latch_clock_rate_decision_t)2),
          "a decision value this header does not define is a REFUSAL");
    check(!latch_clock_rate_allowed((latch_clock_rate_decision_t)99),
          "a decision value this header does not define is a REFUSAL");

    /* --- THE ERRNO ------------------------------------------------------ */
    check(latch_clock_rate_errno(LATCH_CLOCK_RATE_OK) == 0,
          "the OK decision carries no error");
    check(latch_clock_rate_errno(LATCH_CLOCK_RATE_REFUSE_UNKNOWN) == EINVAL,
          "the refusal carries EINVAL: the value the supervisor was "
          "handed is not a usable one");
    check(latch_clock_rate_errno((latch_clock_rate_decision_t)99) == EINVAL,
          "an unrecognised decision carries the conservative errno");

    /* --- THE RULE IS NON-VACUOUS ---------------------------------------- */
    /*
     * On the row the defect lived on, the shipped rule REFUSES and the
     * defective rule SUBSTITUTES a rate the platform never claimed.
     */
    {
        const uint64_t reported = 0ULL;
        check(!latch_clock_rate_allowed(latch_clock_rate_decide(reported)),
              "the shipped rule refuses a zero rate");
        check(defective_rate(reported) == 1000000000ULL,
              "the DEFECTIVE rule assumed 1 GHz and would have reported "
              "every latency converted with a rate the platform never "
              "claimed");
        check(defective_rate(reported) != reported,
              "the DEFECTIVE rule did NOT use the rate the platform "
              "reported");
    }

    /* --- THE RATE THE PLATFORM DID REPORT IS USED ----------------------- */
    {
        const uint64_t reported = 100000000ULL; /* a 100 MHz part */
        check(latch_clock_rate_allowed(latch_clock_rate_decide(reported)),
              "the platform's own rate is usable");
        check(defective_rate(reported) == reported,
              "the defective rule agrees with the shipped rule when the "
              "platform DID report a rate -- the defect was only about the "
              "zero case");
    }

    if (failures != 0) {
        fprintf(stderr, "[LATCH_CLOCK] FAIL: %d of %d checks failed\n",
                failures, checks);
        return 1;
    }
    printf("[LATCH_CLOCK] PASS: %d checks -- a zero cycle rate is REFUSED, "
           "never replaced by a default, and the rule is proved non-vacuous "
           "against the defect\n", checks);
    return 0;
}
