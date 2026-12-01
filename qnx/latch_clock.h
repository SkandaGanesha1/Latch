/*
 * qnx/latch_clock.h
 *
 * THE MEASUREMENT CLOCK'S RATE: A PLATFORM FACT, NOT A DEFAULT
 * =============================================================
 *
 * WHAT THIS FILE IS FOR
 * ---------------------
 * The supervisor reports its decision latency in NANOSECONDS, and it
 * gets there by converting a cycle delta with the platform's cycle rate:
 *
 *     ns = dcycles * 1e9 / cycles_per_sec
 *
 * On QNX the rate comes out of the syspage
 * (`SYSPAGE_ENTRY(qtime)->cycles_per_sec`).  The old code then said:
 *
 *     if (g_cycles_per_sec == 0) {
 *         g_cycles_per_sec = 1000000000ULL;
 *     }
 *
 * That is a COMPILED-IN DEFAULT substituted for a PLATFORM FACT, and it
 * is substituted at exactly the moment the platform has told the
 * supervisor that it does not know its own clock rate.  Every latency
 * the supervisor reports afterwards is then converted with a rate the
 * platform never claimed -- so the safety measurement is wrong by a
 * factor the operator cannot see, and the error is in the direction
 * that HIDES the miss: a 1 GHz assumption on a 100 MHz part reports a
 * latency 10x SMALLER than the real one.
 *
 * A zero cycle rate is not a slow cycle rate.  It is the absence of a
 * rate, and the honest answer to "how many nanoseconds is this many
 * cycles?" when the rate is unknown is "I do not know".
 *
 * WHY A HEADER
 * ------------
 * The QNX path cannot be exercised off-target: `SYSPAGE_ENTRY` is a QNX
 * macro.  So the DECISION lives here, in a header that both the daemon
 * and a host test compile, and the host test
 * (`qnx/latch_clock_test.c`) walks every row.
 *
 * IT FAILS CLOSED
 * ---------------
 * The ZERO value of the decision enum is a REFUSAL, so a decision
 * variable that was never assigned -- or that was assigned a value this
 * header does not define -- refuses.  There is no default, no fallback
 * and no "assume it worked" path.
 */

#ifndef LATCH_CLOCK_H_
#define LATCH_CLOCK_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

/*
 * THE OUTCOMES.
 *
 * THE ZERO VALUE IS A REFUSAL, ON PURPOSE.  `LATCH_CLOCK_RATE_OK` is
 * deliberately NOT zero, so a decision variable that was never assigned
 * -- and a value this header does not define -- is a refusal rather
 * than an OK.  (The opposite convention, "OK is zero", is tempting and
 * is wrong here: a zeroed variable would then be an OK, which is the
 * opposite of failing closed.)
 */
typedef enum {
    /* The zero value is a REFUSAL: an unassigned decision never starts
     * the supervisor. */
    LATCH_CLOCK_RATE_REFUSE_UNKNOWN = 0,
    /* The platform reported a usable cycle rate. */
    LATCH_CLOCK_RATE_OK             = 1,
} latch_clock_rate_decision_t;

/*
 * THE CLOCK-RATE DECISION.
 *
 * `cycles_per_sec` is the rate the platform reported.  Zero means the
 * platform did not report one, and the supervisor cannot convert a
 * cycle delta into nanoseconds without it -- so it refuses.
 */
static inline latch_clock_rate_decision_t latch_clock_rate_decide(uint64_t cycles_per_sec) {
    return (cycles_per_sec == 0u) ? LATCH_CLOCK_RATE_REFUSE_UNKNOWN
                                  : LATCH_CLOCK_RATE_OK;
}

/* True only for the OK decision.  Every other value -- including a
 * value this header does not define -- is a refusal. */
static inline bool latch_clock_rate_allowed(latch_clock_rate_decision_t decision) {
    return decision == LATCH_CLOCK_RATE_OK;
}

/*
 * THE ERRNO A REFUSAL CARRIES.
 *
 * `EINVAL` for "the platform did not report a clock rate": the value
 * the supervisor was handed is not a usable one.  An unrecognised
 * decision is treated as the refusal too -- the most conservative
 * reading.
 *
 * The success value is spelled 0 rather than `EOK`, because `EOK` is a
 * QNX name and this header is also compiled by a POSIX host test -- and
 * 0 IS what `EOK` is on QNX.
 */
#define LATCH_CLOCK_RATE_OK_ERRNO 0

static inline int latch_clock_rate_errno(latch_clock_rate_decision_t decision) {
    switch (decision) {
    case LATCH_CLOCK_RATE_OK:
        return LATCH_CLOCK_RATE_OK_ERRNO;
    case LATCH_CLOCK_RATE_REFUSE_UNKNOWN:
    default:
        return EINVAL;
    }
}

#endif /* LATCH_CLOCK_H_ */
