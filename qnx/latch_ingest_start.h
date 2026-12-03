/*
 * qnx/latch_ingest_start.h
 *
 * THE INGEST'S START-UP CONTRACT: EVERY DECISION FAILS CLOSED
 * ============================================================
 *
 * WHAT THIS FILE IS FOR
 * ---------------------
 * `qnx/latch_ingest.c` is the UNPRIVILEGED bridge between the guest's
 * byte stream and the supervisor's proposal node.  Three things about its
 * start-up are safety properties, and all three of them were defects:
 *
 *   1. WHICH CPU IT PINS ITSELF TO.  The `-c` option was parsed and then
 *      silently overwritten by the manifest's value, so the option was a
 *      LIE: a caller could ask for a CPU and get a different one, with no
 *      diagnostic.  The pin's return value was then DISCARDED
 *      (`(void)latch_ingest_pin_cpu(...)`), so an ingest that could not
 *      bind itself to its CPU started anyway -- UNPINNED, on whatever CPU
 *      the scheduler chose.  The ingest's whole reason for existing on
 *      `_cpu-1` is that it is not on `_cpu-0`, where the safety supervisor
 *      runs.
 *
 *   2. WHETHER IT ACHIEVED THAT PIN AT ALL.  Covered above: the pin's
 *      result was thrown away, so "the bridge could not be placed" was
 *      indistinguishable from "the bridge was placed".
 *
 *   3. WHETHER IT DROPPED THE CUSTOM ABILITY.  The manifest names the
 *      custom ability the bridge must surrender (`paths.ability` is
 *      `latch/actuator` in every shipped contract).  A FAILED
 *      `procmgr_ability_lookup()` was ignored, so the bridge carried on
 *      HOLDING `latch/actuator` -- the ability to move the plant.  The
 *      least-privilege step silently became a no-op, and the failure mode
 *      was an ESCALATION, not a crash.
 *
 * WHY A HEADER
 * ------------
 * The QNX path cannot be exercised off-target: `procmgr_ability()` and
 * `ThreadCtl()` are QNX calls, and the ingest's host-sim build stubs
 * them out.  So the DECISIONS live here, in a header that both the
 * ingest and a host test compile, and the host test
 * (`qnx/latch_ingest_start_test.c`) walks every row.
 *
 * IT FAILS CLOSED
 * ---------------
 * Every decision has exactly one permissive outcome, and it is NOT the
 * zero value: the ZERO value of the decision enum is a REFUSAL, so a
 * decision variable that was never set -- or that was set to something
 * this header does not define -- refuses to start.  There is no default,
 * no fallback and no "assume it worked" path.
 */

#ifndef LATCH_INGEST_START_H_
#define LATCH_INGEST_START_H_

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/*
 * THE CPU-EXISTS RULE IS NOT THE INGEST'S.
 *
 * It is the rule the SAFETY SUPERVISOR needs too (`qnx/latchd.c` pins
 * its decision loop to `decision.cpu`), and two copies of one rule are
 * two sources of truth -- so it lives in `qnx/latch_cpu.h` and both
 * callers include it.  See that header for the measured defect.
 */
#include "latch_cpu.h"

/*
 * 1. THE CPU THE INGEST PINS ITSELF TO.
 *
 * THE SIGNED MANIFEST IS THE AUTHORITY.  Every shipped contract carries
 * `ingest.cpu`, and the ingest's isolation is derived from it: the
 * supervisor runs on `_cpu-0` and the bridge on `_cpu-1`, so the value in
 * the signed contract is what keeps the two apart.
 *
 * The `-c` option is therefore NOT an override.  An override would
 * replace SIGNED data with UNSIGNED data -- the command line of whoever
 * happens to be able to start the process -- and on the target it would
 * also try to move the bridge off the CPU the qvmconf pinned it to
 * (`on -T latch_ingest_t -C 1 ...`).  So `-c` is an ASSERTION: it says
 * "I expect the bridge on CPU N", and a DISAGREEMENT with the signed
 * contract is a REFUSAL, not a silent substitution.
 *
 * That turns the option from a lie into a cross-check, and it is the
 * behaviour that is the same on the target and on the host: a request
 * that contradicts the signed contract stops the bridge everywhere.
 */

/*
 * THE OUTCOMES OF THE START-UP.
 *
 * THE ZERO VALUE IS A REFUSAL, ON PURPOSE.  `LATCH_INGEST_START_ALLOW`
 * is deliberately NOT zero, so a decision variable that was never
 * assigned -- and a value this header does not define -- is a refusal
 * rather than an ALLOW.  (The opposite convention, "ALLOW is zero", is
 * tempting and is wrong here: a zeroed variable would then be an ALLOW,
 * which is the opposite of failing closed.)
 */
typedef enum {
    /* The zero value is a REFUSAL: an unassigned decision never starts
     * the bridge. */
    LATCH_INGEST_START_REFUSE_UNKNOWN = 0,
    /* The start-up may proceed. */
    LATCH_INGEST_START_ALLOW          = 1,
    /* `-c` CONTRADICTS the signed contract's `ingest.cpu`. */
    LATCH_INGEST_START_REFUSE_CPU     = 2,
    /* The CPU pin FAILED: the bridge cannot honour its own placement. */
    LATCH_INGEST_START_REFUSE_PIN     = 3,
    /* The custom-ability LOOKUP FAILED: the bridge cannot establish that
     * it has surrendered `latch/actuator`, so it must not run at all. */
    LATCH_INGEST_START_REFUSE_ABILITY = 4,
    /* The producer TAG is outside the range the wire format can carry.
     * 0 is inside this refusal too, because it is the RESERVED value. */
    LATCH_INGEST_START_REFUSE_TAG     = 5,
    /* The producer TAG was not a whole number at all. */
    LATCH_INGEST_START_REFUSE_TAG_SYNTAX = 6,
} latch_ingest_start_decision_t;

/*
 * THE CPU CHOICE.
 *
 * `asserted` says whether `-c` was given at all, and `agrees` says
 * whether it agreed with the signed contract.  They are kept apart from
 * the decision so the diagnostic can say WHICH case it was -- "no `-c`
 * was given" and "`-c` contradicted the contract" are different
 * operational stories -- while the decision itself stays a single value.
 */
typedef struct {
    /* ALLOW or REFUSE_CPU. */
    latch_ingest_start_decision_t decision;
    /* The CPU the ingest would pin itself to.  Meaningful for ALLOW; for
     * a REFUSAL it is the SIGNED value, because the signed value is the
     * one the ingest would have used.  It is NEVER the option's value:
     * the option is an assertion, not an override. */
    unsigned int cpu;
    /* Was `-c` given at all? */
    bool asserted;
    /* Did it agree with the signed value? */
    bool agrees;
} latch_ingest_cpu_choice_t;

/*
 * THE CPU DECISION.
 *
 * `option_given` is "was `-c` present on the command line"; `option_cpu`
 * is what it said; `signed_cpu` is the manifest's `ingest.cpu`.
 */
static inline latch_ingest_cpu_choice_t latch_ingest_cpu_choose(bool option_given,
                                                                 unsigned int option_cpu,
                                                                 unsigned int signed_cpu) {
    latch_ingest_cpu_choice_t out;
    out.cpu = signed_cpu;
    out.asserted = option_given;
    if (!option_given) {
        out.decision = LATCH_INGEST_START_ALLOW;
        out.agrees = false;
        return out;
    }
    if (option_cpu != signed_cpu) {
        out.decision = LATCH_INGEST_START_REFUSE_CPU;
        out.agrees = false;
        return out;
    }
    out.decision = LATCH_INGEST_START_ALLOW;
    out.cpu = option_cpu;
    out.agrees = true;
    return out;
}

/*
 * 2. AND 3. THE TWO REFUSALS.
 *
 * They are separate decisions because they are separate facts, and the
 * diagnostic that says WHICH one failed is worth more to the next person
 * than the errno is.
 */

/*
 * THE PIN.  `pin_rc` is the ingest's own convention: 0 is success, and
 * anything else is a negative errno.  A pin that did not succeed is
 * fatal -- the bridge starts UNPINNED otherwise, and an unpinned bridge
 * can be scheduled onto the supervisor's CPU.
 */
static inline latch_ingest_start_decision_t latch_ingest_pin_decide(int pin_rc) {
    return (pin_rc == 0) ? LATCH_INGEST_START_ALLOW
                         : LATCH_INGEST_START_REFUSE_PIN;
}

/*
 * THE ABILITY LOOKUP.  `lookup_rc` is the id `procmgr_ability_lookup()`
 * returned: a POSITIVE id means the ability exists and can be dropped;
 * anything else means the lookup FAILED, and the bridge therefore cannot
 * prove it has surrendered the ability.  Continuing would leave the
 * guest's bridge holding `latch/actuator`.
 */
static inline latch_ingest_start_decision_t latch_ingest_ability_decide(int lookup_rc) {
    return (lookup_rc > 0) ? LATCH_INGEST_START_ALLOW
                           : LATCH_INGEST_START_REFUSE_ABILITY;
}

/*
 * 4. THE PRODUCER TAG.
 *
 * `-t` names the producer that owns the session.  It is carried on every
 * v2 frame in a `uint16_t` field (`qnx/latch_protocol.h`), and 0
 * (`LATCH_PRODUCER_TAG_NONE`) is RESERVED: a frame that names no producer
 * must not be able to slip past the lease authority.
 *
 * The parse used to be
 *
 *     producer_tag = (uint16_t)strtoul(optarg, NULL, 10);
 *
 * -- a SILENT NARROWING, with no range check and no parse check at all.
 * Three separate failures hide in that one line:
 *
 *   * `-t 65537` became tag 1 -- the DEFAULT, and the PRODUCTION tag.  A
 *     caller that asked for a FOREIGN producer's tag silently became the
 *     owner, which is the opposite of what was asked for, and the
 *     supervisor would have treated the foreign frames as the owner's;
 *   * `-t -1` became 65535 (strtoul NEGATES, and the cast keeps the low
 *     16 bits), and `-t 99999` became 34463;
 *   * `-t 12abc` became 12, because the end pointer was never checked.
 *
 * So the decision has TWO halves, and they are two different facts:
 *
 *   * the text must name a WHOLE NUMBER -- a leading sign, a leading
 *     space and any trailing garbage are all syntax failures; and
 *   * the number must be inside the range the field can carry.
 *
 * The range is 1 .. 0xFFFF.  The lower bound is 1 because 0 is RESERVED;
 * the upper bound is 0xFFFF because the field is a `uint16_t` and a value
 * that does not fit is a value that cannot be carried.
 *
 * WHY THE PARSE IS HERE AND NOT IN THE CALLER.  The narrowing was a
 * defect in the CALLER's arithmetic, but the RULE is a rule about what
 * the wire format can carry, and the QNX path cannot be exercised
 * off-target -- so the rule lives in the SHIPPED header and the host
 * test runs it, exactly like the CPU rule in `qnx/latch_cpu.h`.
 */
#define LATCH_INGEST_TAG_MIN 1u
#define LATCH_INGEST_TAG_MAX 0xFFFFu

static inline latch_ingest_start_decision_t latch_ingest_tag_decide(const char *text,
                                                                    uint64_t *out_value) {
    if (out_value != NULL) {
        *out_value = 0u;
    }
    if (text == NULL || text[0] == '\0') {
        return LATCH_INGEST_START_REFUSE_TAG_SYNTAX;
    }
    /*
     * ONLY DIGITS.
     *
     * The check is here rather than left to `strtoull()` because
     * `strtoull("-1")` does not return a negative number -- it returns
     * ULLONG_MAX -- so a signed input is the one text whose "value" is
     * not the text at all.  A leading '+', a leading space and a
     * trailing "abc" are refused for the same reason: the operator asked
     * for something the bridge cannot carry, and a bridge that
     * interprets it anyway is a bridge that says one thing and does
     * another.
     */
    for (const char *p = text; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return LATCH_INGEST_START_REFUSE_TAG_SYNTAX;
        }
    }
    errno = 0;
    char *end = NULL;
    const unsigned long long v = strtoull(text, &end, 10);
    if (errno == ERANGE) {
        /* The number does not even fit in 64 bits, so it is certainly
         * outside the 16-bit field.  This is a RANGE failure, not a
         * SYNTAX failure. */
        if (out_value != NULL) {
            *out_value = UINT64_MAX;
        }
        return LATCH_INGEST_START_REFUSE_TAG;
    }
    if (end == text || (end != NULL && *end != '\0')) {
        return LATCH_INGEST_START_REFUSE_TAG_SYNTAX;
    }
    /*
     * The number is reported UN-NARROWED, even when it is refused, so
     * the diagnostic can name the value that was asked for.  A decision
     * that silently reported the truncated value would be the very
     * defect this function exists to remove.
     */
    if (out_value != NULL) {
        *out_value = (uint64_t)v;
    }
    if (v < (unsigned long long)LATCH_INGEST_TAG_MIN ||
        v > (unsigned long long)LATCH_INGEST_TAG_MAX) {
        return LATCH_INGEST_START_REFUSE_TAG;
    }
    return LATCH_INGEST_START_ALLOW;
}

/* True only for the ALLOW decision.  Every other value -- including a
 * value this header does not define -- is a refusal. */
static inline bool latch_ingest_start_allowed(latch_ingest_start_decision_t decision) {
    return decision == LATCH_INGEST_START_ALLOW;
}

/*
 * IS THE SIGNED CPU ON THIS PLATFORM AT ALL?
 *
 * The pin used to answer "no" by MOVING the bridge: an out-of-range CPU
 * was silently replaced by CPU 1 -- or by CPU 0 on a single-CPU platform
 * -- and the pin reported SUCCESS.  That is a compiled-in default
 * substituted for SIGNED data, and the fallback is the CPU THE SAFETY
 * SUPERVISOR RUNS ON.
 *
 * The rule is therefore "the CPU must exist here", and it lives in
 * `qnx/latch_cpu.h` -- the SAME header the supervisor's pin uses -- so
 * that it is a host-tested property rather than a branch nobody can
 * reach off-target, and so that there is only ONE copy of it.
 */

/*
 * THE ERRNO A REFUSAL CARRIES.
 *
 * `EINVAL` for the CPU conflict (the caller asked for something the
 * signed contract does not say), `EACCES` for the pin (the platform
 * refused the placement), `EPERM` for the ability (the bridge cannot
 * prove it is unprivileged), `ERANGE` for a producer tag outside the
 * range the wire format can carry, and `EINVAL` again for a producer tag
 * that is not a whole number.  An unrecognised decision is treated as the
 * ability refusal -- the most conservative of the three.
 *
 * The success value is spelled 0 rather than `EOK`, because `EOK` is a
 * QNX name and this header is also compiled by a POSIX host test -- and 0
 * IS what `EOK` is on QNX.
 */
#define LATCH_INGEST_START_OK 0

static inline int latch_ingest_start_errno(latch_ingest_start_decision_t decision) {
    switch (decision) {
    case LATCH_INGEST_START_ALLOW:
        return LATCH_INGEST_START_OK;
    case LATCH_INGEST_START_REFUSE_CPU:
        return EINVAL;
    case LATCH_INGEST_START_REFUSE_PIN:
        return EACCES;
    case LATCH_INGEST_START_REFUSE_ABILITY:
        return EPERM;
    case LATCH_INGEST_START_REFUSE_TAG:
        return ERANGE;
    case LATCH_INGEST_START_REFUSE_TAG_SYNTAX:
        return EINVAL;
    default:
        return EPERM;
    }
}

#endif /* LATCH_INGEST_START_H_ */
