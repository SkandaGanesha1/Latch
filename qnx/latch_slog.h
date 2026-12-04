/*
 * qnx/latch_slog.h
 *
 * THE SUPERVISOR'S DIAGNOSTICS: slog2, WITH A BOUNDED, EVENT-DRIVEN POLICY
 * ========================================================================
 *
 * WHAT THIS FILE IS FOR
 * ---------------------
 * The safety supervisor runs at SCHED_FIFO 63, on the CPU the SIGNED
 * contract names, at 1 kHz.  Everything it does is on the safety-critical
 * path.  It therefore has very little room for a diagnostic: a log write
 * that can stall the decision loop is a defect, and a log write at 1 kHz
 * is a flood.
 *
 * QNX's `slog2` is the right sink -- it is the system's own structured
 * log, it is per-process, it is rate-aware, and `slog2info -W` can
 * FOLLOW it live.  What it does NOT decide is WHICH events are worth
 * writing.  This file decides that, and it decides it in a way that can
 * be tested off-target.
 *
 * THE TWO HALVES OF THE PROBLEM
 * -----------------------------
 *
 *  1. "A DIAGNOSTIC MUST NEVER STALL THE SAFETY CORE."
 *     The write path itself is bounded, by QNX's own mechanism:
 *     `slog2_register()` is given the `SLOG2_LIMIT_RETRIES` flag and a
 *     SMALL `max_retries`.  The installed SDP 8.0 header says it plainly:
 *
 *         "A maximum number of retries when writing to the buffer can be
 *          specified via slog2_register() by passing the SLOG2_LIMIT_RETRIES
 *          flag and setting the number of retries desired ...  By default,
 *          there is no limit."
 *
 *     So the DEFAULT is an unbounded retry -- an unbounded spin inside a
 *     SCHED_FIFO 63 decision loop -- and the bounded behaviour has to be
 *     ASKED FOR.  This module asks for it, and the gate checks that it
 *     did.
 *
 *     BUT A BOUND IS NOT ENOUGH, AND THIS TREE MEASURED WHY.
 *     A bounded retry still costs the SAFETY CORE the time the retry takes,
 *     and the bound is a bound on the NUMBER of retries, not on their
 *     DURATION.  MEASURED on the QEMU AArch64 `virt` target on 2026-12-04,
 *     on one host, with one tree changed and nothing else:
 *
 *     | the supervisor's slog2 diagnostic path        | session signature | worst decision latency |
 *     |-----------------------------------------------|-------------------|-----------------------|
 *     | present (the write is on the decision thread) | 84 / 8 / 74 FAIL  | 2 194 704 ns          |
 *     | absent (the write is nowhere near the core)  | 84 / 12 / 7 PASS  | 1 177 872 ns          |
 *
 *     The signed dead-man window is 2 000 000 ns, so the FIRST row is a
 *     supervisor that MISSES its deadline because it was writing a log
 *     line, and the session that follows is the supervisor failing closed
 *     for a reason that has nothing to do with the guest.  The second row
 *     is the same tree with the diagnostic path neutralised, on the SAME
 *     host, minutes apart.
 *
 *     **A BOUNDED WRITE ON THE SAFETY CORE IS STILL A WRITE ON THE SAFETY
 *     CORE.**  So the write does not run there at all: the DECISION stays
 *     on the safety core (it is a handful of comparisons, and it has to be
 *     there because the edge needs the previous tick), and the WRITE runs on
 *     a thread of its own, at a priority strictly below the safety core's.
 *     See `LATCH_SLOG_WRITER_PRIO` below and `qnx/latch_slog.c`.
 *
 *  2. "A DIAGNOSTIC MUST NOT BECOME A FLOOD."
 *     The decision loop runs 1000 times a second.  A log line per tick is
 *     1000 lines a second, which drowns the buffer, hides the event that
 *     matters, and spends the supervisor's time on its own narration.
 *
 *     So the supervisor logs EVENTS, not ticks.  There are four:
 *
 *       * a FAULT was LATCHED          -- a new fault bit entered the
 *                                         latched set;
 *       * the LEASE expired             -- the guest stopped renewing;
 *       * the RUNG changed              -- the supervisory authority moved
 *                                         (a demotion or a promotion);
 *       * a FRAME was REJECTED          -- the supervisor refused a
 *                                         proposal, and WHY it refused it
 *                                         CHANGED.
 *
 *     Every one of them is an EDGE, not a level.  A supervisor that keeps
 *     refusing frames with the same fault bits emits ONE line for the
 *     episode, not one per tick.  That is the difference between a log
 *     and a flood, and it is a property of the DECISION, so it can be
 *     tested on a host.
 *
 * WHY THE DECISION IS IN A HEADER
 * -------------------------------
 * The QNX path -- `slog2_register()`, `slog2f()`, `sys/slog2.h` -- cannot
 * be exercised off-target.  So the DECISION (which event, if any, does
 * this tick carry?) lives here, in a header that both the supervisor and
 * a host test compile, and the host test (`qnx/latch_slog_test.c`) walks
 * every row of it.
 *
 * WHY THE CALL SITE DOES NOT DECIDE
 * ---------------------------------
 * The supervisor calls `latch_slog_tick()` EXACTLY ONCE per tick, with
 * the tick's facts, and the MODULE decides whether anything is written.
 * That arrangement is deliberate:
 *
 *   * if the CALL SITE decided, the policy would be spread across every
 *     future call site, and a new one could forget it;
 *   * the module can compare this tick with the PREVIOUS one, which is
 *     what makes the edge detection possible -- and the call site has no
 *     "previous tick";
 *   * the policy is then ONE function, and the host test can prove it.
 *
 * The call site therefore has no `if` in it at all.  That is the shape to
 * check for: a conditional at the call site is the policy leaking back
 * out of the module.
 *
 * THE ZERO VALUE IS "NOTHING"
 * ---------------------------
 * `LATCH_SLOG_EVENT_NONE` is zero.  A tick with no event is the common
 * case, and it is the case that must cost nothing.  A function that
 * returned "an event" as zero would make "nothing" indistinguishable
 * from "the first event", and the module's `if (event != NONE)` would be
 * an `if (event)` -- which reads as though zero were the interesting
 * case.
 *
 * THE SEVERITIES ARE DECLARED HERE, NOT IN `sys/slog2.h`
 * -------------------------------------------------------
 * `sys/slog2.h` is a QNX header, and this header has to compile on a
 * POSIX host.  So the severities are spelled out here, in the same
 * numbers QNX uses, and `qnx/latch_slog.c` carries a `_Static_assert`
 * that the two agree -- so the duplication cannot rot into a lie.  (This
 * is the same discipline the wire contract uses: ONE definition, and a
 * gate that says the other copy agrees.)
 */

#ifndef LATCH_SLOG_H_
#define LATCH_SLOG_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * THE SEVERITIES.
 *
 * These are QNX's `SLOG2_*` severity numbers, spelled out so that this
 * header compiles on a host.  `qnx/latch_slog.c` asserts that they are
 * equal to the platform's.
 *
 * QNX's numbering is INVERTED with respect to intuition: a SMALLER
 * number is a MORE severe event.  `SLOG2_CRITICAL` is 1 and `SLOG2_DEBUG2`
 * is 7.  The names below keep QNX's spelling so that a reader holding
 * the platform header in one hand and this one in the other sees the same
 * words.
 */
#define LATCH_SLOG_SEV_CRITICAL 1u
#define LATCH_SLOG_SEV_ERROR    2u
#define LATCH_SLOG_SEV_WARNING  3u
#define LATCH_SLOG_SEV_NOTICE   4u
#define LATCH_SLOG_SEV_INFO     5u

/*
 * THE WRITER THREAD'S PRIORITY.
 *
 * The WRITE of a diagnostic line does NOT run on the safety core.  It runs
 * on a thread of its own, at SCHED_FIFO 40 -- below the safety core (the
 * signed contract's `decision.priority`, which is 63 in every shipped
 * manifest) and above the actuator worker (20).  It is the same priority
 * the advisory feedback publisher's writer thread uses, and for the same
 * reason: a writer that is below the safety core can never delay it.
 *
 * THE NUMBER IS HERE, IN THE SHIPPED HEADER, BECAUSE IT IS A POLICY NUMBER
 * AND NOT AN IMPLEMENTATION DETAIL.  The gate derives the safety core's
 * priority from the SIGNED manifest and requires this one to be strictly
 * below it -- so a writer that was moved UP to the safety core's priority
 * fails the build, and so does one that was moved down to zero (which
 * would be SCHED_OTHER, and a diagnostic on a non-real-time thread is a
 * diagnostic whose timing nobody can reason about).
 *
 * AND THE THREAD READS ITS OWN PRIORITY BACK.  `pthread_setschedparam()`
 * returning zero is the platform's word that the priority was set; the
 * READBACK is the word that it is in force.  A writer that could not get
 * the priority it asked for does not write at all -- the diagnostic stays
 * off, because a diagnostic that shares the safety core's priority is
 * exactly the defect this thread exists to remove.
 */
#define LATCH_SLOG_WRITER_PRIO 40

/*
 * THE EVENT KINDS.
 *
 * THE ZERO VALUE IS "NOTHING".  See the note in the file header.
 */
typedef enum {
    /* Nothing worth writing happened on this tick.  The common case. */
    LATCH_SLOG_EVENT_NONE           = 0,
    /* A new fault bit entered the LATCHED set. */
    LATCH_SLOG_EVENT_FAULT_LATCHED  = 1,
    /* The supervisory RUNG moved: a demotion or a promotion. */
    LATCH_SLOG_EVENT_RUNG_CHANGE    = 2,
    /* The guest's LEASE expired: it stopped renewing. */
    LATCH_SLOG_EVENT_LEASE_EXPIRED  = 3,
    /* The supervisor REFUSED a proposal, and the reason CHANGED. */
    LATCH_SLOG_EVENT_FRAME_REJECTED = 4,
} latch_slog_event_t;

/*
 * THE TICK'S FACTS.
 *
 * This is what the supervisor hands the module once per tick.  It is a
 * VALUE, not a pointer into the supervisor's state, so the module cannot
 * accidentally read a field that is still being updated.
 */
typedef struct {
    /* The supervisor's tick index. */
    uint64_t tick;

    /* The faults THIS tick raised. */
    uint16_t fault_bits;

    /* The CUMULATIVE latched set, after this tick. */
    uint16_t latched_fault_bits;

    /* The bits this tick ADDED to the latched set.  This is the EDGE:
     * a bit that was already latched is not latched again. */
    uint16_t new_latched_fault_bits;

    /* The supervisory rung before and after this tick's ladder step, and
     * whether the ladder moved.  These are the LADDER'S OWN report -- the
     * same values the governor event ring records -- so the log and the
     * ring can never disagree about which rung the supervisor was on. */
    uint8_t rung_before;
    uint8_t rung_after;
    uint8_t rung_changed;

    /* Non-zero iff the ladder called this tick's fault set a HARD fault. */
    uint8_t hard_fault;

    /* Whether a frame reached the decision, and whether it was accepted. */
    uint8_t frame_present;
    uint8_t frame_accepted;

    /* Whether the guest's lease expired on this tick. */
    uint8_t lease_expired;

    /* THE REJECTION SIGNATURE: the fault bits of the frame the supervisor
     * REFUSED, or zero when nothing was refused.
     *
     * This is the key of the rejection episode.  A supervisor that keeps
     * refusing frames for the same reason carries the SAME signature, and
     * the signature is what the module compares against the previous
     * tick's.  A change of signature is a change of story, and a change of
     * story is worth a line. */
    uint16_t rejection_signature;
} latch_slog_snapshot_t;

/*
 * WHICH EVENT, IF ANY, DOES THIS TICK CARRY?
 *
 * `prev` is the PREVIOUS tick's snapshot.  It may be NULL, which means
 * "there was no previous tick"; a NULL `prev` is treated as an all-zero
 * snapshot, so the first tick behaves like the first tick.
 *
 * The rules, in order:
 *
 *   1. A NEWLY LATCHED fault is the most serious thing that can happen,
 *      and it is usually the CAUSE of a rung change on the same tick.  So
 *      it is reported on its own, and the rung it caused is in the SAME
 *      line -- one line, carrying the cause and the effect.
 *   2. A LEASE expiry is the guest going silent.  It is reported on the
 *      EDGE: a lease that expires once per lease period is one line per
 *      lease period, not one per tick.
 *   3. A RUNG CHANGE is the authority moving.  The ladder sets `changed`
 *      only on the tick it moves, so this is an edge by construction.
 *   4. A REJECTED frame is reported when the REJECTION SIGNATURE CHANGED.
 *      A sustained refusal with the same fault bits is ONE line.
 *
 * And otherwise: NOTHING.
 */
static inline latch_slog_event_t latch_slog_event_for(const latch_slog_snapshot_t *prev,
                                                       const latch_slog_snapshot_t *cur) {
    latch_slog_snapshot_t zeroed;
    const latch_slog_snapshot_t *p = prev;

    if (cur == NULL) {
        return LATCH_SLOG_EVENT_NONE;
    }
    if (p == NULL) {
        zeroed.tick = 0u;
        zeroed.fault_bits = 0u;
        zeroed.latched_fault_bits = 0u;
        zeroed.new_latched_fault_bits = 0u;
        zeroed.rung_before = 0u;
        zeroed.rung_after = 0u;
        zeroed.rung_changed = 0u;
        zeroed.hard_fault = 0u;
        zeroed.frame_present = 0u;
        zeroed.frame_accepted = 0u;
        zeroed.lease_expired = 0u;
        zeroed.rejection_signature = 0u;
        p = &zeroed;
    }

    /* 1. A NEW fault bit was latched. */
    if (cur->new_latched_fault_bits != 0u) {
        return LATCH_SLOG_EVENT_FAULT_LATCHED;
    }

    /* 2. The lease expired -- on the EDGE. */
    if (cur->lease_expired != 0u && p->lease_expired == 0u) {
        return LATCH_SLOG_EVENT_LEASE_EXPIRED;
    }

    /* 3. The rung moved. */
    if (cur->rung_changed != 0u) {
        return LATCH_SLOG_EVENT_RUNG_CHANGE;
    }

    /* 4. A proposal was refused, and the reason CHANGED. */
    if (cur->rejection_signature != 0u &&
        cur->rejection_signature != p->rejection_signature) {
        return LATCH_SLOG_EVENT_FRAME_REJECTED;
    }

    return LATCH_SLOG_EVENT_NONE;
}

/*
 * HOW SEVERE IS THIS EVENT?
 *
 * The severity depends on the event AND on the tick's facts -- a demotion
 * is not the same as a promotion, and a HARD fault is not the same as an
 * ordinary one.
 */
static inline uint8_t latch_slog_severity_for(const latch_slog_snapshot_t *cur,
                                               latch_slog_event_t event) {
    if (cur == NULL) {
        return LATCH_SLOG_SEV_NOTICE;
    }
    switch (event) {
    case LATCH_SLOG_EVENT_FAULT_LATCHED:
        /* A hard fault is the ladder's word for "the authority is gone". */
        return (cur->hard_fault != 0u) ? (uint8_t)LATCH_SLOG_SEV_CRITICAL
                                        : (uint8_t)LATCH_SLOG_SEV_ERROR;
    case LATCH_SLOG_EVENT_LEASE_EXPIRED:
    case LATCH_SLOG_EVENT_FRAME_REJECTED:
        return (uint8_t)LATCH_SLOG_SEV_WARNING;
    case LATCH_SLOG_EVENT_RUNG_CHANGE:
        /* A DEMOTION takes authority away; a PROMOTION gives it back.
         * The ladder's rungs ascend with severity, so a LARGER rung is a
         * demotion. */
        return (cur->rung_after > cur->rung_before) ? (uint8_t)LATCH_SLOG_SEV_WARNING
                                                     : (uint8_t)LATCH_SLOG_SEV_NOTICE;
    case LATCH_SLOG_EVENT_NONE:
    default:
        return (uint8_t)LATCH_SLOG_SEV_NOTICE;
    }
}

/*
 * THE EVENT CODE.
 *
 * `slog2f()`'s `code` is "user-specified, not used internally by slog2",
 * and `slog2info -e code1,code2,...` filters on it.  So the code IS the
 * event kind, spelled as the event kind: one number, one meaning, and
 * filterable from the command line.
 */
static inline uint16_t latch_slog_code_for(latch_slog_event_t event) {
    return (uint16_t)event;
}

/*
 * THE MODULE'S ENTRY POINTS.
 *
 * `latch_slog_init()` registers the buffer set.  It is idempotent, and it
 * is NOT fatal to fail: the supervisor's safety does not depend on a log
 * channel, and a machine whose logging is misconfigured must still be
 * able to protect the plant.  The return value is 0 on success and -1 on
 * failure, and the caller is expected to REPORT a failure, not to treat
 * it as a reason to stop.
 *
 * `latch_slog_tick()` is called EXACTLY ONCE per tick, unconditionally.
 * The CALL SITE DOES NOT DECIDE: the decision lives in
 * `latch_slog_event_for()` below, which is what keeps the policy in one
 * place and what makes it testable off-target.
 */
int latch_slog_init(void);
void latch_slog_tick(const latch_slog_snapshot_t *cur);

/*
 * HOW MANY EVENTS HAS THE MODULE EMITTED?
 *
 * The number of times the module DECIDED to write something.  It is NOT
 * a count of lines in the log: a write that slog2's bounded retry gave
 * up on is an attempt the module made and cannot confirm, so the honest
 * count is of attempts.
 *
 * It is the same number on both platforms, which is what makes it
 * usable as a cross-check: the host simulation counts what it WOULD have
 * written, and the target counts what it tried to write.
 */
unsigned long latch_slog_event_count(void);

/*
 * HOW MANY HANDOFFS WERE DROPPED?
 *
 * The decision thread hands an event to the writer thread through a
 * bounded ring.  If the ring is FULL -- the writer has not drained it yet
 * -- the handoff is DROPPED, and this counter says so.
 *
 * A dropped diagnostic that is not COUNTED is a silent lie: the operator
 * watching `slog2info -W` would see a gap and have no way to tell a
 * dropped line from a supervisor that had nothing to say.  So the drop is
 * a number, and the number is zero in every healthy session (the policy
 * is edge-based, so a session carries a handful of events and the ring
 * holds sixty-four of them).
 */
unsigned long latch_slog_dropped_count(void);

/*
 * A STABLE NAME FOR THE EVENT.
 *
 * Used in the log line itself, so an operator reading `slog2info` output
 * sees a word and not a number.  Unknown kinds get a name too: a log
 * line must never be the thing that crashes the supervisor.
 */
static inline const char *latch_slog_event_name(latch_slog_event_t event) {
    switch (event) {
    case LATCH_SLOG_EVENT_FAULT_LATCHED:  return "fault-latched";
    case LATCH_SLOG_EVENT_RUNG_CHANGE:    return "rung-change";
    case LATCH_SLOG_EVENT_LEASE_EXPIRED:  return "lease-expired";
    case LATCH_SLOG_EVENT_FRAME_REJECTED: return "frame-rejected";
    case LATCH_SLOG_EVENT_NONE:
    default:                              return "none";
    }
}

#endif /* LATCH_SLOG_H_ */
