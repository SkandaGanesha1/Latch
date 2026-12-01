/*
 * qnx/latch_slog.c
 *
 * THE SUPERVISOR'S DIAGNOSTICS: slog2, WITH A BOUNDED, EVENT-DRIVEN POLICY
 * ========================================================================
 *
 * The DECISION is in `qnx/latch_slog.h`, where a host test can reach it.
 * This file is the SINK: it registers a slog2 buffer set and writes the
 * events the decision names.
 *
 * THE TWO PLATFORMS
 * ------------------
 * The SAME source file serves the QNX target and the POSIX host
 * simulation, because `qnx/Makefile` builds `host-sim` from the same
 * source list as the supervisor.  The host simulation has no `slog2`, so
 * the QNX half is behind `#ifdef __QNXNTO__` and the host half is a
 * STUB.
 *
 * The stub is not a silent lie: the host simulation's supervisor still
 * CALLS `latch_slog_tick()` once per tick with the same snapshot, so the
 * CALL PATH is exercised on the host even though the write is not.  What
 * the host cannot exercise is the QNX write itself, and that is stated
 * rather than implied: the on-target proof is `slog2info -W` following a
 * live supervisor on the QEMU AArch64 target.
 *
 * WHY THE WRITE IS BOUNDED
 * -------------------------
 * The installed SDP 8.0 `sys/slog2.h` says, of `slog2_register()`:
 *
 *     "A maximum number of retries when writing to the buffer can be
 *      specified via slog2_register() by passing the SLOG2_LIMIT_RETRIES
 *      flag and setting the number of retries desired ...  By default,
 *      there is no limit."
 *
 * So the DEFAULT is an unbounded retry -- an unbounded spin inside a
 * SCHED_FIFO 63 decision loop -- and the bounded behaviour has to be
 * ASKED FOR.  This file asks for it, with a small `max_retries`.
 *
 * That is the whole safety argument for putting a diagnostic on the
 * safety core: the diagnostic's WORST CASE is a bounded number of
 * retries, and then the write is simply DROPPED.  A dropped diagnostic
 * is a nuisance.  An unbounded spin in the decision loop is a missed
 * deadline, and a missed deadline is the plant not being protected.
 *
 * WHY THERE IS NO LOCK
 * --------------------
 * `latch_slog_tick()` is called from exactly one place: the supervisor's
 * DECISION thread, which runs at SCHED_FIFO 63 on the CPU the signed
 * contract names.  There is no second caller, so the module's saved
 * "previous tick" needs no mutex -- and adding one would put a lock in
 * the safety core for no reason.
 *
 * The gate `verify_slog_diagnostics_are_bounded()` reads this file and
 * checks that the bounded-retry registration is really there.
 */

#include "latch_slog.h"

#include <string.h>

#ifdef __QNXNTO__

#include <sys/slog2.h>

/*
 * THE SEVERITIES MUST AGREE WITH THE PLATFORM'S.
 *
 * `qnx/latch_slog.h` spells the severities out so that it compiles on a
 * POSIX host.  These assertions are what stop the duplication from
 * rotting into a lie: if QNX ever renumbers a severity, this file does
 * not compile, and the build fails.
 */
_Static_assert(LATCH_SLOG_SEV_CRITICAL == SLOG2_CRITICAL,
               "LATCH_SLOG_SEV_CRITICAL must equal SLOG2_CRITICAL");
_Static_assert(LATCH_SLOG_SEV_ERROR == SLOG2_ERROR,
               "LATCH_SLOG_SEV_ERROR must equal SLOG2_ERROR");
_Static_assert(LATCH_SLOG_SEV_WARNING == SLOG2_WARNING,
               "LATCH_SLOG_SEV_WARNING must equal SLOG2_WARNING");
_Static_assert(LATCH_SLOG_SEV_NOTICE == SLOG2_NOTICE,
               "LATCH_SLOG_SEV_NOTICE must equal SLOG2_NOTICE");
_Static_assert(LATCH_SLOG_SEV_INFO == SLOG2_INFO,
               "LATCH_SLOG_SEV_INFO must equal SLOG2_INFO");

/*
 * THE BUFFER SET.
 *
 * ONE buffer, in a buffer set named "latchd", so `slog2info -b latchd`
 * selects it and nothing else competes for the operator's attention.
 */
#define LATCH_SLOG_BUFFER_SET_NAME "latchd"
#define LATCH_SLOG_BUFFER_NAME      "latch"

/*
 * THE BUFFER'S SIZE: 8 pages of 4 KiB = 32 KiB.
 *
 * The buffer is a RING, not a file: it is in memory, it is bounded, and
 * it is lost on reboot.  That is the same property as the supervisor's
 * own event ring, and it is deliberate -- this is a LIVE diagnostic
 * channel, not the evidence archive.  The archive is the evidence tape
 * and the exported event ring; this is what an operator watches while
 * the system runs.
 */
#define LATCH_SLOG_BUFFER_PAGES 8

/*
 * THE RETRY BOUND.
 *
 * TWO retries.  Not zero -- a single writer collision is a normal event
 * and giving up on the first one would drop the diagnostic that matters
 * most (the hard fault).  Not "many" -- the whole point is that the
 * worst case is BOUNDED, and a bound of two is a bound.
 */
#define LATCH_SLOG_MAX_RETRIES 2u

static slog2_buffer_t g_slog_buffer;
static bool g_slog_registered;
static unsigned long g_slog_events;

/*
 * REGISTER THE BUFFER SET.
 *
 * Called once, from the supervisor's start-up.  It is idempotent: a
 * second call is a no-op and returns success, because a start-up path
 * that has to know whether it has already run is a start-up path with a
 * state machine in it.
 *
 * A FAILURE TO REGISTER IS NOT FATAL.  The supervisor's job is to
 * protect the plant, and a machine with no slog2 buffer set is still a
 * machine that can protect the plant: the evidence tape, the governor
 * event ring and `latchctl status` do not depend on slog2 at all.  So a
 * registration failure is REPORTED and the supervisor continues -- with
 * the log switched off, which the operator can see in the start-up
 * transcript.
 *
 * That is a deliberate departure from the fail-closed rule that governs
 * the SAFETY path, and the reason is worth stating: a diagnostic channel
 * is not a safety input.  Failing closed on "no log" would mean the
 * supervisor refuses to run on a machine whose logging is misconfigured,
 * which protects nothing and costs the plant its protection.
 */
int latch_slog_init(void) {
    slog2_buffer_set_config_t config;
    slog2_buffer_t handles[SLOG2_MAX_BUFFERS];

    if (g_slog_registered) {
        return 0;
    }

    memset(&config, 0, sizeof(config));
    memset(handles, 0, sizeof(handles));

    config.num_buffers      = 1;
    config.buffer_set_name  = LATCH_SLOG_BUFFER_SET_NAME;
    config.verbosity_level  = (unsigned char)LATCH_SLOG_SEV_INFO;
    config.buffer_config[0].buffer_name = LATCH_SLOG_BUFFER_NAME;
    config.buffer_config[0].num_pages   = LATCH_SLOG_BUFFER_PAGES;

    /* THE BOUND.  Without the flag, `max_retries` is ignored and the
     * write retries without limit. */
    config.max_retries = LATCH_SLOG_MAX_RETRIES;

    if (slog2_register(&config, handles, SLOG2_LIMIT_RETRIES) != 0) {
        return -1;
    }

    g_slog_buffer = handles[0];
    g_slog_registered = true;
    return 0;
}

/*
 * WRITE ONE EVENT.
 *
 * `slog2f()`'s return value is -1 on error and 0 on success.  The error
 * here is almost always "the buffer was full" -- the bounded retry gave
 * up -- and it is DELIBERATELY NOT PROPAGATED: the supervisor's decision
 * does not depend on whether the diagnostic fit, and a return code the
 * caller must then handle is a return code somebody will eventually
 * ignore.
 */
static void latch_slog_emit(latch_slog_event_t event,
                            const latch_slog_snapshot_t *cur) {
    if (!g_slog_registered) {
        return;
    }
    (void)slog2f(g_slog_buffer,
                 latch_slog_code_for(event),
                 latch_slog_severity_for(cur, event),
                 "tick=%llu event=%s rung=%u->%u faults=0x%04x latched=0x%04x "
                 "new=0x%04x hard_fault=%u lease_expired=%u",
                 (unsigned long long)cur->tick,
                 latch_slog_event_name(event),
                 (unsigned)cur->rung_before,
                 (unsigned)cur->rung_after,
                 (unsigned)cur->fault_bits,
                 (unsigned)cur->latched_fault_bits,
                 (unsigned)cur->new_latched_fault_bits,
                 (unsigned)cur->hard_fault,
                 (unsigned)cur->lease_expired);
    g_slog_events++;
}

#else /* !__QNXNTO__ -- the POSIX host simulation */

/*
 * THE HOST STUB.
 *
 * The call PATH is exercised on the host -- the supervisor still calls
 * `latch_slog_tick()` once per tick -- but there is nowhere to write.
 * The stub COUNTS what would have been written, so a host test can see
 * that the module's own bookkeeping ran, and so the count is not
 * silently zero.
 */
static unsigned long g_slog_host_events;

int latch_slog_init(void) {
    return 0;
}

static void latch_slog_emit(latch_slog_event_t event,
                            const latch_slog_snapshot_t *cur) {
    (void)event;
    (void)cur;
    g_slog_host_events++;
}

#endif /* __QNXNTO__ */

/*
 * HOW MANY EVENTS HAVE BEEN EMITTED?
 *
 * The same number on both platforms: the number of times the module
 * DECIDED to write something.  It is not a count of lines in the log --
 * a write that slog2's bounded retry gave up on is an attempt the
 * module made and cannot confirm.
 */
unsigned long latch_slog_event_count(void) {
#ifdef __QNXNTO__
    return g_slog_events;
#else
    return g_slog_host_events;
#endif
}

/*
 * THE MODULE'S STATE.
 *
 * The PREVIOUS tick's snapshot.  It is what makes the edge detection
 * possible: the decision compares this tick with the last one, and the
 * call site has no "last one".
 *
 * It is written ONLY by the supervisor's decision thread -- there is one
 * caller -- so it needs no lock.
 */
static latch_slog_snapshot_t g_slog_prev;

/*
 * THE ONE ENTRY POINT.
 *
 * Called EXACTLY ONCE per tick, unconditionally, with the tick's facts.
 * The CALL SITE DOES NOT DECIDE: the decision lives in
 * `latch_slog_event_for()`, which is what makes it testable and what
 * keeps the policy in one place.
 */
void latch_slog_tick(const latch_slog_snapshot_t *cur) {
    latch_slog_event_t event;

    if (cur == NULL) {
        return;
    }

    event = latch_slog_event_for(&g_slog_prev, cur);
    if (event != LATCH_SLOG_EVENT_NONE) {
        latch_slog_emit(event, cur);
    }

    g_slog_prev = *cur;
}
