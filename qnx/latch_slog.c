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
 * WHY THE WRITE IS NOT ON THE SAFETY CORE AT ALL
 * ----------------------------------------------
 * A BOUND IS NOT ENOUGH, AND THIS TREE MEASURED WHY.
 *
 * The bound above is a bound on the NUMBER of retries.  It says nothing
 * about how long those retries take, and the time is charged to the
 * thread that is doing the retry -- which, in the first version of this
 * module, was the supervisor's SCHED_FIFO 63 decision thread.
 *
 * MEASURED on the QEMU AArch64 `virt` target on 2026-12-04, on ONE host,
 * with ONE tree changed and nothing else:
 *
 *   * the diagnostic path present (the write on the decision thread):
 *     the session came back 84 / 8 / 74 -- a STARVED session -- with a
 *     worst decision latency of 2 194 704 ns, against the SIGNED
 *     dead-man window of 2 000 000 ns;
 *   * the diagnostic path absent (the same tree, the same host, minutes
 *     apart): the session came back 84 / 12 / 7 -- the designed
 *     signature -- with a worst decision latency of 1 177 872 ns.
 *
 * So the supervisor was missing its own deadline because it was writing a
 * log line, and the session that followed was the supervisor failing
 * closed for a reason that had nothing to do with the guest.  **A BOUNDED
 * WRITE ON THE SAFETY CORE IS STILL A WRITE ON THE SAFETY CORE.**
 *
 * So the write does not run there at all:
 *
 *   * the DECISION stays on the safety core -- it is a handful of
 *     comparisons and a struct copy, and it HAS to be there, because the
 *     edge detection needs the previous tick and the call site does not
 *     have it;
 *   * the event is HANDED OFF through a lock-free single-producer /
 *     single-consumer ring, and the hand-off costs the safety core two
 *     atomic loads, one atomic store, a struct copy and (only on an
 *     event) a semaphore post;
 *   * the WRITE happens on a thread of its own, at SCHED_FIFO
 *     `LATCH_SLOG_WRITER_PRIO` -- strictly below the safety core -- and
 *     the thread READS ITS OWN PRIORITY BACK before it writes anything.
 *
 * WHY THE HAND-OFF HAS NO LOCK
 * ----------------------------
 * A MUTEX ON THE SAFETY CORE IS A PRIORITY-INVERSION WAITING TO HAPPEN:
 * if the safety core at SCHED_FIFO 63 blocks on a mutex held by a writer
 * at SCHED_FIFO 40, the platform's priority inheritance PROMOTES the
 * writer to 63 -- and the writer is the thread doing the slow write.  So
 * the hand-off is lock-free: two atomic indices and a plain array.
 *
 * The semaphore is not a lock in that sense: `sem_post()` does not block,
 * and it is called only on an EVENT -- a handful of times per session,
 * because the policy is edge-based.
 *
 * The gate `verify_slog_diagnostics_are_bounded()` reads this file and
 * checks that the bounded-retry registration is really there, that the
 * `slog2f()` call is NOT reachable from the safety core's tick, and that
 * the writer thread's priority is strictly below the signed contract's
 * `decision.priority`.
 */

#include "latch_slog.h"

#include <stdatomic.h>
#include <string.h>

#ifdef __QNXNTO__

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdio.h>
#include <sys/slog2.h>
#include <time.h>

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
 *
 * The bound is now a bound on a thread that is NOT the safety core, so
 * it is a bound on the DIAGNOSTIC's latency rather than on the
 * supervisor's deadline.  It stays: a writer that spins forever is a
 * writer that never writes anything again.
 */
#define LATCH_SLOG_MAX_RETRIES 2u

static slog2_buffer_t g_slog_buffer;

#else /* !__QNXNTO__ -- the POSIX host simulation */

#include <stdio.h>

#endif /* __QNXNTO__ */

/*
 * ==========================================================================
 * THE HAND-OFF RING  (the SAME code on both platforms)
 * ==========================================================================
 *
 * A SINGLE-PRODUCER / SINGLE-CONSUMER ring.  The producer is the safety
 * core's decision thread; the consumer is the writer thread.  There is
 * exactly one of each, so no lock is needed -- and none is used, because a
 * mutex on the safety core is a priority-inversion hazard (see the file
 * header).
 *
 * THE MEMORY ORDERING IS NOT DECORATIVE.  The producer writes the slot's
 * CONTENTS and then publishes the new head with a RELEASE store; the
 * consumer reads the head with an ACQUIRE load and only then reads the
 * slot.  Without that pair the consumer could see the head advance and
 * read a slot whose contents had not arrived yet -- a log line with
 * yesterday's tick number, which is worse than no log line.
 *
 * The slots are a plain array (not atomic): the release/acquire pair on
 * the indices is what orders them, and making every field atomic would
 * cost the safety core more than the whole hand-off is worth.
 */
#define LATCH_SLOG_HANDOFF_SLOTS 64u

typedef struct {
    latch_slog_event_t    event;
    latch_slog_snapshot_t snap;
} latch_slog_handoff_t;

static latch_slog_handoff_t g_slog_handoff[LATCH_SLOG_HANDOFF_SLOTS];

/* The producer's next slot to fill, and the consumer's next slot to take. */
static atomic_ulong g_slog_head;
static atomic_ulong g_slog_tail;

/* The hand-offs the ring could not accept.  See `latch_slog_dropped_count()`. */
static atomic_ulong g_slog_dropped;

/*
 * IS THE SINK LIVE?
 *
 * Live means: the buffer set is registered AND the writer thread is
 * running at the priority it promised.  It is set once, at start-up,
 * before the decision thread exists, so the decision thread only ever
 * reads a value that is already final.
 */
static bool g_slog_live;

/*
 * OFFER ONE EVENT TO THE WRITER.
 *
 * The producer's whole cost: two atomic loads, a bounds check, a struct
 * copy, one atomic store, and -- only when there IS an event -- a
 * semaphore post.  No lock, no allocation, no I/O.
 *
 * A FULL RING DROPS THE NEWEST EVENT AND COUNTS IT.  The newest is the
 * one to drop because it is the one that matters: a fault that has just
 * been latched is more interesting than the refusal that came before it.
 * The drop is counted, so it is never silent.
 */
static bool latch_slog_handoff_offer(latch_slog_event_t event,
                                     const latch_slog_snapshot_t *cur)
{
    const unsigned long head = atomic_load_explicit(&g_slog_head,
                                                     memory_order_relaxed);
    const unsigned long tail = atomic_load_explicit(&g_slog_tail,
                                                     memory_order_acquire);

    if (head - tail >= LATCH_SLOG_HANDOFF_SLOTS) {
        atomic_fetch_add_explicit(&g_slog_dropped, 1ul, memory_order_relaxed);
        return false;
    }

    g_slog_handoff[head % LATCH_SLOG_HANDOFF_SLOTS].event = event;
    g_slog_handoff[head % LATCH_SLOG_HANDOFF_SLOTS].snap  = *cur;

    /* RELEASE: the slot's contents are visible to the consumer before the
     * new head is. */
    atomic_store_explicit(&g_slog_head, head + 1ul, memory_order_release);
    return true;
}

/*
 * TAKE ONE EVENT, IF THERE IS ONE.
 *
 * The consumer's whole cost, and it is the mirror image of the offer.
 */
static bool latch_slog_handoff_take(latch_slog_event_t *event,
                                    latch_slog_snapshot_t *snap)
{
    const unsigned long tail = atomic_load_explicit(&g_slog_tail,
                                                     memory_order_relaxed);
    const unsigned long head = atomic_load_explicit(&g_slog_head,
                                                     memory_order_acquire);

    if (tail == head) {
        return false;
    }

    *event = g_slog_handoff[tail % LATCH_SLOG_HANDOFF_SLOTS].event;
    *snap  = g_slog_handoff[tail % LATCH_SLOG_HANDOFF_SLOTS].snap;

    /* RELEASE: this slot is free for the producer to overwrite. */
    atomic_store_explicit(&g_slog_tail, tail + 1ul, memory_order_release);
    return true;
}

/*
 * THE WRITE.  Forward-declared here because the hand-off is shared and
 * the sink is not.
 */
static void latch_slog_write(latch_slog_event_t event,
                             const latch_slog_snapshot_t *cur);

#ifdef __QNXNTO__

/*
 * ==========================================================================
 * THE QNX SINK
 * ==========================================================================
 */

/*
 * THE WRITER THREAD'S STATE.
 *
 * `STARTING` until the thread has published its verdict, then `LIVE` or
 * `DEAD`.  The start-up path WAITS for the verdict, so the decision
 * thread never has to guess whether the writer is there.
 */
#define LATCH_SLOG_WRITER_STARTING 0
#define LATCH_SLOG_WRITER_LIVE    1
#define LATCH_SLOG_WRITER_DEAD    2

static atomic_int g_slog_writer_state;

/* The wake-up.  `sem_post()` does not block, so it is safe on the core. */
static sem_t g_slog_wake;

/* The writer thread's handle.  It is detached: the supervisor runs until
 * it is told to stop, and there is nothing to join at that point. */
static pthread_t g_slog_writer;

/*
 * WRITE ONE EVENT.
 *
 * `slog2f()`'s return value is -1 on error and 0 on success.  The error
 * here is almost always "the buffer was full" -- the bounded retry gave
 * up -- and it is DELIBERATELY NOT PROPAGATED: the supervisor's decision
 * does not depend on whether the diagnostic fit, and a return code the
 * caller must then handle is a return code somebody will eventually
 * ignore.
 *
 * AND THIS IS THE ONLY PLACE IN THE TREE THAT CALLS `slog2f()`.  It is
 * not reachable from the supervisor's tick, and the gate checks that.
 */
static void latch_slog_write(latch_slog_event_t event,
                             const latch_slog_snapshot_t *cur)
{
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
}

/*
 * THE WRITER THREAD.
 *
 * It does three things and nothing else:
 *
 *   1. ESTABLISH ITS OWN PRIORITY, and read it back.  A writer that
 *      could not get `LATCH_SLOG_WRITER_PRIO` does NOT write: the
 *      diagnostic stays off, because a diagnostic that shares the safety
 *      core's priority is the defect this thread exists to remove.
 *   2. WAIT for an event.
 *   3. WRITE it.
 *
 * The priority is set TWICE on purpose.  `pthread_attr_setschedparam()`
 * asks for the priority the thread starts with, and the thread's own
 * `pthread_setschedparam()` is the fallback for the case where the
 * attribute was refused.  Lowering a thread's own priority is always
 * permitted, so the fallback works even when the inherited priority was
 * the safety core's own.
 */
static void *latch_slog_writer_main(void *arg)
{
    struct sched_param want;
    struct sched_param got;
    int policy = 0;

    (void)arg;

    memset(&want, 0, sizeof(want));
    want.sched_priority = LATCH_SLOG_WRITER_PRIO;

    memset(&got, 0, sizeof(got));
    (void)pthread_getschedparam(pthread_self(), &policy, &got);
    if (policy != SCHED_FIFO || got.sched_priority != LATCH_SLOG_WRITER_PRIO) {
        (void)pthread_setschedparam(pthread_self(), SCHED_FIFO, &want);
        memset(&got, 0, sizeof(got));
        (void)pthread_getschedparam(pthread_self(), &policy, &got);
    }

    if (policy != SCHED_FIFO || got.sched_priority != LATCH_SLOG_WRITER_PRIO) {
        fprintf(stderr,
                "latchd: WARNING: the slog2 writer thread runs at policy %d "
                "priority %d, not SCHED_FIFO %d; the live diagnostic channel "
                "is OFF (a diagnostic that shares the safety core's priority "
                "is the defect this thread exists to remove)\n",
                policy, got.sched_priority, LATCH_SLOG_WRITER_PRIO);
        atomic_store_explicit(&g_slog_writer_state, LATCH_SLOG_WRITER_DEAD,
                              memory_order_release);
        return NULL;
    }

    atomic_store_explicit(&g_slog_writer_state, LATCH_SLOG_WRITER_LIVE,
                          memory_order_release);

    for (;;) {
        latch_slog_event_t event;
        latch_slog_snapshot_t snap;

        if (latch_slog_handoff_take(&event, &snap)) {
            latch_slog_write(event, &snap);
            continue;
        }

        /*
         * NOTHING TO DO.  Wait for the producer.
         *
         * `sem_wait()` returns -1 with EINTR when a signal interrupts it,
         * and that is not an error: the loop simply looks again.  Any
         * other failure must not become a spin, so the thread sleeps for
         * a millisecond and tries again.
         */
        if (sem_wait(&g_slog_wake) != 0 && errno != EINTR) {
            struct timespec ts;
            ts.tv_sec  = 0;
            ts.tv_nsec = 1000000L;
            (void)nanosleep(&ts, NULL);
        }
    }

    return NULL;
}

/*
 * REGISTER THE BUFFER SET AND START THE WRITER.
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
int latch_slog_init(void)
{
    static bool g_slog_init_done;
    slog2_buffer_set_config_t config;
    slog2_buffer_t handles[SLOG2_MAX_BUFFERS];
    pthread_attr_t attr;
    struct sched_param sp;
    int tries;

    if (g_slog_init_done) {
        return g_slog_live ? 0 : -1;
    }
    g_slog_init_done = true;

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

    if (sem_init(&g_slog_wake, 0, 0u) != 0) {
        return -1;
    }

    /* THE WRITER'S PRIORITY IS ASKED FOR AT CREATION TIME. */
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = LATCH_SLOG_WRITER_PRIO;
    if (pthread_attr_init(&attr) != 0) {
        return -1;
    }
    if (pthread_attr_setschedpolicy(&attr, SCHED_FIFO) != 0 ||
        pthread_attr_setschedparam(&attr, &sp) != 0 ||
        pthread_create(&g_slog_writer, &attr, latch_slog_writer_main, NULL) != 0) {
        (void)pthread_attr_destroy(&attr);
        return -1;
    }
    (void)pthread_attr_destroy(&attr);
    (void)pthread_detach(g_slog_writer);

    /*
     * WAIT FOR THE WRITER'S VERDICT.
     *
     * The wait SLEEPS rather than spins.  The main thread runs at the
     * safety core's own SCHED_FIFO priority, and a SPIN there would
     * starve the very writer thread it is waiting for -- so the main
     * thread has to give the CPU up.
     */
    for (tries = 0; tries < 500; tries++) {
        struct timespec ts;
        int state = atomic_load_explicit(&g_slog_writer_state,
                                         memory_order_acquire);
        if (state != LATCH_SLOG_WRITER_STARTING) {
            break;
        }
        ts.tv_sec  = 0;
        ts.tv_nsec = 1000000L;
        (void)nanosleep(&ts, NULL);
    }

    if (atomic_load_explicit(&g_slog_writer_state, memory_order_acquire)
        != LATCH_SLOG_WRITER_LIVE) {
        return -1;
    }

    g_slog_live = true;
    return 0;
}

#else /* !__QNXNTO__ -- the POSIX host simulation */

/*
 * ==========================================================================
 * THE HOST STUB
 * ==========================================================================
 *
 * The call PATH is exercised on the host -- the supervisor still calls
 * `latch_slog_tick()` once per tick -- but there is nowhere to write.
 * The stub COUNTS what would have been written, so a host test can see
 * that the module's own bookkeeping ran, and so the count is not
 * silently zero.
 *
 * AND THE HAND-OFF RING IS EXERCISED ON THE HOST TOO.  The host has no
 * writer thread, so the producer drains the ring itself -- which is the
 * only difference, and it keeps the ring's own code (the bounds check,
 * the release/acquire pair, the drop counter) under the host test rather
 * than leaving it to the target alone.
 *
 * (On the TARGET the producer never drains the ring: draining would put
 * the write back on the safety core, which is the whole defect this
 * module exists to fix.  The writer thread owns the drain there.)
 */
static void latch_slog_write(latch_slog_event_t event,
                             const latch_slog_snapshot_t *cur)
{
    (void)event;
    (void)cur;
}

static void latch_slog_sink_pump(void)
{
    latch_slog_event_t event;
    latch_slog_snapshot_t snap;

    while (latch_slog_handoff_take(&event, &snap)) {
        latch_slog_write(event, &snap);
    }
}

int latch_slog_init(void)
{
    g_slog_live = true;
    return 0;
}

#endif /* __QNXNTO__ */

/*
 * ==========================================================================
 * THE COMMON ENTRY POINT
 * ==========================================================================
 */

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
 * THE NUMBER OF DECISIONS.
 *
 * The number of times the module DECIDED to write something.  It is
 * incremented at the DECISION, not at the write, so it is the same
 * number on both platforms and it does not depend on whether the writer
 * thread has drained the hand-off yet.
 */
static unsigned long g_slog_events;

/*
 * HAND THE EVENT TO THE WRITER.
 *
 * The whole cost to the safety core: a live check, the offer (two atomic
 * loads, a bounds check, a struct copy and one atomic store) and, only
 * when there IS an event, a semaphore post.
 */
static void latch_slog_emit(latch_slog_event_t event,
                            const latch_slog_snapshot_t *cur)
{
    if (!g_slog_live) {
        return;
    }

    if (latch_slog_handoff_offer(event, cur)) {
#ifdef __QNXNTO__
        /* Wake the writer.  It does not block, and it is called only on
         * an EVENT -- a handful of times per session. */
        (void)sem_post(&g_slog_wake);
#else
        /* The host has no writer thread, so the producer drains the ring
         * itself.  The QNX build does NOT do this: draining on the
         * producer would put the write back on the safety core. */
        latch_slog_sink_pump();
#endif
    }

    g_slog_events++;
}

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

/*
 * HOW MANY EVENTS HAVE BEEN EMITTED?
 *
 * The same number on both platforms: the number of times the module
 * DECIDED to write something.  It is not a count of lines in the log --
 * a write that slog2's bounded retry gave up on is an attempt the
 * module made and cannot confirm.
 */
unsigned long latch_slog_event_count(void) {
    return g_slog_events;
}

/*
 * HOW MANY HAND-OFFS WERE DROPPED?
 *
 * Zero in every healthy session: the policy is edge-based, so a session
 * carries a handful of events and the ring holds sixty-four of them.  A
 * non-zero count says the writer thread did not keep up, and the
 * diagnostic is saying so rather than losing a line in silence.
 */
unsigned long latch_slog_dropped_count(void) {
    return (unsigned long)atomic_load_explicit(&g_slog_dropped,
                                                memory_order_relaxed);
}
