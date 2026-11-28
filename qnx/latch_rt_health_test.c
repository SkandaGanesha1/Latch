/*
 * qnx/latch_rt_health_test.c
 *
 * THE HOST-SIM TEST FOR THE REAL-TIME SETUP'S HEALTH
 * ====================================================
 *
 * WHAT THIS TEST IS FOR
 * ---------------------
 * The safety supervisor's decision loop runs on a 1 ms tick, pinned to
 * one CPU, at SCHED_FIFO priority 63 -- and ALL THREE OF THOSE ARE
 * NAMED BY THE SIGNED CONTRACT (`decision.cpu`, `decision.priority`).
 *
 * The old code asked for that setup and then, on failure, printed a
 * line to stderr and CARRIED ON.  So the supervisor could control a
 * plant from a loop that was running at a priority the CONTRACT DOES
 * NOT NAME, and nothing -- not the status reply, not the evidence, not
 * a gate -- said so.
 *
 * The decisions now live inside `qnx/latch_rt_health.h`, and this test
 * compiles that SHIPPED header and RUNS it.  It is not a copy: the
 * daemon CALLS the same functions, so a test that passes is evidence
 * about the daemon.
 *
 * The decisive questions are:
 *
 *     1. IS THE REQUIREMENT DERIVED FROM THE SIGNED CONTRACT?  A
 *        contract that names a priority has CLAIMED a real-time
 *        scheduling policy, so failing to obtain it is a VIOLATION of
 *        the contract and the supervisor must refuse to arm.
 *
 *     2. IS A DEGRADATION DISTINGUISHABLE FROM A REPORTED FACT?  The
 *        actuator thread's priority is COMPILED IN, not signed, so a
 *        refusal there is REPORTED and never REQUIRED -- and it must
 *        never erase a contract violation.
 *
 *     3. DOES AN UNKNOWN COUNT AS A FAILURE?  It must not: the set's
 *        own success is the authority, and an unreadable priority is
 *        not evidence of a shortfall.
 *
 * It runs on the host, so it is part of `make check-governor` and it
 * runs in CI.
 */

#include "latch_rt_health.h"

#include <stdio.h>
#include <string.h>

static int g_checks = 0;
static int g_failures = 0;

static void check(int ok, const char *what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        printf("  FAIL: %s\n", what);
    }
}

static latch_rt_health_state_t g_state;

static void reset_state(void) {
    latch_rt_health_init(&g_state);
}

static uint32_t snap_flags(void) {
    latch_rt_health_t s;
    latch_rt_health_snapshot(&g_state, &s);
    return s.flags;
}

static uint32_t snap_degraded(void) {
    latch_rt_health_t s;
    latch_rt_health_snapshot(&g_state, &s);
    return s.degraded;
}

/* ------------------------------------------------------------------------
 * 1. THE REQUIREMENT IS DERIVED FROM THE SIGNED CONTRACT
 * ------------------------------------------------------------------------ */
static void test_the_requirement_is_derived(void) {
    check(!latch_rt_health_required(0u),
          "a contract that names NO priority does not require real-time "
          "scheduling");
    check(latch_rt_health_required(1u),
          "a contract that names a priority REQUIRES real-time scheduling");
    check(latch_rt_health_required(63u),
          "the shipped contract's priority (63) requires real-time scheduling");

    /* The requirement must be a COMPARISON against the contract's own
     * priority, not a constant: a decision that ignores its argument
     * would be right for one contract and wrong for every other. */
    reset_state();
    latch_rt_health_observe(&g_state, 0u, 0, 0, 0);
    check(snap_degraded() == 0u,
          "a setup the contract did not require is never degraded");

    reset_state();
    latch_rt_health_observe(&g_state, 63u, 0, 0, 63);
    check(snap_degraded() == 0u,
          "a REQUIRED setup that was obtained is not degraded");
}

/* ------------------------------------------------------------------------
 * 2. A REFUSED SETUP IS A DEGRADATION, AND IT IS REPORTED
 * ------------------------------------------------------------------------ */
static void test_a_refused_setup_degrades(void) {
    reset_state();
    latch_rt_health_observe(&g_state, 63u, -1 /* the pin was refused */, 0, 63);
    check((snap_flags() & LATCH_RT_HEALTH_PIN_FAILED) != 0u,
          "a refused CPU pin is REPORTED");
    check(snap_degraded() == 1u,
          "a refused CPU pin DEGRADES a required setup -- the contract names "
          "the CPU");

    reset_state();
    latch_rt_health_observe(&g_state, 63u, 0, -1 /* SCHED_FIFO refused */, -1);
    check((snap_flags() & LATCH_RT_HEALTH_SCHED_FAILED) != 0u,
          "a refused SCHED_FIFO is REPORTED");
    check(snap_degraded() == 1u,
          "a refused SCHED_FIFO DEGRADES a required setup -- the contract "
          "names the priority");

    reset_state();
    latch_rt_health_observe(&g_state, 63u, 0, 0, 40 /* SHORT of 63 */);
    check((snap_flags() & LATCH_RT_HEALTH_PRIORITY_SHORT) != 0u,
          "a priority BELOW the contract's is REPORTED as a shortfall");
    check(snap_degraded() == 1u,
          "a priority below the contract's DEGRADES a required setup -- the "
          "set was accepted but the contract is not satisfied");

    reset_state();
    latch_rt_health_observe(&g_state, 63u, 0, 0, 63);
    check(snap_flags() == LATCH_RT_HEALTH_OK,
          "a setup that obtained exactly what the contract names has NO "
          "flags");
    check(snap_degraded() == 0u,
          "a setup that obtained exactly what the contract names is not "
          "degraded");
}

/* ------------------------------------------------------------------------
 * 3. AN UNKNOWN IS NOT A FAILURE
 * ------------------------------------------------------------------------ */
static void test_an_unknown_is_not_a_failure(void) {
    reset_state();
    latch_rt_health_observe(&g_state, 63u, 0, 0, -1 /* the priority could
                                                      * not be read back */);
    check((snap_flags() & LATCH_RT_HEALTH_PRIORITY_SHORT) == 0u,
          "an UNREADABLE priority is not claimed as a shortfall -- the set's "
          "own success is the authority");
    check(snap_degraded() == 0u,
          "an unreadable priority does not degrade a setup whose set was "
          "accepted");

    /* ... but an unknown is ALSO not a claim of health.  The obtained
     * priority is reported as "none", not as the contract's. */
    latch_rt_health_t s;
    latch_rt_health_snapshot(&g_state, &s);
    check(s.obtained_priority == 0u,
          "an unreadable priority is reported as NONE, not as the "
          "contract's priority");
    check(s.contract_priority == 63u,
          "the contract's priority is reported as the contract's");
}

/* ------------------------------------------------------------------------
 * 4. THE ACTUATOR THREAD'S PREFERENCE IS REPORTED, NEVER REQUIRED
 * ------------------------------------------------------------------------ */
static void test_the_actuator_preference_is_not_required(void) {
    reset_state();
    latch_rt_health_observe(&g_state, 63u, 0, 0, 63);
    latch_rt_health_observe_actuator(&g_state, -1 /* the actuator's
                                                    * SCHED_FIFO 20 was
                                                    * refused */);
    check((snap_flags() & LATCH_RT_HEALTH_ACTUATOR_SCHED_FAILED) != 0u,
          "the actuator thread's refused priority is REPORTED");
    check(snap_degraded() == 0u,
          "the actuator thread's refused priority does NOT degrade the "
          "supervisor -- its priority is compiled in, not signed");

    /* And it must never ERASE a contract violation. */
    reset_state();
    latch_rt_health_observe(&g_state, 63u, -1, 0, 63);
    latch_rt_health_observe_actuator(&g_state, -1);
    check((snap_flags() & LATCH_RT_HEALTH_PIN_FAILED) != 0u,
          "the actuator's flag does not erase the contract violation");
    check((snap_flags() & LATCH_RT_HEALTH_ACTUATOR_SCHED_FAILED) != 0u,
          "both failures are reported together");
    check(snap_degraded() == 1u,
          "a contract violation still degrades after the actuator's flag");

    /* ... and the ORDER MUST NOT MATTER.  The daemon creates the
     * actuator thread FIRST, so the actuator's finding can be recorded
     * BEFORE the decision thread's.  A shared flag word would mean that
     * whichever thread finished last erased the other's finding. */
    reset_state();
    latch_rt_health_observe_actuator(&g_state, -1);
    latch_rt_health_observe(&g_state, 63u, -1, 0, 63);
    check((snap_flags() & LATCH_RT_HEALTH_ACTUATOR_SCHED_FAILED) != 0u,
          "the actuator's flag survives the decision thread's later "
          "observation -- the order of the two threads does not matter");
    check((snap_flags() & LATCH_RT_HEALTH_PIN_FAILED) != 0u,
          "the contract violation survives the actuator's earlier "
          "observation -- the order of the two threads does not matter");
    check(snap_degraded() == 1u,
          "a contract violation degrades the supervisor whichever thread "
          "recorded it first");
}

/* ------------------------------------------------------------------------
 * 5. IT FAILS CLOSED
 * ------------------------------------------------------------------------ */
static void test_it_fails_closed(void) {
    latch_rt_health_state_t st;
    latch_rt_health_init(&st);

    /* A NULL state must not crash and must not claim health. */
    latch_rt_health_observe(NULL, 63u, -1, -1, -1);
    latch_rt_health_observe_actuator(NULL, -1);
    latch_rt_health_init(NULL);
    check(1, "a NULL state is refused without a crash");

    check(!latch_rt_health_degraded(NULL),
          "a NULL state is never degraded -- an unknown state is not a "
          "healthy one");

    latch_rt_health_t out;
    memset(&out, 0xAB, sizeof(out));
    latch_rt_health_snapshot(&st, NULL);
    check(1, "a NULL output is refused without a crash");

    latch_rt_health_snapshot(NULL, &out);
    check(out.flags == 0u && out.degraded == 0u && out.applicable == 0u,
          "a snapshot of an unknown state reports NOTHING as established");

    /* A FRESH state says "this build has not attempted the contract's
     * real-time setup" -- which is the honest answer for the POSIX host
     * simulation, and NOT "the setup is healthy". */
    latch_rt_health_t fresh;
    latch_rt_health_snapshot(&st, &fresh);
    check(fresh.applicable == 0u,
          "a fresh state says the setup was NOT attempted");
    check(fresh.degraded == 0u,
          "a fresh state is not degraded -- it never attempted anything");
    check(fresh.flags == LATCH_RT_HEALTH_OK,
          "a fresh state reports no failures -- because it has none");
}

/* ------------------------------------------------------------------------
 * 6. THE STATE IS THE ONE THE STATUS REPLY READS
 * ------------------------------------------------------------------------ */
static void test_the_snapshot_reports_what_was_established(void) {
    latch_rt_health_t s;

    reset_state();
    latch_rt_health_observe(&g_state, 63u, 0, 0, 63);
    latch_rt_health_snapshot(&g_state, &s);
    check(s.applicable == 1u,
          "an attempted setup is reported as applicable");
    check(s.required == 1u,
          "the contract's priority makes the setup required");
    check(s.degraded == 0u,
          "an obtained setup is not degraded");
    check(s.contract_priority == 63u,
          "the contract's priority is reported");
    check(s.obtained_priority == 63u,
          "the obtained priority is reported");
    check(s.flags == LATCH_RT_HEALTH_OK,
          "an obtained setup reports no flags");

    reset_state();
    latch_rt_health_observe(&g_state, 63u, -1, -1, -1);
    latch_rt_health_snapshot(&g_state, &s);
    check(s.degraded == 1u,
          "a refused setup is reported as degraded");
    check(s.obtained_priority == 0u,
          "a refused setup reports NO obtained priority -- it did not get "
          "one");
}

int main(void) {
    printf("[LATCH_RT_HEALTH] the real-time setup's health must be DERIVED "
           "from the signed contract, REPORTED, and ENFORCED\n");

    test_the_requirement_is_derived();
    test_a_refused_setup_degrades();
    test_an_unknown_is_not_a_failure();
    test_the_actuator_preference_is_not_required();
    test_it_fails_closed();
    test_the_snapshot_reports_what_was_established();

    printf("== %d checks, %d failures ==\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("[LATCH_RT_HEALTH] PASS: %d checks, 0 failures -- the "
               "requirement is derived from the signed contract, a refused "
               "setup degrades, an unknown is not a failure, and the "
               "actuator's compiled-in preference is reported but never "
               "required\n", g_checks);
        return 0;
    }
    printf("[LATCH_RT_HEALTH] FAIL: %d checks, %d failure(s)\n",
           g_checks, g_failures);
    return 1;
}
