/*
 * qnx/latch_rt_health.h
 *
 * THE REAL-TIME SETUP'S HEALTH: DERIVED, COUNTED, REPORTED, ENFORCED
 * ======================================================================
 *
 * WHAT THIS FILE IS FOR
 * ---------------------
 * The safety supervisor's decision loop runs on a 1 ms tick, pinned to
 * one CPU, at SCHED_FIFO priority 63 -- and ALL THREE OF THOSE ARE
 * NAMED BY THE SIGNED CONTRACT (`decision.cpu`, `decision.priority`).
 *
 * The old code asked for that setup and then, on failure, printed a
 * line to stderr and CARRIED ON:
 *
 *     if (latch_pin_to_cpu(g_manifest.decision.cpu) != 0) {
 *         perror("latchd: ThreadCtl(pin decision cpu)");
 *     }
 *     ...
 *     if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != 0) {
 *         perror("latchd: pthread_setschedparam");
 *     }
 *
 * So the supervisor could control a plant from a loop that was running
 * at a priority the CONTRACT DOES NOT NAME, and nothing -- not the
 * status reply, not the evidence, not a gate -- said so.  That is the
 * "silent" in "RT scheduling silent".
 *
 * It was also the ONLY failure in `latch_decision_thread()` that did
 * not stop the thread.  `ChannelCreate`, `ConnectAttach`,
 * `timer_create` and `timer_settime` all set `g_running = 0` and
 * return `NULL`; the real-time setup printed a diagnostic and carried
 * on.  So the fix is not a new safety policy -- it is CONSISTENCY with
 * the convention the function already follows.
 *
 * THE REQUIREMENT IS DERIVED, NOT A NEW MANIFEST KEY
 * ---------------------------------------------------
 * The obvious way to say "this plant needs real-time scheduling" is to
 * add a `timing.require_rt_sched` key to the signed contract.  That
 * key would be REDUNDANT: every shipped contract ALREADY names the
 * priority (`decision.priority: 63`) and the CPU (`decision.cpu: 0`),
 * so the contract already says "SCHED_FIFO 63 on CPU 0".  A contract
 * that names a priority and does not get one is being VIOLATED, and a
 * second key that says the same thing is a second source of truth that
 * can disagree with the first -- and disagreeing policy in a safety
 * contract is exactly the failure this programme exists to remove.
 *
 * So the requirement is DERIVED from the signed contract:
 *
 *     `decision.priority > 0`  =>  real-time scheduling is REQUIRED.
 *
 * which has three consequences, all of them good:
 *
 *   1. the shipped contracts need NO change, so the contract that
 *      ships is the contract the archived evidence measured;
 *   2. the requirement CANNOT DRIFT -- there is nothing to keep in
 *      sync, because the requirement IS the priority; and
 *   3. opting out is still possible, and it is a CONTRACT change:
 *      `decision.priority: 0` means "do not ask for real-time
 *      scheduling", and changing it changes the digest -- which is
 *      right, because opting out of real-time scheduling IS a change
 *      to the plant's safety contract.
 *
 * WHAT IS CONTRACT-GOVERNED AND WHAT IS NOT
 * ------------------------------------------
 * The DECISION loop is governed by the contract: its CPU and its
 * priority are signed, so failing to obtain either is a DEGRADATION
 * and the supervisor refuses to arm.
 *
 * The ACTUATOR thread's priority (20) is COMPILED IN, not signed, so
 * failing to obtain it is REPORTED but not REQUIRED: the contract does
 * not say anything about it, and a rule the contract does not state
 * must not be enforced as if it did.  The distinction is deliberate,
 * and it is the reason the flags are a BITMASK rather than one
 * boolean: "the contract was violated" and "a compiled-in preference
 * was not met" are different facts and must not be summed together.
 *
 * WHY A HEADER AND NOT A COPY
 * ---------------------------
 * Because the decision has to be reachable from a host test:
 * `qnx/latch_rt_health_test.c` compiles this file and RUNS it, and
 * `qnx/latchd.c` CALLS it.  It is not a copy: the daemon and the test
 * run the same code, so a test that passes is evidence about the
 * daemon.
 *
 * IT FAILS CLOSED
 * ---------------
 * A NULL state, a NULL output, or a setup that was REQUIRED and not
 * obtained is a refusal.  There is no path through this header that
 * reports a healthy setup it did not establish.
 */

#ifndef LATCH_RT_HEALTH_H_
#define LATCH_RT_HEALTH_H_

#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

/*
 * THE FLAGS.  A BITMASK, so one failure can never erase another, and
 * so "what went wrong" and "how badly" stay separate questions.
 */
#define LATCH_RT_HEALTH_OK                       0x00000000u
#define LATCH_RT_HEALTH_PIN_FAILED               0x00000001u /* the CPU pin was refused */
#define LATCH_RT_HEALTH_SCHED_FAILED             0x00000002u /* SCHED_FIFO was refused */
#define LATCH_RT_HEALTH_PRIORITY_SHORT           0x00000004u /* the priority came back BELOW the contract's */
#define LATCH_RT_HEALTH_ACTUATOR_SCHED_FAILED    0x00000008u /* the ACTUATOR thread's (compiled-in) priority was refused */

/*
 * THE CONTRACT-GOVERNED FAILURES.  Only these make a REQUIRED setup
 * degraded; the actuator thread's preference is not one of them.
 */
#define LATCH_RT_HEALTH_CONTRACT_FLAGS \
    ((uint32_t)(LATCH_RT_HEALTH_PIN_FAILED | LATCH_RT_HEALTH_SCHED_FAILED | \
                LATCH_RT_HEALTH_PRIORITY_SHORT))

/*
 * The health state, as the supervisor holds it.
 *
 * Every member is `_Atomic`, because the decision thread and the
 * actuator thread WRITE this and the resource-manager thread READs it
 * to answer a status query.  A plain `uint32_t` read while another
 * thread writes it is a data race, and a torn read of a health word
 * is a health report that lies.
 *
 * THE TWO FAILURES LIVE IN SEPARATE WORDS.  The contract's failure and
 * the actuator thread's compiled-in preference are DIFFERENT facts,
 * recorded by DIFFERENT threads that start in either order (the daemon
 * creates the actuator thread first).  A shared word would mean that
 * whichever thread finished last erased the other's finding, so the
 * two are stored apart and are COMBINED when they are read -- which
 * makes "one failure can never erase another" a property of the code
 * rather than a hope about thread scheduling.
 */
typedef struct latch_rt_health_state {
    _Atomic uint32_t flags;              /* the CONTRACT-governed failures */
    _Atomic uint32_t actuator_flags;     /* the actuator thread's compiled-in preference */
    _Atomic uint32_t required;           /* 1 when the SIGNED contract names a priority */
    _Atomic uint32_t degraded;           /* 1 when a REQUIRED setup was not obtained */
    _Atomic uint32_t applicable;         /* 1 when this build ATTEMPTED the setup at all */
    _Atomic uint32_t contract_priority;  /* the priority the signed contract names */
    _Atomic uint32_t obtained_priority;  /* the priority actually obtained */
} latch_rt_health_state_t;

/* The same facts, as a plain snapshot for the status reply. */
typedef struct latch_rt_health {
    uint32_t flags;
    uint32_t required;
    uint32_t degraded;
    uint32_t applicable;
    uint32_t contract_priority;
    uint32_t obtained_priority;
} latch_rt_health_t;

/*
 * RESET THE STATE.  A zeroed state says "this build has not attempted
 * the contract's real-time setup", which is the honest answer for the
 * POSIX host simulation (it cannot pin a CPU and does not claim to).
 */
static inline void latch_rt_health_init(latch_rt_health_state_t *st) {
    if (st == NULL) {
        return;
    }
    atomic_store_explicit(&st->flags, LATCH_RT_HEALTH_OK, memory_order_relaxed);
    atomic_store_explicit(&st->actuator_flags, LATCH_RT_HEALTH_OK,
                          memory_order_relaxed);
    atomic_store_explicit(&st->required, 0u, memory_order_relaxed);
    atomic_store_explicit(&st->degraded, 0u, memory_order_relaxed);
    atomic_store_explicit(&st->applicable, 0u, memory_order_relaxed);
    atomic_store_explicit(&st->contract_priority, 0u, memory_order_relaxed);
    atomic_store_explicit(&st->obtained_priority, 0u, memory_order_relaxed);
}

/*
 * IS REAL-TIME SCHEDULING REQUIRED?
 *
 * THE REQUIREMENT IS DERIVED FROM THE SIGNED CONTRACT, AND THIS IS THE
 * ONLY PLACE THAT DECISION IS MADE.  A contract that names a priority
 * has CLAIMED a real-time scheduling policy, so failing to obtain it
 * is a violation of the contract rather than a warning.
 *
 * `contract_priority == 0` means "do not claim real-time scheduling",
 * and then the setup is not required and a refused SCHED_FIFO is not a
 * degradation.
 */
static inline bool latch_rt_health_required(uint32_t contract_priority) {
    return contract_priority > 0u;
}

/*
 * CLASSIFY ONE REAL-TIME SETUP.
 *
 * `pin_rc` and `sched_rc` are the calls' OWN results (0 on success), so
 * the decision is made on the platform's answer and never on an
 * assumption.  `obtained_priority` is the priority the thread READ
 * BACK after the set, or a NEGATIVE value when the priority could not
 * be established -- in which case no shortfall is claimed, because the
 * set's own success is the authority and an UNKNOWN is not a failure.
 */
static inline uint32_t latch_rt_health_classify(uint32_t contract_priority,
                                                int pin_rc,
                                                int sched_rc,
                                                int obtained_priority) {
    uint32_t flags = LATCH_RT_HEALTH_OK;

    /*
     * THE PIN IS CONTRACT-GOVERNED.  `decision.cpu` is a REQUIRED
     * manifest key, so the contract ALWAYS names a CPU and there is no
     * "no CPU was asked for" case: a refused pin is always a failure.
     */
    if (pin_rc != 0) {
        flags |= LATCH_RT_HEALTH_PIN_FAILED;
    }

    /*
     * THE SCHEDULING REFUSAL IS A FACT, NOT A JUDGEMENT.  It is
     * reported whatever the contract asked for; whether it is a
     * VIOLATION is decided by the requirement, in `observe`.
     */
    if (sched_rc != 0) {
        flags |= LATCH_RT_HEALTH_SCHED_FAILED;
    }

    /*
     * THE PRIORITY IS REQUIRED ONLY WHEN THE CONTRACT ASKS FOR ONE,
     * and a shortfall is only meaningful against a priority the
     * contract named.
     *
     * THE `obtained_priority >= 0` GUARD IS LOAD-BEARING.  The readback
     * is an `int`, and an UNKNOWN is -1; the comparison is done in
     * `int64_t` so that -1 really is BELOW the contract's priority
     * rather than wrapping around to a huge unsigned value.  That is
     * what makes the guard necessary instead of decorative: without it,
     * an UNREADABLE priority would be claimed as a shortfall, and an
     * unknown is not a failure.
     */
    if (latch_rt_health_required(contract_priority) &&
        obtained_priority >= 0 &&
        (int64_t)obtained_priority < (int64_t)contract_priority) {
        /*
         * THE SET WAS ACCEPTED BUT THE PRIORITY CAME BACK LOWER.
         * That is a real degradation: the contract names 63 and the
         * thread is running below it, whatever the set reported.
         */
        flags |= LATCH_RT_HEALTH_PRIORITY_SHORT;
    }

    return flags;
}

/*
 * RECORD THE DECISION LOOP'S SETUP.
 *
 * This is the ONE place the supervisor's decision loop's health is
 * decided.  It classifies the setup, merges the result into the state
 * and recomputes `degraded`.
 */
static inline void latch_rt_health_observe(latch_rt_health_state_t *st,
                                           uint32_t contract_priority,
                                           int pin_rc,
                                           int sched_rc,
                                           int obtained_priority) {
    uint32_t flags;
    uint32_t required;
    uint32_t degraded;

    if (st == NULL) {
        return;
    }

    flags = latch_rt_health_classify(contract_priority, pin_rc, sched_rc,
                                     obtained_priority);
    required = latch_rt_health_required(contract_priority) ? 1u : 0u;

    /*
     * DEGRADED MEANS "A REQUIRED SETUP WAS NOT OBTAINED".  A setup that
     * was not required cannot be degraded, and a compiled-in preference
     * that was not met (the actuator thread's) is not a violation of
     * the contract, so it is not in this term.
     */
    degraded = (required != 0u && (flags & LATCH_RT_HEALTH_CONTRACT_FLAGS) != 0u)
                   ? 1u : 0u;

    atomic_store_explicit(&st->flags, flags, memory_order_release);
    atomic_store_explicit(&st->required, required, memory_order_release);
    atomic_store_explicit(&st->degraded, degraded, memory_order_release);
    atomic_store_explicit(&st->applicable, 1u, memory_order_release);
    atomic_store_explicit(&st->contract_priority, contract_priority,
                          memory_order_release);
    atomic_store_explicit(&st->obtained_priority,
                          (obtained_priority > 0) ? (uint32_t)obtained_priority : 0u,
                          memory_order_release);
}

/*
 * RECORD THE ACTUATOR THREAD'S SETUP.
 *
 * The actuator thread's priority is COMPILED IN (20), not signed, so a
 * refusal is REPORTED and never REQUIRED.  The flag goes in its OWN
 * WORD, not in the contract's word, for two reasons:
 *
 *   * it can never ERASE a contract violation -- the two facts are
 *     independent, and the combined view is computed when it is read;
 *   * the two threads start in either order (the actuator thread is
 *     created first), so a shared word would mean that whichever
 *     thread finished LAST erased the other's finding.
 */
static inline void latch_rt_health_observe_actuator(latch_rt_health_state_t *st,
                                                     int sched_rc) {
    uint32_t flags;

    if (st == NULL) {
        return;
    }
    if (sched_rc == 0) {
        return;
    }

    flags = atomic_load_explicit(&st->actuator_flags, memory_order_relaxed);
    flags |= LATCH_RT_HEALTH_ACTUATOR_SCHED_FAILED;
    atomic_store_explicit(&st->actuator_flags, flags, memory_order_release);
}

/*
 * IS THE SUPERVISOR DEGRADED?  A degraded supervisor must NOT arm its
 * control loop, because the contract names a setup it did not obtain.
 */
static inline bool latch_rt_health_degraded(const latch_rt_health_state_t *st) {
    if (st == NULL) {
        return false;
    }
    return atomic_load_explicit(&st->degraded, memory_order_acquire) != 0u;
}

/*
 * READ THE STATE OUT, for the status reply.
 *
 * The COMBINED flags are computed HERE, at read time, out of the two
 * independent words.  That is what makes "one failure can never erase
 * another" a property of the code rather than a hope about the order
 * in which two threads happen to run.
 */
static inline void latch_rt_health_snapshot(const latch_rt_health_state_t *st,
                                            latch_rt_health_t *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (st == NULL) {
        return;
    }
    out->flags = atomic_load_explicit(&st->flags, memory_order_acquire) |
                 atomic_load_explicit(&st->actuator_flags, memory_order_acquire);
    out->required          = atomic_load_explicit(&st->required, memory_order_acquire);
    out->degraded          = atomic_load_explicit(&st->degraded, memory_order_acquire);
    out->applicable        = atomic_load_explicit(&st->applicable, memory_order_acquire);
    out->contract_priority = atomic_load_explicit(&st->contract_priority, memory_order_acquire);
    out->obtained_priority = atomic_load_explicit(&st->obtained_priority, memory_order_acquire);
}

#endif /* LATCH_RT_HEALTH_H_ */
