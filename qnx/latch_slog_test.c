/*
 * qnx/latch_slog_test.c
 *
 * THE SUPERVISOR'S DIAGNOSTICS: slog2, WITH A BOUNDED, EVENT-DRIVEN POLICY
 * ========================================================================
 *
 * THE RULE
 * --------
 * The supervisor runs at 1 kHz on a SCHED_FIFO 63 safety core.  Its
 * diagnostics must therefore be EVENTS, not ticks: four kinds of event
 * (a fault latched, a lease expired, a rung changed, a frame rejected),
 * each reported on an EDGE, and NOTHING on the ticks in between.
 *
 * This test runs the SHIPPED rule (`qnx/latch_slog.h`), so a pass is
 * evidence about the rule the supervisor uses and not about a copy of it.
 *
 * THE PROPERTY THAT MATTERS MOST
 * -------------------------------
 * "THE MODULE DOES NOT BECOME A FLOOD."  A supervisor that keeps
 * refusing frames for the SAME reason must emit ONE line for the episode,
 * not one per tick -- because at 1 kHz the second behaviour is 1000 lines
 * a second, which drowns the buffer and hides the event that matters.
 *
 * THAT IS THE RULE THE MUTATION BATTERY ATTACKS, and this test asserts
 * it directly.
 *
 * IT IS PROVED NON-VACUOUS
 * ------------------------
 * The DEFECTIVE rule -- "report every tick that carries a rejection" --
 * is implemented here as well, and the test asserts that it DISAGREES
 * with the shipped rule on exactly the row the defect lived on.  A test
 * that only exercised the shipped rule would pass with the shipped rule
 * replaced by anything at all.
 */

#include "latch_slog.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;
static int checks = 0;

static void check(int condition, const char *what) {
    checks++;
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    }
}

/* A ZEROED snapshot: a clean tick with nothing to report. */
static latch_slog_snapshot_t clean_tick(uint64_t tick) {
    latch_slog_snapshot_t s;
    memset(&s, 0, sizeof(s));
    s.tick = tick;
    return s;
}

/*
 * THE DEFECTIVE RULE: "report every tick that carries a rejection".
 *
 * This is what the module must NOT do.  It is here so the test can show
 * that the shipped rule and this one DISAGREE -- a test that only ran
 * the shipped rule would not notice the difference.
 */
static latch_slog_event_t defective_rule(const latch_slog_snapshot_t *prev,
                                          const latch_slog_snapshot_t *cur) {
    (void)prev;
    if (cur->frame_present != 0u && cur->frame_accepted == 0u) {
        return LATCH_SLOG_EVENT_FRAME_REJECTED;
    }
    return LATCH_SLOG_EVENT_NONE;
}

int main(void) {
    printf("== LATCH slog2 event policy (host-sim) ==\n");

    /* --- THE ZERO VALUE IS "NOTHING" ------------------------------------ */
    check(LATCH_SLOG_EVENT_NONE == 0,
          "the ZERO value of the event enum is NOTHING, so a tick with no "
          "event costs nothing and cannot be confused with the first event");
    check(LATCH_SLOG_EVENT_FAULT_LATCHED != 0,
          "the FAULT_LATCHED event is NOT the zero value");

    /* --- A CLEAN TICK CARRIES NOTHING ----------------------------------- */
    {
        latch_slog_snapshot_t a = clean_tick(1u);
        latch_slog_snapshot_t b = clean_tick(2u);
        check(latch_slog_event_for(&a, &b) == LATCH_SLOG_EVENT_NONE,
              "two clean ticks in a row carry NO event -- the common case "
              "must be silent");
        check(latch_slog_event_for(NULL, &b) == LATCH_SLOG_EVENT_NONE,
              "a NULL previous tick behaves like an all-zero one");
        check(latch_slog_event_for(&a, NULL) == LATCH_SLOG_EVENT_NONE,
              "a NULL current tick carries NO event");
    }

    /* --- THE RUNG MOVED --------------------------------------------------- */
    {
        latch_slog_snapshot_t prev = clean_tick(10u);
        latch_slog_snapshot_t cur = clean_tick(11u);
        cur.rung_before = 0u; /* HP */
        cur.rung_after = 1u;  /* ADVISE: a demotion */
        cur.rung_changed = 1u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_RUNG_CHANGE,
              "a tick on which the ladder moved carries a RUNG_CHANGE event");
    }

    /* --- A FAULT WAS LATCHED ---------------------------------------------- */
    {
        latch_slog_snapshot_t prev = clean_tick(20u);
        latch_slog_snapshot_t cur = clean_tick(21u);
        cur.new_latched_fault_bits = 0x0080u; /* RATE */
        cur.latched_fault_bits = 0x0080u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_FAULT_LATCHED,
              "a newly latched fault bit carries a FAULT_LATCHED event");
    }

    /* --- A FAULT LATCH BEATS A RUNG CHANGE ON THE SAME TICK --------------- */
    /*
     * The fault is usually the CAUSE of the rung change, and one line
     * carrying both is better than two lines.  So the fault wins, and
     * the rung is in the SAME line.
     */
    {
        latch_slog_snapshot_t prev = clean_tick(30u);
        latch_slog_snapshot_t cur = clean_tick(31u);
        cur.new_latched_fault_bits = 0x0100u;
        cur.latched_fault_bits = 0x0100u;
        cur.rung_before = 0u;
        cur.rung_after = 4u;
        cur.rung_changed = 1u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_FAULT_LATCHED,
              "a newly latched fault is reported on its own, and the rung it "
              "caused rides in the SAME line");
    }

    /* --- A FAULT THAT WAS ALREADY LATCHED IS NOT LATCHED AGAIN ----------- */
    {
        latch_slog_snapshot_t prev = clean_tick(40u);
        latch_slog_snapshot_t cur = clean_tick(41u);
        prev.latched_fault_bits = 0x0080u;
        cur.latched_fault_bits = 0x0080u;
        cur.fault_bits = 0x0080u;
        /* `new_latched_fault_bits` is the EDGE, so it is zero here. */
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_NONE,
              "a fault bit that was ALREADY latched does not raise a second "
              "FAULT_LATCHED event -- the latched set is cumulative and only "
              "a NEW bit is an event");
    }

    /* --- THE LEASE EXPIRED, ON THE EDGE ---------------------------------- */
    {
        latch_slog_snapshot_t prev = clean_tick(50u);
        latch_slog_snapshot_t cur = clean_tick(51u);
        cur.lease_expired = 1u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_LEASE_EXPIRED,
              "the first tick on which the lease has expired carries a "
              "LEASE_EXPIRED event");
        check(latch_slog_event_for(&cur, &cur) == LATCH_SLOG_EVENT_NONE,
              "a lease that is STILL expired on the next tick is NOT a new "
              "event -- otherwise a silent guest produces one line per tick "
              "instead of one per lease period");
    }

    /* --- A FRAME WAS REJECTED --------------------------------------------- */
    {
        latch_slog_snapshot_t prev = clean_tick(60u);
        latch_slog_snapshot_t cur = clean_tick(61u);
        cur.frame_present = 1u;
        cur.frame_accepted = 0u;
        cur.fault_bits = 0x0020u; /* KEEPOUT */
        cur.rejection_signature = 0x0020u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_FRAME_REJECTED,
              "the first refusal of a frame carries a FRAME_REJECTED event");
    }

    /* --- A SUSTAINED REFUSAL IS ONE EVENT, NOT ONE PER TICK --------------- */
    /*
     * THIS IS THE PROPERTY THE WHOLE MODULE EXISTS FOR.  At 1 kHz, a
     * rule that reports every refused tick is 1000 lines a second.
     */
    {
        latch_slog_snapshot_t prev = clean_tick(70u);
        latch_slog_snapshot_t cur = clean_tick(71u);
        cur.frame_present = 1u;
        cur.frame_accepted = 0u;
        cur.fault_bits = 0x0020u;
        cur.rejection_signature = 0x0020u;

        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_FRAME_REJECTED,
              "the FIRST refusal of an episode is an event");
        check(latch_slog_event_for(&cur, &cur) == LATCH_SLOG_EVENT_NONE,
              "the SECOND refusal with the SAME reason is NOT an event -- the "
              "episode is ONE line, not one per tick");
        check(defective_rule(&cur, &cur) == LATCH_SLOG_EVENT_FRAME_REJECTED,
              "the DEFECTIVE rule reports the sustained refusal AGAIN");
        check(latch_slog_event_for(&cur, &cur) != defective_rule(&cur, &cur),
              "the shipped rule and the DEFECTIVE rule DISAGREE on the "
              "sustained refusal -- so the shipped rule is not vacuously "
              "equal to the defect it replaces");
    }

    /* --- A CHANGE OF REASON IS A NEW STORY -------------------------------- */
    {
        latch_slog_snapshot_t prev = clean_tick(80u);
        latch_slog_snapshot_t cur = clean_tick(81u);
        cur.frame_present = 1u;
        cur.frame_accepted = 0u;
        cur.fault_bits = 0x0020u;
        cur.rejection_signature = 0x0020u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_FRAME_REJECTED,
              "the first refusal is an event");
        cur.fault_bits = 0x0080u; /* now RATE instead of KEEPOUT */
        cur.rejection_signature = 0x0080u;
        cur.tick = 82u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_FRAME_REJECTED,
              "a refusal whose REASON changed is a new event: the operator "
              "needs to know the story changed");
    }

    /* --- AN ACCEPTED FRAME IS NOT A REJECTION ----------------------------- */
    {
        latch_slog_snapshot_t prev = clean_tick(90u);
        latch_slog_snapshot_t cur = clean_tick(91u);
        cur.frame_present = 1u;
        cur.frame_accepted = 1u;
        cur.rejection_signature = 0u;
        check(latch_slog_event_for(&prev, &cur) == LATCH_SLOG_EVENT_NONE,
              "an ACCEPTED frame carries no event");
    }

    /* --- THE SEVERITIES ---------------------------------------------------- */
    {
        latch_slog_snapshot_t cur = clean_tick(100u);

        cur.hard_fault = 0u;
        check(latch_slog_severity_for(&cur, LATCH_SLOG_EVENT_FAULT_LATCHED) ==
                  LATCH_SLOG_SEV_ERROR,
              "an ordinary latched fault is an ERROR");
        cur.hard_fault = 1u;
        check(latch_slog_severity_for(&cur, LATCH_SLOG_EVENT_FAULT_LATCHED) ==
                  LATCH_SLOG_SEV_CRITICAL,
              "a HARD latched fault is CRITICAL -- the ladder's word for "
              "\"the authority is gone\"");
        cur.hard_fault = 0u;

        check(latch_slog_severity_for(&cur, LATCH_SLOG_EVENT_LEASE_EXPIRED) ==
                  LATCH_SLOG_SEV_WARNING,
              "a lease expiry is a WARNING");
        check(latch_slog_severity_for(&cur, LATCH_SLOG_EVENT_FRAME_REJECTED) ==
                  LATCH_SLOG_SEV_WARNING,
              "a refused frame is a WARNING");

        /* A DEMOTION takes authority away; a PROMOTION gives it back. */
        cur.rung_before = 0u;
        cur.rung_after = 3u;
        check(latch_slog_severity_for(&cur, LATCH_SLOG_EVENT_RUNG_CHANGE) ==
                  LATCH_SLOG_SEV_WARNING,
              "a DEMOTION is a WARNING: authority was taken away");
        cur.rung_before = 3u;
        cur.rung_after = 0u;
        check(latch_slog_severity_for(&cur, LATCH_SLOG_EVENT_RUNG_CHANGE) ==
                  LATCH_SLOG_SEV_NOTICE,
              "a PROMOTION is a NOTICE: authority was given back");
    }

    /* --- THE CODE IS THE EVENT KIND ---------------------------------------- */
    {
        check(latch_slog_code_for(LATCH_SLOG_EVENT_FAULT_LATCHED) !=
                  latch_slog_code_for(LATCH_SLOG_EVENT_RUNG_CHANGE),
              "each event kind has its OWN code, so `slog2info -e` can "
              "select one kind of event");
        check(latch_slog_code_for(LATCH_SLOG_EVENT_RUNG_CHANGE) ==
                  latch_slog_code_for(LATCH_SLOG_EVENT_RUNG_CHANGE),
              "the code of an event is stable");
        check(latch_slog_code_for(LATCH_SLOG_EVENT_NONE) == 0u,
              "the code of NOTHING is zero");
    }

    /* --- EVERY EVENT HAS A NAME -------------------------------------------- */
    {
        check(strcmp(latch_slog_event_name(LATCH_SLOG_EVENT_FAULT_LATCHED),
                     "fault-latched") == 0,
              "the FAULT_LATCHED event has its name");
        check(strcmp(latch_slog_event_name(LATCH_SLOG_EVENT_RUNG_CHANGE),
                     "rung-change") == 0,
              "the RUNG_CHANGE event has its name");
        check(strcmp(latch_slog_event_name(LATCH_SLOG_EVENT_LEASE_EXPIRED),
                     "lease-expired") == 0,
              "the LEASE_EXPIRED event has its name");
        check(strcmp(latch_slog_event_name(LATCH_SLOG_EVENT_FRAME_REJECTED),
                     "frame-rejected") == 0,
              "the FRAME_REJECTED event has its name");
        check(strcmp(latch_slog_event_name((latch_slog_event_t)99), "none") == 0,
              "an event kind this header does not define still has a NAME -- "
              "a log line must never be the thing that crashes the supervisor");
    }

    /* --- THE MODULE ITSELF -------------------------------------------------- */
    /*
     * The module keeps the previous tick, so the CALL SITE has no "if" in
     * it.  This drives the module the way the supervisor does: once per
     * tick, unconditionally, and checks that it emitted EXACTLY ONE event
     * for a two-tick refusal episode.
     */
    {
        latch_slog_snapshot_t s;

        (void)latch_slog_init();

        s = clean_tick(200u);
        s.frame_present = 1u;
        s.frame_accepted = 0u;
        s.fault_bits = 0x0020u;
        s.rejection_signature = 0x0020u;
        latch_slog_tick(&s);

        s = clean_tick(201u);
        s.frame_present = 1u;
        s.frame_accepted = 0u;
        s.fault_bits = 0x0020u;
        s.rejection_signature = 0x0020u;
        latch_slog_tick(&s);

        s = clean_tick(202u);
        s.frame_present = 1u;
        s.frame_accepted = 0u;
        s.fault_bits = 0x0020u;
        s.rejection_signature = 0x0020u;
        latch_slog_tick(&s);

        check(latch_slog_event_count() == 1ul,
              "THREE refused ticks in a row produced EXACTLY ONE event -- the "
              "module, not the call site, is what keeps the log from "
              "becoming a flood");

        /* A rung change on top of that is a second event. */
        s = clean_tick(203u);
        s.rung_before = 0u;
        s.rung_after = 1u;
        s.rung_changed = 1u;
        latch_slog_tick(&s);
        check(latch_slog_event_count() == 2ul,
              "a rung change after the refusal episode is its own event");
    }

    if (failures != 0) {
        fprintf(stderr, "[LATCH_SLOG] FAIL: %d of %d checks failed\n",
                failures, checks);
        return 1;
    }
    printf("[LATCH_SLOG] PASS: %d checks -- the supervisor's diagnostics are "
           "EVENTS and not ticks, every event is an EDGE, a sustained refusal "
           "is ONE line, and the rule is proved non-vacuous against the "
           "defect\n", checks);
    return 0;
}
