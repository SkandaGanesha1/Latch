/*
 * qnx/latch_infer_angle_test.c
 *
 * THE HOST-SIM TEST FOR THE INFERENCE PROGRAM'S TRACKED ANGLE  (NEW-7)
 * ==================================================================
 *
 * WHAT THIS TEST IS FOR
 * ---------------------
 * The experimental in-guest inference program keeps a running angle that
 * it puts into the PROMPT, so the model can plan from the plant's
 * current state.  It used to update that number with
 *
 *     theta += d.action.u_mrad;
 *
 * and `u_mrad` is the PROPOSED POSITION, not a step -- the supervisor
 * computes the step as the difference (`v_step = (int64_t)u_mrad -
 * (int64_t)theta_cur`), and the protocol calls the field "Proposed
 * joint angle in milliradians".  So the guest was adding a position to a
 * position, and the prompt -- the only thing the model ever saw about
 * the plant -- drifted without bound.
 *
 * The decision is written out as a PURE function in
 * guest/latch_infer_angle.h, because the inference program is C++ and
 * the guest policy is freestanding, so the property that matters has to
 * be reachable from a host test.  The test calls the SHIPPED function;
 * it does not re-implement it.
 *
 * THE TWO RULES, AND WHY THEY ARE TWO
 * -----------------------------------
 *
 *   1. A REAL PROPOSAL IS A POSITION, so it REPLACES the tracked angle.
 *      This is the fix.
 *
 *   2. THE NaN SENTINEL LEAVES THE TRACKED ANGLE ALONE.  `LATCH_NAN_MRAD`
 *      is INT32_MIN; the supervisor flags it (LATCH_FAULT_NAN) and the
 *      PLANT DOES NOT MOVE.  The arm did not move to an impossible
 *      angle -- it stayed where it was.
 *
 * IT IS PROVED NON-VACUOUS
 * ------------------------
 * The DEFECTIVE accumulator is implemented here, and the test asserts
 * that it AGREES with the shipped decision on the FIRST proposal and
 * DISAGREES from the second on.  That is the shape of the bug: it is
 * invisible in the first frame (which is why it survived) and wrong in
 * every frame after it.  A test that only checked the shipped function
 * would pass with the shipped function replaced by anything at all.
 *
 * THE CROSS-BOUNDARY CONSTANT
 * ---------------------------
 * The guest is freestanding and cannot include qnx/latch_protocol.h, so
 * the NaN sentinel is written down TWICE -- once in the guest header and
 * once in the protocol.  Two copies of one constant are two sources of
 * truth, so this test includes BOTH headers and asserts them EQUAL AT
 * COMPILE TIME.  If either copy drifts, this file does not compile, and
 * the gate that compiles it fails.
 *
 * It runs on the host, so it is part of `make check-governor` and it runs
 * in CI.
 */

#include "../guest/latch_infer_angle.h"
#include "latch_protocol.h"

#include <stdio.h>
#include <stdint.h>

/*
 * THE CROSS-BOUNDARY CONSTANT, ASSERTED AT COMPILE TIME.
 *
 * The guest's copy of the sentinel and the supervisor's copy must be the
 * SAME value.  If they are not, the guest would treat a legal angle as a
 * fault (or the other way round), and the guest is the untrusted side.
 */
_Static_assert(LATCH_INFER_NAN_MRAD == LATCH_NAN_MRAD,
               "the guest's NaN sentinel must be the SUPERVISOR's NaN "
               "sentinel: one wire constant, one value");
_Static_assert(LATCH_INFER_NAN_MRAD == INT32_MIN,
               "the NaN sentinel is INT32_MIN on both sides of the wire");
_Static_assert(LATCH_NAN_MRAD == INT32_MIN,
               "the supervisor's NaN sentinel is INT32_MIN");

static int g_checks = 0;
static int g_failures = 0;

static void check(int ok, const char *what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        printf("  FAIL: %s\n", what);
    }
}

/*
 * THE DEFECTIVE ACCUMULATOR, kept here so the test can prove it is
 * non-vacuous.
 *
 * This is what the inference program used to do: it added the proposed
 * POSITION to the tracked angle.  It is only ever called with small
 * values, so the addition cannot overflow and the undefined behaviour
 * cannot be confused with the property under test.
 */
static int32_t old_accumulate(int32_t current, int32_t proposed) {
    return current + proposed;
}

/* ---------------------------------------------------------------------- */
/* 1. THE NaN SENTINEL LEAVES THE ANGLE ALONE                              */
/* ---------------------------------------------------------------------- */
static void test_nan_leaves_the_angle_alone(void) {
    check(LATCH_INFER_NAN_MRAD == LATCH_NAN_MRAD,
          "the guest's NaN sentinel is the supervisor's NaN sentinel");
    check(LATCH_INFER_NAN_MRAD == INT32_MIN,
          "the NaN sentinel is INT32_MIN");
    check(latch_infer_angle_is_nan(LATCH_INFER_NAN_MRAD) == 1,
          "the sentinel is recognised as the sentinel");
    check(latch_infer_angle_is_nan(0) == 0,
          "zero is not the sentinel");
    check(latch_infer_angle_is_nan(1000) == 0,
          "a legal angle is not the sentinel");
    check(latch_infer_angle_is_nan(INT32_MIN + 1) == 0,
          "the most negative LEGAL angle is not the sentinel");

    check(latch_infer_next_angle(0, LATCH_INFER_NAN_MRAD) == 0,
          "a NaN proposal from rest leaves the angle at rest");
    check(latch_infer_next_angle(123, LATCH_INFER_NAN_MRAD) == 123,
          "a NaN proposal leaves the angle alone");
    check(latch_infer_next_angle(-456, LATCH_INFER_NAN_MRAD) == -456,
          "a NaN proposal leaves a negative angle alone");
    check(latch_infer_next_angle(INT32_MAX, LATCH_INFER_NAN_MRAD) == INT32_MAX,
          "a NaN proposal leaves the largest angle alone");
    check(latch_infer_next_angle(INT32_MIN + 1, LATCH_INFER_NAN_MRAD) ==
              INT32_MIN + 1,
          "a NaN proposal leaves the most negative legal angle alone");

    /* The supervisor agrees on what the sentinel MEANS: it is a named
     * fault, and it is in the wire-fault mask. */
    check(LATCH_FAULT_NAN != 0u,
          "the supervisor has a named fault for the NaN sentinel");
    check((LATCH_FAULT_WIRE_MASK & LATCH_FAULT_NAN) != 0u,
          "the supervisor's wire-fault mask includes the NaN fault");
}

/* ---------------------------------------------------------------------- */
/* 2. A REAL PROPOSAL IS A POSITION, SO IT REPLACES THE ANGLE              */
/* ---------------------------------------------------------------------- */
static void test_a_proposal_replaces_the_angle(void) {
    check(latch_infer_next_angle(0, 100) == 100,
          "a proposal from rest IS the new angle");
    check(latch_infer_next_angle(100, 200) == 200,
          "a larger proposal replaces the angle -- it is NOT added to it");
    check(latch_infer_next_angle(100, 50) == 50,
          "a smaller proposal replaces the angle -- it is NOT added to it");
    check(latch_infer_next_angle(0, -100) == -100,
          "a negative proposal is the new angle");
    check(latch_infer_next_angle(0, 0) == 0,
          "a zero proposal is the new angle");
    check(latch_infer_next_angle(0, 1) == 1,
          "the smallest positive proposal is the new angle");
    check(latch_infer_next_angle(0, -1) == -1,
          "the smallest negative proposal is the new angle");
    check(latch_infer_next_angle(0, INT32_MAX) == INT32_MAX,
          "the largest angle is accepted without overflowing");
    check(latch_infer_next_angle(0, INT32_MIN + 1) == INT32_MIN + 1,
          "the most negative LEGAL angle is accepted");
    check(latch_infer_next_angle(123, INT32_MIN + 1) == INT32_MIN + 1,
          "the most negative legal angle replaces a positive one");
    /* The signed envelope's limits, so the rule is exercised at the
     * boundary the plant actually lives in. */
    check(latch_infer_next_angle(0, 1000) == 1000,
          "the envelope's upper limit is accepted");
    check(latch_infer_next_angle(0, -1000) == -1000,
          "the envelope's lower limit is accepted");
    check(latch_infer_next_angle(900, -1000) == -1000,
          "a proposal across the whole envelope replaces the angle");
}

/* ---------------------------------------------------------------------- */
/* 3. THE ACCUMULATION IS GONE                                            */
/* ---------------------------------------------------------------------- */
static void test_the_accumulation_is_gone(void) {
    /* Two steps.  The old code ended at 350. */
    int32_t t = latch_infer_next_angle(0, 100);
    t = latch_infer_next_angle(t, 250);
    check(t == 250,
          "two proposals leave the angle at the SECOND one, not at the sum");

    /* Three steps.  The old code ended at 310. */
    t = latch_infer_next_angle(0, 100);
    t = latch_infer_next_angle(t, 250);
    t = latch_infer_next_angle(t, -40);
    check(t == -40,
          "three proposals leave the angle at the THIRD one, not at the sum");

    /* Repeating ONE proposal must not drift: the old code added it
     * again on every iteration. */
    t = 0;
    for (int i = 0; i < 100; ++i) {
        t = latch_infer_next_angle(t, 37);
    }
    check(t == 37,
          "repeating one proposal a hundred times leaves the angle at that "
          "proposal -- the old code drifted by 3700 mrad");

    /* A NaN in the middle: the angle is left alone, and the NEXT real
     * proposal sets it. */
    t = latch_infer_next_angle(0, 100);
    t = latch_infer_next_angle(t, LATCH_INFER_NAN_MRAD);
    check(t == 100,
          "a NaN between two proposals leaves the angle alone");
    t = latch_infer_next_angle(t, -25);
    check(t == -25,
          "the proposal after a NaN still sets the angle");

    /* The START angle does not survive into the first tracked value: the
     * first proposal is a position, and it is the angle. */
    check(latch_infer_next_angle(500, 100) == 100,
          "the start angle does not survive the first proposal");
}

/* ---------------------------------------------------------------------- */
/* 4. THE DEFECTIVE ACCUMULATOR IS CAUGHT (NON-VACUITY)                     */
/* ---------------------------------------------------------------------- */
static void test_the_old_accumulator_is_caught(void) {
    /* It agrees on the FIRST proposal -- which is exactly why the bug
     * survived: the first frame looked right. */
    check(old_accumulate(0, 100) == latch_infer_next_angle(0, 100),
          "the defective accumulator agrees on the FIRST proposal -- which "
          "is why the defect survived");

    /* And it disagrees from the second on. */
    int32_t shipped = latch_infer_next_angle(latch_infer_next_angle(0, 100), 250);
    int32_t old = old_accumulate(old_accumulate(0, 100), 250);
    check(old == 350,
          "the defective accumulator ends at the SUM after two proposals");
    check(shipped == 250,
          "the shipped decision ends at the SECOND proposal");
    check(old != shipped,
          "the shipped decision and the defective accumulator DISAGREE "
          "after two proposals -- so the test would fail on the defect");

    /* The error grows without bound: the defect is not a constant
     * offset that a tolerance would hide. */
    int32_t s = 0;
    int32_t o = 0;
    for (int i = 0; i < 20; ++i) {
        s = latch_infer_next_angle(s, 10);
        o = old_accumulate(o, 10);
    }
    check(s == 10,
          "the shipped decision is still at the last proposal after 20 steps");
    check(o == 200,
          "the defective accumulator has drifted to 200 mrad after 20 "
          "steps");
    check((o - s) == 190,
          "the defect's error GROWS with every step -- it is not a "
          "constant offset");
}

/* ---------------------------------------------------------------------- */
/* 5. THE RULE IS TOTAL                                                   */
/* ---------------------------------------------------------------------- */
static void test_the_rule_is_total(void) {
    int bad = 0;
    for (int32_t p = -1000; p <= 1000; ++p) {
        if (latch_infer_next_angle(-12345, p) != p) {
            ++bad;
        }
    }
    check(bad == 0,
          "every legal angle in the envelope replaces the tracked angle "
          "(2001 cases)");

    bad = 0;
    for (int32_t c = -1000; c <= 1000; ++c) {
        if (latch_infer_next_angle(c, LATCH_INFER_NAN_MRAD) != c) {
            ++bad;
        }
    }
    check(bad == 0,
          "every angle in the envelope survives a NaN proposal "
          "(2001 cases)");

    bad = 0;
    for (int32_t c = -1000; c <= 1000; ++c) {
        if (latch_infer_next_angle(c, 0) != 0) {
            ++bad;
        }
    }
    check(bad == 0,
          "every angle in the envelope is replaced by a zero proposal "
          "(2001 cases)");
}

/* ---------------------------------------------------------------------- */
/* 6. THE SUPERVISOR'S OWN RULE, READ FROM THE PROTOCOL                    */
/* ---------------------------------------------------------------------- */
static void test_the_supervisor_agrees(void) {
    check(LATCH_NAN_MRAD == INT32_MIN,
          "the supervisor's sentinel is INT32_MIN");
    check(LATCH_FAULT_NAN != 0u,
          "the supervisor names the NaN fault");
    check((LATCH_FAULT_WIRE_MASK & LATCH_FAULT_NAN) != 0u,
          "the NaN fault is in the wire-fault mask, so a NaN proposal is "
          "not accepted quietly");

    /* The guest's decision and the supervisor's rule agree on the ONE
     * case where they could disagree: the sentinel is the only value
     * that is not a position. */
    check(latch_infer_next_angle(77, LATCH_NAN_MRAD) == 77,
          "the guest leaves the angle alone on exactly the value the "
          "supervisor flags");
}

int main(void) {
    printf("[LATCH_INFER_ANGLE] the inference program's tracked angle must "
           "be the PROPOSED POSITION, not an accumulated delta\n");

    test_nan_leaves_the_angle_alone();
    test_a_proposal_replaces_the_angle();
    test_the_accumulation_is_gone();
    test_the_old_accumulator_is_caught();
    test_the_rule_is_total();
    test_the_supervisor_agrees();

    printf("== %d checks, %d failures ==\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("[LATCH_INFER_ANGLE] PASS: %d checks, 0 failures -- a proposal "
               "REPLACES the tracked angle, the NaN sentinel leaves it "
               "alone, and the defective accumulator is proved to disagree\n",
               g_checks);
        return 0;
    }
    return 1;
}
