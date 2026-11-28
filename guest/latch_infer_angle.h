/*
 * guest/latch_infer_angle.h
 *
 * THE INFERENCE PROGRAM'S TRACKED ANGLE, AS A PURE FUNCTION  (NEW-7)
 * =================================================================
 *
 * WHAT THIS FILE IS FOR
 * ---------------------
 * The experimental in-guest inference program asks the model for a target
 * angle, puts the model's answer on the wire, and keeps a running "where
 * is the arm now" number that goes into the PROMPT -- so the model can
 * plan from the plant's current state.
 *
 * That number was updated with the WRONG OPERATION, and the mistake was
 * invisible in the first frame and unbounded in every frame after it:
 *
 *     theta += d.action.u_mrad;      <-- THE DEFECT
 *
 * `u_mrad` is NOT a step.  It is the PROPOSED POSITION, in milliradians,
 * and three independent parts of this tree say so:
 *
 *   * qnx/latch_protocol.h calls it "Proposed position in manifest units"
 *     and "Proposed joint angle in milliradians";
 *
 *   * the SUPERVISOR treats it as a position -- it computes the step as
 *     the DIFFERENCE, and in 64 bits because the difference overflows in
 *     32:
 *
 *         int64_t v_step = (int64_t)u_mrad - (int64_t)theta_cur;
 *
 *   * and the applied angle is the plant's NEW ANGLE, not the step, so
 *     the third number on the wire is an ABSOLUTE angle.
 *
 * So the guest was adding a POSITION to a POSITION.  After k proposals
 * p_1 .. p_k from a start angle s, the guest believed the arm was at
 *
 *     s + p_1 + p_2 + ... + p_k
 *
 * while the arm was at p_k.  The error grew by p_k at every step and
 * never came back.  A model that proposed +100 mrad twice left the guest
 * believing the arm was 200 mrad further out than it was, and the PROMPT
 * -- the only thing the model ever saw about the plant -- carried that
 * lie back to the model on the next iteration, which then planned from
 * it.
 *
 * THE RULE
 * --------
 * A proposal is a POSITION, so the tracked angle after a proposal IS
 * that proposal:
 *
 *     next(current, proposed) = proposed
 *
 * with ONE exception, and the exception is the one the supervisor
 * already has: the NaN sentinel.
 *
 *     next(current, LATCH_NAN_MRAD) = current
 *
 * `LATCH_NAN_MRAD` is INT32_MIN, the wire's "this proposal is not a
 * number" sentinel.  The supervisor flags it (LATCH_FAULT_NAN) and the
 * PLANT DOES NOT MOVE.  So the tracked angle must not become "not a
 * number" either: the arm did not move to an impossible angle, it stayed
 * where it was.
 *
 * WHAT THIS DOES NOT CLAIM
 * -------------------------
 * The tracked angle is the LAST PROPOSED POSITION.  It is NOT the
 * plant's MEASURED angle and NOT the supervisor's applied angle:
 *
 *   * this profile has no feedback channel from the supervisor back to
 *     the guest, so the guest cannot know what was applied;
 *
 *   * the supervisor owns the ENVELOPE and the SLEW LIMIT, and it may
 *     clamp or veto a proposal the guest has already recorded.
 *
 * The guest deliberately does NOT clamp the tracked angle to the
 * envelope.  The envelope lives in the SIGNED CONTRACT, in the QNX tree,
 * and the guest is freestanding and untrusted; a clamp here would be a
 * SECOND source of truth for a limit the supervisor already enforces --
 * and two sources of truth for a safety limit can disagree, which is the
 * failure this programme exists to remove.  (This is the same rule the
 * real-time requirement follows: DERIVE the requirement from the one
 * source that already carries it, and do not add a second.)
 *
 * WHY A SEPARATE HEADER
 * ---------------------
 * The inference program is C++ and the host test is C, and the decision
 * is the part that can go wrong -- so it is written out as a PURE
 * function that both can call.  This is the same arrangement the guest's
 * LFBK decoder uses (guest/latch_fb_decode.h) and the soak's deadline
 * pacer uses (guest/latch_soak_pace.h): one copy, included by the
 * program AND by a host-side test, so the two cannot drift.
 *
 * The NaN sentinel is the one protocol constant that appears on BOTH
 * sides of the trust boundary -- the guest is freestanding and cannot
 * include qnx/latch_protocol.h, so it carries its own copy.  Two copies
 * of one constant are two sources of truth, so the host test
 * (qnx/latch_infer_angle_test.c) includes BOTH headers and asserts
 * them equal at COMPILE time, and the gate checks that the assertion is
 * there.
 *
 * It is freestanding-safe: <stdint.h> and nothing else.
 */

#ifndef LATCH_INFER_ANGLE_H_
#define LATCH_INFER_ANGLE_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * THE NaN SENTINEL, AS THE GUEST SEES IT.
 *
 * The guest cannot include qnx/latch_protocol.h (it is freestanding and
 * the QNX tree is not reachable from the guest), so it carries its own
 * copy of the wire's "not a number" sentinel.  The COPY is the point:
 * qnx/latch_protocol.h says
 *
 *     #define LATCH_NAN_MRAD  INT32_MIN
 *
 * and this says the same thing, and qnx/latch_infer_angle_test.c
 * asserts that they are the same VALUE at compile time.  A drift
 * between the two copies would mean the guest treated a legal angle as
 * a fault and the supervisor treated a fault as a legal angle -- and
 * the guest is the untrusted side, so it is the side that must not get
 * to reinterpret the sentinel.
 */
#define LATCH_INFER_NAN_MRAD  ((int32_t)INT32_MIN)

/*
 * Is this proposal the "not a number" sentinel?
 *
 * Kept separate from the decision so that the CALLER can ask the
 * question without reproducing the rule, and so that a gate can read
 * the rule out of ONE place.
 */
static inline int latch_infer_angle_is_nan(int32_t proposed) {
    return (proposed == LATCH_INFER_NAN_MRAD) ? 1 : 0;
}

/*
 * THE DECISION: the tracked angle after a proposal.
 *
 * `current`  the angle the guest is tracking now;
 * `proposed` the model's new proposal -- an ABSOLUTE position.
 *
 * Two cases, and only two:
 *
 *   * a REAL proposal is a POSITION, so it REPLACES the tracked angle.
 *     It is not added to it.  This is the whole fix: the accumulated
 *     sum is the defect, and the position is the truth.
 *
 *   * the NaN sentinel means "not a number", and the plant does not
 *     move when it sees one, so the tracked angle is left ALONE.  It is
 *     not set to the sentinel: the arm did not move to an impossible
 *     angle, it stayed where it was.
 *
 * The function is TOTAL -- every pair of int32_t values has an answer,
 * and no arithmetic is done, so there is nothing to overflow.
 */
static inline int32_t latch_infer_next_angle(int32_t current, int32_t proposed) {
    if (latch_infer_angle_is_nan(proposed)) {
        return current;
    }
    return proposed;
}

#ifdef __cplusplus
}
#endif

#endif /* LATCH_INFER_ANGLE_H_ */
