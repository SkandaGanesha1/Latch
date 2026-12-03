/*
 * latch_wire_conformance_test.c -- THE WIRE CONFORMANCE TEST.
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * The v2 wire frame is implemented TWICE, on the two sides of the trust
 * boundary:
 *
 *     the GUEST   guest/latch_action.c   latch_wire_v2_pack()
 *                                           latch_wire_v2_check()
 *                                           latch_wire_v2_restamp()
 *     the HOST    qnx/governor_wire.c     governor_wire_v2_parse()
 *
 * Both are compiled into THIS program, and the program asserts that they
 * AGREE.  That is the only thing that makes the pair a conformance
 * relationship rather than two implementations that happen to work.
 *
 * A CONFORMANCE TEST IS NOT "both accept a good frame".  It is: for every
 * frame, the two implementations reach the SAME conclusion about the
 * bytes.  And the ways they can drift are all invisible to a test that
 * only checks the happy path:
 *
 *   * the magic moves, or one side spells it differently -> every frame
 *     the guest sends is silently DROPPED by the host (the system fails
 *     closed, so it looks like "the guest went quiet");
 *   * the CRC's COVERAGE moves -> the host drops every frame, for a
 *     reason that looks exactly like a noisy transport;
 *   * the CRC's POLYNOMIAL differs -> same;
 *   * a FIELD moves -> the host reads the wrong number and applies the
 *     wrong angle, which is the WORST outcome of the four, because it is
 *     not a failure at all.
 *
 * Every one of those is a single-character edit in one of the two files,
 * and none of them is caught by anything else in this repository: the
 * unit tests on each side test that side, and the on-target run proves
 * that the CURRENT pair agrees -- not that it CANNOT drift.
 *
 * WHAT IS ASSERTED
 * ----------------
 * For a frame the GUEST packs:
 *
 *   1. the HOST's parser accepts it, and reads back every field the
 *      GUEST put in it -- the layout agrees;
 *   2. corrupting the MAGIC, the VERSION or the JOINT makes BOTH sides
 *      reject it -- they look at the same bytes for the same reason;
 *   3. corrupting a byte under the CRC's HEAD coverage, under its TAIL
 *      coverage, or the CRC field itself, makes BOTH sides reject it --
 *      the CRC's coverage agrees;
 *   4. a frame of the WRONG LENGTH is rejected by both;
 *   5. the GUEST's RESTAMP (which rewrites the sequence number and the
 *      coherence counter and recomputes the CRC) still produces a frame
 *      the HOST accepts -- the restamp's coverage agrees with the host's.
 *
 * THE HOST IS ALLOWED TO BE STRICTER
 * ----------------------------------
 * The host's parser also applies the KIND rules (a command needs an
 * explicit unit id, a heartbeat carries no command, ...), and the guest's
 * structural checker deliberately does not: the host owns the safety
 * decision, the guest only owns the structure.  So the host may report
 * LATCH_FAULT_RESERVED where the guest reports "well formed".  What may
 * NOT happen is the host reporting LATCH_FAULT_MAGIC or LATCH_FAULT_CRC
 * for a frame the guest considers well formed -- that would mean the two
 * sides disagree about the BYTES, which is exactly the drift this file
 * exists to catch.
 */

#include "governor_wire.h"
#include "latch_protocol.h"

#include "../guest/latch_action.h"

#include <stdio.h>
#include <string.h>

static int g_failures = 0;

/* The host's STRUCTURAL faults: the two that mean "these bytes are not a
 * frame I understand".  LATCH_FAULT_RESERVED is the host's own extra
 * authority over the KIND rules, and is deliberately not in this set. */
#define HOST_STRUCTURAL_FAULTS \
    (LATCH_FAULT_MAGIC | LATCH_FAULT_CRC)

static void report(const char *label, int ok, const char *detail) {
    if (ok) {
        return;
    }
    fprintf(stderr, "[WIRE-CONFORMANCE] FAIL %s: %s\n", label, detail);
    g_failures++;
}

/* The guest's checker returns a NEGATIVE code for each structural
 * failure.  This maps it onto the host's fault bits, so that the two
 * sides can be compared field by field instead of "both said no". */
static uint16_t guest_faults(int guest_verdict) {
    switch (guest_verdict) {
    case 0:
        return LATCH_FAULT_NONE;
    case -1: /* the length is wrong */
    case -2: /* the magic is wrong */
    case -3: /* the version is wrong */
    case -4: /* the joint is wrong */
        return LATCH_FAULT_MAGIC;
    case -5: /* the CRC is wrong */
        return LATCH_FAULT_CRC;
    default:
        return LATCH_FAULT_RESERVED;
    }
}

/* Pack with the GUEST, and assert that the HOST accepts it and reads
 * back exactly what the guest put in. */
static void check_round_trip(const char *label,
                             uint8_t kind,
                             uint32_t seq,
                             uint32_t coherence,
                             int32_t value,
                             uint32_t confidence_q8,
                             uint8_t agent_state,
                             uint32_t unit_id) {
    uint8_t frame[64];
    governor_wire_message_t message;
    uint16_t host_faults;
    int guest_verdict;

    memset(frame, 0, sizeof(frame));
    latch_wire_v2_pack(frame, kind, seq, coherence, value,
                       confidence_q8, agent_state, unit_id);

    guest_verdict = latch_wire_v2_check(frame, LATCH_WIRE_V2_SIZE);
    host_faults = governor_wire_v2_parse(frame, LATCH_WIRE_V2_SIZE, &message);

    if (guest_verdict != 0) {
        char detail[128];
        snprintf(detail, sizeof(detail),
                 "the GUEST's own checker rejected the frame it just packed "
                 "(code %d)", guest_verdict);
        report(label, 0, detail);
        return;
    }
    if ((host_faults & HOST_STRUCTURAL_FAULTS) != 0u) {
        char detail[128];
        snprintf(detail, sizeof(detail),
                 "the HOST rejected a frame the GUEST packed (faults 0x%04x)",
                 (unsigned int)host_faults);
        report(label, 0, detail);
        return;
    }
    if (message.kind != (governor_wire_kind_t)kind ||
        message.seq != seq ||
        message.u_mrad != value ||
        message.confidence_q8 != (uint8_t)confidence_q8 ||
        message.agent_state != agent_state ||
        message.coherence_ctr != (coherence & 0x00FFFFFFu) ||
        message.unit_id != unit_id) {
        report(label, 0,
               "the HOST read back different values than the GUEST wrote "
               "(kind, seq, value, confidence, agent_state, coherence and "
               "unit_id must all round-trip)");
    }
}

/* Corrupt one byte of a well-formed frame and assert that BOTH sides
 * reject it, with the SAME fault class. */
static void check_both_reject(const char *label,
                              size_t offset,
                              uint8_t xor_mask,
                              uint16_t expected_host_fault) {
    uint8_t frame[64];
    governor_wire_message_t message;
    uint16_t host_faults;
    int guest_verdict;

    memset(frame, 0, sizeof(frame));
    /* A command with an explicit unit id: it satisfies the host's kind
     * rules, so the ONLY reason to reject it is the corruption. */
    latch_wire_v2_pack(frame, LATCH_GOV_KIND_CMD_V2, 11u, 0u, 250,
                       128u, 1u, 0x51CEu);

    frame[offset] ^= xor_mask;

    guest_verdict = latch_wire_v2_check(frame, LATCH_WIRE_V2_SIZE);
    host_faults = governor_wire_v2_parse(frame, LATCH_WIRE_V2_SIZE, &message);

    if (guest_verdict == 0) {
        report(label, 0,
               "the GUEST's checker accepted a corrupted frame -- the two "
               "sides do not agree on which bytes the corruption touches");
        return;
    }
    if ((host_faults & expected_host_fault) == 0u) {
        char detail[160];
        snprintf(detail, sizeof(detail),
                 "the HOST did not report the expected fault 0x%04x for the "
                 "corrupted frame (it reported 0x%04x)",
                 (unsigned int)expected_host_fault,
                 (unsigned int)host_faults);
        report(label, 0, detail);
        return;
    }
    if ((guest_faults(guest_verdict) & expected_host_fault) == 0u) {
        char detail[160];
        snprintf(detail, sizeof(detail),
                 "the GUEST rejected the corrupted frame for a DIFFERENT "
                 "reason than the HOST (guest code %d, host fault 0x%04x)",
                 guest_verdict, (unsigned int)host_faults);
        report(label, 0, detail);
    }
}

int main(void) {
    uint8_t frame[64];
    governor_wire_message_t message;
    uint16_t host_faults;
    int guest_verdict;

    /* --- 1. THE FRAME LAYS OUT THE SAME ON BOTH SIDES ------------------- */
    check_round_trip("the guest's command frame", LATCH_GOV_KIND_CMD_V2,
                     7u, 23u, 250, 128u, 1u, 0xA11CEu);
    check_round_trip("the guest's heartbeat frame", LATCH_GOV_KIND_HEARTBEAT,
                     8u, 0u, 0, 0u, 0u, 0u);
    check_round_trip("the guest's legacy command frame", 0u /* GOVERNOR_WIRE_CMD */,
                     9u, 0u, 125, 0u, 0u, 0u);
    check_round_trip("the guest's shrink-request frame",
                     LATCH_GOV_KIND_SHRINK_REQ, 10u, 0u, 80, 128u, 0u, 0u);

    /* --- 2. THE HEADER IS READ THE SAME WAY ----------------------------- */
    check_both_reject("a corrupted magic", 3u, 0x01u, LATCH_FAULT_MAGIC);
    check_both_reject("a corrupted version", 4u, 0x01u, LATCH_FAULT_MAGIC);
    check_both_reject("a corrupted joint", 6u, 0x01u, LATCH_FAULT_MAGIC);

    /* --- 3. THE CRC COVERS THE SAME BYTES ------------------------------- */
    /* The HEAD: bytes [0..16) -- the sequence number lives here. */
    check_both_reject("a corrupted sequence number", 8u, 0x01u,
                      LATCH_FAULT_CRC);
    /* The TAIL: bytes [20..32) -- the confidence lives here. */
    check_both_reject("a corrupted confidence", 20u, 0x01u, LATCH_FAULT_CRC);
    /* The CRC field itself. */
    check_both_reject("a corrupted CRC", 16u, 0x01u, LATCH_FAULT_CRC);

    /* --- 4. THE LENGTH IS THE SAME --------------------------------------- */
    memset(frame, 0, sizeof(frame));
    latch_wire_v2_pack(frame, LATCH_GOV_KIND_CMD_V2, 11u, 0u, 250,
                       128u, 1u, 0x51CEu);
    guest_verdict = latch_wire_v2_check(frame, LATCH_WIRE_V2_SIZE - 1u);
    host_faults = governor_wire_v2_parse(frame, LATCH_WIRE_V2_SIZE - 1u,
                                         &message);
    report("a frame that is one byte short",
           guest_verdict != 0 && (host_faults & LATCH_FAULT_MAGIC) != 0u,
           "a short frame must be rejected by BOTH sides");

    /* --- 5. THE RESTAMP'S COVERAGE IS THE HOST'S ------------------------ */
    memset(frame, 0, sizeof(frame));
    latch_wire_v2_pack(frame, LATCH_GOV_KIND_CMD_V2, 11u, 5u, 250,
                       128u, 1u, 0x51CEu);
    latch_wire_v2_restamp(frame, 77u, 0x00ABCDEFu);
    guest_verdict = latch_wire_v2_check(frame, LATCH_WIRE_V2_SIZE);
    host_faults = governor_wire_v2_parse(frame, LATCH_WIRE_V2_SIZE, &message);
    report("the guest's restamped frame",
           guest_verdict == 0 &&
               (host_faults & HOST_STRUCTURAL_FAULTS) == 0u &&
               message.seq == 77u &&
               message.coherence_ctr == 0x00ABCDEFu,
           "a restamped frame must still be accepted by the HOST, with the "
           "new sequence number and coherence counter -- the restamp's CRC "
           "coverage must be the HOST's coverage");

    /* --- 6. RESEALED SINGLE-BIT STRUCTURAL CASES ------------------------ */
    /*
     * Exercise each bit in the CRC-covered bytes of one command frame. A
     * byte is corrupted, the CRC is recomputed over the CORRUPTED frame
     * (so the CRC is not what rejects it), and the two sides are asked
     * for their verdicts.  The host may add LATCH_FAULT_RESERVED for the
     * KIND rules; it may NOT add MAGIC or CRC where the guest found the
     * frame well formed, and it may NOT find the frame well formed where
     * the guest rejected it. Invalid kind is a separate case: the host
     * classifies it as MAGIC while the guest leaves kind validation to it.
     */
    unsigned int structurally_accepted = 0u;
    unsigned int structurally_rejected = 0u;
    unsigned int resealed_cases = 0u;
    for (size_t offset = 0u; offset < LATCH_WIRE_V2_SIZE; ++offset) {
        /* Resealing overwrites the CRC field, so flipping it would not
         * exercise a changed frame. CRC corruption is tested above. */
        if (offset >= 16u && offset < 20u) continue;
        for (uint8_t mask = 0x01u; mask != 0x00u; mask = (uint8_t)(mask << 1u)) {
            uint32_t resealed;
            uint8_t reseal_input[28];
            size_t i;
            int guest_after;
            uint16_t host_after;

            ++resealed_cases;

            memset(frame, 0, sizeof(frame));
            latch_wire_v2_pack(frame, LATCH_GOV_KIND_CMD_V2, 11u, 0u, 250,
                               128u, 1u, 0x51CEu);
            frame[offset] ^= mask;

            /* Re-seal over the CORRUPTED bytes, using the GUEST's own
             * CRC implementation: the frame is now internally
             * consistent, so the only thing that can reject it is a
             * disagreement about the STRUCTURE. */
            for (i = 0u; i < 16u; ++i) {
                reseal_input[i] = frame[i];
            }
            for (i = 0u; i < 12u; ++i) {
                reseal_input[16u + i] = frame[20u + i];
            }
            resealed = latch_crc32_ieee(reseal_input, sizeof(reseal_input));
            frame[16] = (uint8_t)(resealed & 0xFFu);
            frame[17] = (uint8_t)((resealed >> 8u) & 0xFFu);
            frame[18] = (uint8_t)((resealed >> 16u) & 0xFFu);
            frame[19] = (uint8_t)((resealed >> 24u) & 0xFFu);

            guest_after = latch_wire_v2_check(frame, LATCH_WIRE_V2_SIZE);
            host_after = governor_wire_v2_parse(frame, LATCH_WIRE_V2_SIZE,
                                                &message);

            if ((host_after & LATCH_FAULT_CRC) != 0u ||
                guest_faults(guest_after) == LATCH_FAULT_CRC) {
                report("resealed frame CRC", 0,
                       "a resealed case was rejected for CRC");
                return 1;
            }
            if (guest_after == 0) ++structurally_accepted;
            else ++structurally_rejected;

            if (frame[LATCH_WIRE_OFF_KIND] > GOVERNOR_WIRE_SHRINK_REQ) {
                if (guest_after != 0 || (host_after & LATCH_FAULT_MAGIC) == 0u) {
                    report("invalid kind", 0,
                           "guest structure must pass and host must reject the kind");
                    return 1;
                }
                continue;
            }

            if (guest_after == 0 && (host_after & HOST_STRUCTURAL_FAULTS) != 0u) {
                char detail[200];
                snprintf(detail, sizeof(detail),
                         "at byte %zu (mask 0x%02x) the GUEST says the frame "
                         "is well formed and the HOST reports faults 0x%04x",
                         offset, (unsigned int)mask,
                         (unsigned int)host_after);
                report("the two sides agree", 0, detail);
                return 1;
            }
            if (guest_after != 0 && (host_after & HOST_STRUCTURAL_FAULTS) == 0u) {
                char detail[200];
                snprintf(detail, sizeof(detail),
                         "at byte %zu (mask 0x%02x) the GUEST rejects the "
                         "frame (code %d) and the HOST accepts it",
                         offset, (unsigned int)mask, guest_after);
                report("the two sides agree", 0, detail);
                return 1;
            }
        }
    }

    report("resealed cases exercise both outcomes",
           structurally_accepted > 0u && structurally_rejected > 0u,
           "the cases must include structurally accepted and rejected frames");

    /* The COUNT is reported, because the demo storyboard quotes it.  A
     * number a reader quotes and a number the sweep computes have to be
     * the same number, and the only way to guarantee that is to have the
     * sweep print its own count. */
    printf("[WIRE-CONFORMANCE] resealed single-bit cases: %u "
           "(%u structurally accepted, %u structurally rejected)\n",
           resealed_cases, structurally_accepted, structurally_rejected);

    if (g_failures != 0) {
        fprintf(stderr, "[WIRE-CONFORMANCE] FAIL: %d conformance "
                "assertion(s) failed\n", g_failures);
        return 1;
    }

    puts("[WIRE-CONFORMANCE] PASS: the GUEST's packer/checker/restamp and "
         "the HOST's parser agree on the frame's magic, version, joint, "
         "length, field layout and CRC coverage on the exercised cases");
    return 0;
}
