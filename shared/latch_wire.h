/*
 * shared/latch_wire.h -- THE WIRE CONTRACT, DEFINED EXACTLY ONCE.
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * The LATCH wire frame crosses a TRUST BOUNDARY.  On one side of it the
 * guest packs a frame (`guest/latch_action.c`, freestanding AArch64 C, and
 * `guest/latch_guest_init.c`, a freestanding Linux /init); on the other the
 * trusted QNX supervisor parses one (`qnx/governor_wire.c`).  Each side
 * carries its OWN implementation -- deliberately, because the guest is
 * untrusted and must not link against the host's code.
 *
 * Two implementations of one format need ONE definition of the format.
 * Until this file existed, the magic, the versions, the joint byte, the
 * frame size, the CRC's polynomial, the CRC's coverage and the FIELD
 * OFFSETS were written out again in each implementation -- seven places,
 * fourteen constants, no cross-check.  The drift is not hypothetical:
 *
 *   * if the guest's magic and the host's magic differ, the supervisor
 *     drops EVERY frame, and the symptom is "the guest went quiet";
 *   * if the CRC's coverage differs by one byte, the supervisor drops
 *     every frame, and the symptom is "the transport is noisy";
 *   * if a FIELD OFFSET differs, nothing is dropped at all -- the
 *     supervisor reads the WRONG NUMBER and applies the WRONG ANGLE.
 *     That last one is the dangerous one, because it is not a failure.
 *
 * So the constants live HERE, and both sides include this header.  The
 * numbers are not duplicated; they are referenced.  The gate
 * `verify_the_wire_contract_is_defined_once()` in
 * `tools/consistency_check.py` proves that no copy has crept back in, and
 * `qnx/latch_wire_conformance_test.c` proves that the two
 * IMPLEMENTATIONS still agree byte for byte.
 *
 * FREESTANDING BY DESIGN
 * ----------------------
 * This header uses only <stdint.h> and <stddef.h>.  It is included by the
 * guest's freestanding /init, which is built with -nostdlib
 * -ffreestanding, and by the host's QNX protocol header, which is built
 * with qcc.  It must never grow a libc dependency, and it must never
 * grow a QNX dependency: the whole point is that BOTH sides can have it.
 *
 * THE TWO VERSIONS
 * -----------------
 * Byte 4 carries the protocol version.  Version 1 is the legacy demo
 * frame; version 2 is the GOVERNOR frame, which is the one this file's
 * field offsets describe.  The two frames share their first sixteen bytes
 * (magic, version, joint, flags/kind, sequence number, proposed angle,
 * CRC); version 2 replaces the twelve reserved bytes with the
 * confidence, the agent state, the coherence counter and the unit id --
 * and the v2 CRC covers those twelve bytes TOO.
 *
 * THE CRC's COVERAGE
 * ------------------
 * The CRC field itself is at offset 16 and is four bytes wide, so it
 * cannot cover itself.  The v2 CRC therefore covers two ranges:
 *
 *      [0 .. 16)          the HEAD -- magic through the proposed angle
 *      [20 .. 32)         the TAIL -- confidence through the unit id
 *
 * and the four bytes in between are the CRC field.  The HOST and the
 * GUEST must cover the same bytes, or every frame is rejected; and the
 * coverage is expressed HERE, in one place, for both.
 */

#ifndef LATCH_SHARED_WIRE_H_
#define LATCH_SHARED_WIRE_H_

#include <stddef.h>
#include <stdint.h>

/* ==========================================================================
 * 1. The frame's identity
 * ========================================================================== */

/* "LATH" in ASCII, read as a little-endian uint32. */
#define LATCH_WIRE_MAGIC              0x4C415448u
/* Byte 4: the protocol version.  1 is the legacy demo frame. */
#define LATCH_WIRE_VERSION            1u
/* Byte 4: the protocol version of the GOVERNOR frame. */
#define LATCH_WIRE_VERSION_V2         2u
/* Byte 6: the "joint" byte.  0 only, in this build: the frame carries a
 * single joint's worth of state. */
#define LATCH_WIRE_JOINT              0u
/* The whole frame, in bytes. */
#define LATCH_WIRE_FRAME_BYTES        32u

/* ==========================================================================
 * 2. The CRC
 * ========================================================================== */

/* The reflected IEEE 802.3 polynomial. */
#define LATCH_CRC32_POLY_REFL         0xEDB88320u
/* The CRC field's width, in bytes -- the range it cannot cover. */
#define LATCH_CRC_FIELD_BYTES         4u
/* The HEAD coverage: bytes [0 .. 16). */
#define LATCH_CRC_COVERED_BYTES       16u
/* The TAIL coverage: bytes [20 .. 32). */
#define LATCH_CRC_TAIL_BYTES          12u
/* The reassembled CRC input's length: the two covered ranges, joined. */
#define LATCH_CRC_V2_INPUT_BYTES \
    (LATCH_CRC_COVERED_BYTES + LATCH_CRC_TAIL_BYTES)
/* Where the TAIL starts.  It is DERIVED, not written down: the tail runs
 * to the end of the frame, so it starts one tail-length before the end. */
#define LATCH_CRC_TAIL_OFFSET \
    (LATCH_WIRE_FRAME_BYTES - LATCH_CRC_TAIL_BYTES)

/* ==========================================================================
 * 3. The v2 field offsets
 * ========================================================================== */

#define LATCH_WIRE_OFF_MAGIC          0u
#define LATCH_WIRE_OFF_VERSION        4u
#define LATCH_WIRE_OFF_JOINT          6u
#define LATCH_WIRE_OFF_KIND           7u
#define LATCH_WIRE_OFF_SEQ            8u
#define LATCH_WIRE_OFF_VALUE          12u
#define LATCH_WIRE_OFF_CRC32            16u
#define LATCH_WIRE_OFF_CONFIDENCE_Q8     20u
#define LATCH_WIRE_OFF_AGENT_STATE    24u
#define LATCH_WIRE_OFF_COHERENCE      25u
#define LATCH_WIRE_OFF_UNIT_ID        28u

/* ==========================================================================
 * 4. The message kinds (byte 7 of the v2 frame)
 * ========================================================================== */

/* A legacy command: the confidence, the agent state, the coherence
 * counter and the unit id are all zero. */
#define LATCH_WIRE_KIND_CMD           0u
/* A heartbeat: the lease is alive, and the frame carries no command. */
#define LATCH_WIRE_KIND_HEARTBEAT     1u
/* A command from the guest's agent, with an explicit source unit. */
#define LATCH_WIRE_KIND_CMD_V2        2u
/* A request to shrink the envelope's acceleration limit. */
#define LATCH_WIRE_KIND_SHRINK_REQ    3u

/* ==========================================================================
 * 5. The legacy demo flags (byte 7 of the v1 frame)
 * ========================================================================== */

#define LATCH_WIRE_FLAG_NONE          0x00u
#define LATCH_WIRE_FLAG_DEMO          0x01u
#define LATCH_WIRE_FLAG_SILENCE       0x80u

/* ==========================================================================
 * 6. The "no proposal" sentinel
 * ========================================================================== */

/* The proposed angle's NaN: INT32_MIN, which is not a reachable angle in
 * any of the plants this repository ships.  It is a PROTOCOL value -- it
 * travels in the frame -- so it is defined with the rest of them. */
#define LATCH_NAN_MRAD                INT32_MIN

/* ==========================================================================
 * 7. The CRC-32 itself
 * ========================================================================== */

/*
 * The IEEE 802.3 CRC-32, reflected: polynomial 0xEDB88320, initial value
 * 0xFFFFFFFF, final XOR 0xFFFFFFFF.
 *
 * THIS IMPLEMENTATION IS SHARED, AND THAT IS THE POINT.  The host's
 * parser and the guest's packer each used to carry their own copy of this
 * function -- one `static inline` in qnx/latch_protocol.h, one exported
 * function in guest/latch_action.c -- with the same polynomial written out
 * twice.  Two copies of a CRC are two chances to compute different CRCs
 * for the same bytes, and the symptom would be "every frame is dropped".
 * There is now ONE implementation, included by both sides, so the
 * polynomial cannot drift and the two sides cannot disagree about it.
 *
 * It is `static inline` in a header, so each side still gets its OWN
 * machine code, compiled by its own compiler, inside its own binary: the
 * guest does not link against the host, and does not gain a dependency on
 * it.  This is the ordinary shared-ABI-header pattern, and it is what the
 * trust boundary requires -- a shared INTERFACE, never a shared object.
 */
static inline uint32_t latch_crc32_ieee(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;

    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint32_t)bytes[i];
        for (unsigned int bit = 0; bit < 8u; ++bit) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1u) ^ (LATCH_CRC32_POLY_REFL & mask);
        }
    }
    return ~crc;
}

#endif /* LATCH_SHARED_WIRE_H_ */
