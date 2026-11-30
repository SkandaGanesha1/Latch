#ifndef GOVERNOR_WIRE_H_
#define GOVERNOR_WIRE_H_

#include <stdint.h>

#include "latch_protocol.h"

/* The message kinds are the SHARED wire constants (shared/latch_wire.h,
 * which latch_protocol.h includes): the byte at offset 7 means the same
 * thing on both sides of the trust boundary, so it is defined once. */
typedef enum governor_wire_kind {
    GOVERNOR_WIRE_CMD = LATCH_WIRE_KIND_CMD,
    GOVERNOR_WIRE_HEARTBEAT = LATCH_WIRE_KIND_HEARTBEAT,
    GOVERNOR_WIRE_CMD_V2 = LATCH_WIRE_KIND_CMD_V2,
    GOVERNOR_WIRE_SHRINK_REQ = LATCH_WIRE_KIND_SHRINK_REQ
} governor_wire_kind_t;

typedef struct governor_wire_message {
    governor_wire_kind_t kind;
    uint32_t seq;
    int32_t u_mrad;
    uint8_t confidence_q8;
    uint8_t agent_state;
    uint32_t coherence_ctr;
    uint32_t unit_id;
    uint32_t shrink_v;
    uint32_t shrink_scale_q8;
} governor_wire_message_t;

/* Parse exactly one wire-v2 frame. Returns zero on success and wire faults otherwise. */
uint16_t governor_wire_v2_parse(const uint8_t *frame, uint32_t frame_len,
                                governor_wire_message_t *message);

#endif
