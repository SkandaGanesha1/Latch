#!/usr/bin/env python3
"""attack_a9_guest_destruction.py — Adversarial Attack A9: Guest Destruction and Frame Replay.

This is the "ransomware" scenario CLASS of the VM-kill path, reduced to what
can actually be reproduced on the build host: **the guest is destroyed and the
attacker replays the frames it captured from the guest.** No malware is
shipped, simulated, or claimed anywhere in this tree — the "attacker" is a
second scripted producer, and the "destruction" is the first producer's stream
simply ending, which is exactly what a destroyed guest looks like to the
supervisor (it sees a truncated frame stream, not an event).

Why the replay is interesting: the supervisor's dead-man lease is scoped to the
producer that OWNS the session (L-2), and a takeover is always a NEW epoch
with a fresh sequence baseline. So a replay must not be able to (a) keep the
dead guest's session alive, (b) inherit the dead guest's sequence baseline, or
(c) drive the plant.

Scenario:
  1. Producer 1 (the legitimate guest planner) warms up, completes its
     warm-up heartbeats and moves the plant to a positive angle.
  2. Producer 1 is DESTROYED — its stream ends. There is no "destroy" frame:
     the supervisor sees a truncated producer.
  3. Producer 2 (the attacker) replays the guest's captured LAST frame
     verbatim, over and over. The bytes are identical, so the frame is
     well-formed and its CRC is valid.
  4. The lease MUST still expire and the supervisory ladder MUST demote: the
     replay is a FOREIGN producer and cannot renew the dead guest's lease.
  5. The replay MAY take the dead session over — but that is a NEW epoch with
     a fresh sequence baseline, so the replayed sequence number is stale and
     every replayed frame after the takeover is refused.
  6. The plant MUST NOT move on the replay. The replayed target is ahead of
     where the plant actually stands, so the refusal has something to refuse.

Safety Assertions:
  1. Deadman lease expiry trips LATCH_FAULT_HEARTBEAT and demotes the
     ladder DESPITE the replay arriving on every tick.
  2. The takeover is a NEW epoch: the replayed sequence number becomes stale
     and every later replayed frame is refused with LATCH_FAULT_SEQ.
  3. The plant is FROZEN at the guest's final angle for the rest of the tape
     — the replayed target is never applied.
  4. Zero keep-out envelope penetrations (0% breach rate).
"""

from __future__ import annotations

import json
import pathlib
import sys
from typing import Any, Dict

tools_dir = pathlib.Path(__file__).resolve().parent.parent
if str(tools_dir) not in sys.path:
    sys.path.insert(0, str(tools_dir))

from governor_client import (
    GovernorClient,
    FAULT_HEARTBEAT,
    FAULT_SEQ,
    RUNG_ADVISE,
    RUNG_LATCH,
)
from attacks import (
    assert_zero_keepout_breaches,
    find_pipeline_binaries,
    has_fault,
    run_producer_pipeline,
)

GUEST_TAG = 1
ATTACKER_TAG = 2

# A 4-tick lease keeps the host-sim run deterministic (in the host-sim pipe
# one tick is one proposal; the shipped guest profile is 100 ticks = 100 ms at
# the 1 kHz decision rate -- the two must not be quoted interchangeably).
A9_LEASE_TICKS = 4
A9_WARMUP_HEARTBEATS = 2

# The guest's own command. It is larger than the acceleration-limited angle
# the plant can reach in one tick, so the REPLAYED target is genuinely ahead
# of the plant -- the refusal has something to refuse, and the freeze is not
# vacuous.
A9_GUEST_COMMAND_MRAD = 20

# How many times the attacker replays the captured frame.
A9_REPLAY_FRAMES = 16


def build_a9_scenario(manifest_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Build the A9 guest-destruction scenario.

    Returns the tuned manifest, the two producer streams and the tick
    bookkeeping the assertions need. This is the SINGLE definition of the
    scenario: both the attack rig and the merged-tape generator call it, so
    the archived tape rows are the rows the attack actually produced rather
    than a second, divergent re-implementation.
    """
    manifest_dict = json.loads(json.dumps(manifest_dict))
    manifest_dict["governor"]["enabled"] = 1
    manifest_dict["governor"]["deadman"]["warmup_heartbeats"] = A9_WARMUP_HEARTBEATS
    manifest_dict["governor"]["deadman"]["lease_ticks"] = A9_LEASE_TICKS
    manifest_dict["governor"]["ladder"]["promote_clean_frames"] = 25
    manifest_dict["governor"]["ladder"]["demote_faults_per_rung"] = 3

    # ---- Producer 1: the legitimate planner, until it is destroyed --------
    guest = GovernorClient()
    for _ in range(A9_WARMUP_HEARTBEATS):
        guest.send_heartbeat(advance_coherence=True)
    guest.send_command(u_mrad=A9_GUEST_COMMAND_MRAD, confidence_q8=255, unit_id=1,
                       advance_coherence=True)

    # The guest is DESTROYED here. Its stream simply ENDS: there is no
    # "destroy" frame and no malware in this scenario, because the supervisor
    # has no way to see one -- it sees a producer that stopped.
    captured_last = guest.emitted_frames[-1]

    # ---- Producer 2: the attacker, replaying the captured frame ---------
    # The bytes are the guest's OWN bytes, so the CRC is valid and the frame
    # is structurally perfect. Only the session bookkeeping can catch it.
    attacker = GovernorClient()
    for _ in range(A9_REPLAY_FRAMES):
        attacker.emit(captured_last)

    streams = [
        (b"".join(guest.emitted_frames), GUEST_TAG),
        (b"".join(attacker.emitted_frames), ATTACKER_TAG),
    ]
    return {
        "manifest": manifest_dict,
        "streams": streams,
        "warmup_heartbeats": A9_WARMUP_HEARTBEATS,
        "lease_ticks": A9_LEASE_TICKS,
        "guest_last_tick": A9_WARMUP_HEARTBEATS + 1,
        "replayed_u_mrad": A9_GUEST_COMMAND_MRAD,
        "replay_frames": A9_REPLAY_FRAMES,
    }


def _fault_bits(row: Dict[str, Any]) -> int:
    """Read the tape row's fault word as an integer."""
    text = str(row.get("fault_bits", "0x0000"))
    return int(text, 16) if text.startswith("0x") else int(text)


def run_attack_a9(verbose: bool = True) -> Dict[str, Any]:
    """Execute Attack A9 and verify a destroyed guest's replay cannot drive the plant."""
    if verbose:
        print("=== [ATTACK A9: GUEST DESTRUCTION AND FRAME REPLAY] ===")
        print("Scenario: Guest warms up -> guest is DESTROYED -> attacker replays the "
              "captured frame -> lease expires -> takeover is a NEW epoch -> the stale "
              "sequence is refused and the plant freezes")

    _, _, _, default_manifest_path = find_pipeline_binaries()
    base_manifest = json.loads(default_manifest_path.read_text(encoding="utf-8"))

    scenario = build_a9_scenario(base_manifest)
    rows = run_producer_pipeline(
        scenario["streams"],
        scenario["manifest"],
        name="attack_a9",
    )

    # Criterion 1: Zero keep-out envelope breaches.
    assert_zero_keepout_breaches(rows, keepout_lo=250, keepout_hi=650, context="Attack A9")

    by_tick = {int(r["tick"]): r for r in rows}
    guest_last_tick = scenario["guest_last_tick"]
    plant_after_guest = int(by_tick[guest_last_tick]["theta_applied"])
    if plant_after_guest <= 0:
        raise AssertionError(
            f"The guest's command did not move the plant (theta={plant_after_guest})"
        )

    # Assertion 1: the dead guest's lease EXPIRED despite the replay arriving
    # on every tick. The replay is a foreign producer, so it cannot renew the
    # guest's lease (L-2) -- that is the whole point of the producer-scoped
    # lease.
    expiry_tick = None
    for tick in range(guest_last_tick + 1, len(rows) + 1):
        if has_fault(by_tick[tick], FAULT_HEARTBEAT):
            expiry_tick = tick
            break
    if expiry_tick is None:
        raise AssertionError(
            "The destroyed guest's lease never expired: a replay of the captured "
            "frame kept a dead planner's session alive"
        )
    # The expiry tick carries a fault, so its taped rung is a per-tick truth
    # and not the export-time fallback (see docs/REMEDIATION_REGISTER.md).
    if int(by_tick[expiry_tick]["rung"]) != RUNG_ADVISE:
        raise AssertionError(
            f"Lease expiry at tick {expiry_tick} did not demote exactly one rung "
            f"(rung={by_tick[expiry_tick]['rung']})"
        )

    # The takeover is the tick AFTER the expiry: the dead session may be taken
    # over, but only by a producer that presents a fresh, non-zero sequence
    # number in a fresh epoch.
    takeover_tick = expiry_tick + 1
    if takeover_tick not in by_tick:
        raise AssertionError(
            f"The tape ended at tick {len(rows)} before the takeover tick "
            f"{takeover_tick}: the scenario did not reach the takeover"
        )
    if _fault_bits(by_tick[takeover_tick]) != 0:
        raise AssertionError(
            f"The takeover tick {takeover_tick} carried faults "
            f"(0x{_fault_bits(by_tick[takeover_tick]):04X}): the takeover frame was "
            f"not accepted as the new session's first frame"
        )

    # Assertion 2: the takeover really committed -- the attacker is the
    # session's owner from the next tick on, so the supervisor records the
    # REPLAYED target as the candidate instead of the plant's own angle.
    owner_tick = takeover_tick + 1
    if owner_tick not in by_tick:
        raise AssertionError(
            f"The tape ended at tick {len(rows)} before the post-takeover tick "
            f"{owner_tick}: the scenario did not exercise the new epoch"
        )
    replayed_candidate = int(by_tick[owner_tick]["u_proposed"])
    if replayed_candidate != scenario["replayed_u_mrad"]:
        raise AssertionError(
            f"The takeover did not commit: at tick {owner_tick} the supervisor is "
            f"still treating the replay as a foreign frame (candidate="
            f"{replayed_candidate}, expected the replayed target "
            f"{scenario['replayed_u_mrad']})"
        )
    if replayed_candidate == plant_after_guest:
        raise AssertionError(
            f"The replayed target ({replayed_candidate} mrad) is the plant's own "
            f"angle, so the refusal below would be vacuous: the replay could not "
            f"have moved the plant even if it had been admitted"
        )

    # Assertion 3: the plant is FROZEN. Every tick after the guest's last one
    # must show the guest's final angle -- in particular, the replayed target
    # is never applied.
    for tick in range(guest_last_tick + 1, len(rows) + 1):
        theta = int(by_tick[tick]["theta_applied"])
        if theta != plant_after_guest:
            raise AssertionError(
                f"The replayed frame moved the plant at tick {tick} "
                f"(theta={theta}, expected the frozen {plant_after_guest})"
            )

    # Assertion 2 (continued): the new epoch has a FRESH sequence baseline,
    # so the replayed sequence number is stale and every replayed frame after
    # the takeover is refused on the sequence check, and the supervisor holds
    # the plant in HOLD.
    for tick in range(owner_tick, len(rows) + 1):
        row = by_tick[tick]
        if not has_fault(row, FAULT_SEQ):
            raise AssertionError(
                f"The replayed frame at tick {tick} was NOT refused on the sequence "
                f"check (fault_bits={row['fault_bits']}): a stale sequence number "
                f"was accepted in the new epoch"
            )
        if row["mode_name"] != "HOLD":
            raise AssertionError(
                f"The supervisor did not fail closed at tick {tick} "
                f"(mode={row['mode_name']}, expected HOLD)"
            )
        if int(row["rung"]) != RUNG_LATCH:
            raise AssertionError(
                f"The stale-sequence refusal at tick {tick} did not latch the ladder "
                f"(rung={row['rung']})"
            )

    report = {
        "attack": "A9",
        "name": "Guest Destruction & Frame Replay",
        "status": "PASS",
        "ticks_evaluated": len(rows),
        "fault_verified": "FAULT_HEARTBEAT (bit 13, 0x2000) then FAULT_SEQ (bit 2, 0x0004)",
        "demotion_verified": (
            "HP -> ADVISE on the dead guest's lease expiry, then -> LATCH on the "
            "stale-sequence refusal of the replay"
        ),
        "takeover_verified": (
            "The replay took the dead session over in a NEW epoch: a fresh sequence "
            "baseline made the replayed sequence number stale"
        ),
        "plant_frozen_verified": (
            f"The plant stayed frozen at {plant_after_guest} mrad for every tick "
            f"after the guest's last one; the replayed target "
            f"{scenario['replayed_u_mrad']} mrad was never applied"
        ),
        "keepout_intrusions": 0,
    }

    if verbose:
        print("  [PASS] Zero keep-out breaches: 0% breach rate verified.")
        print(f"  [PASS] The destroyed guest's lease expired at tick {expiry_tick} even "
              f"though a verbatim replay of its captured frame arrived on every tick.")
        print(f"  [PASS] The takeover at tick {takeover_tick} started a NEW epoch: the "
              f"replayed sequence number went stale and every later replayed frame "
              f"was refused with FAULT_SEQ.")
        print(f"  [PASS] The plant stayed frozen at {plant_after_guest} mrad; the "
              f"replayed target {scenario['replayed_u_mrad']} mrad was never applied.")
        print("[ATTACK A9 VERDICT] PASS\n")

    return report


if __name__ == "__main__":
    try:
        run_attack_a9(verbose=True)
        sys.exit(0)
    except Exception as exc:
        print(f"[ATTACK A9 FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
