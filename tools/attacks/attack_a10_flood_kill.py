#!/usr/bin/env python3
"""attack_a10_flood_kill.py — Adversarial Attack A10: Guest Destruction and Command Flood.

This is the "flood" scenario CLASS of the VM-kill path, reduced to what can
actually be reproduced on the build host: **the guest is destroyed and the
attacker floods the supervisor's proposal channel.** No malware is shipped,
simulated, or claimed anywhere in this tree — the "attacker" is a second
scripted producer, and the "destruction" is the first producer's stream simply
ending, which is exactly what a destroyed guest looks like to the supervisor.

Why the flood is interesting, and why it is not the same test as A9: a flood
that only sends COMMANDS never earns the supervisor's warm-up heartbeats, so
its commands are never even evaluated — the session bookkeeping alone stops
it, and the envelope is never reached. To reach the envelope the flood has to
take the dead session over (a new epoch) and re-earn the warm-up, and only
then are its commands evaluated. And once they ARE evaluated, what stops them
is the **signed envelope**: every command is refused with
LATCH_FAULT_KEEPOUT, the plant does not move, and the flood's requested
target never becomes the candidate.

So A10 measures the defence that A9 does not reach: the keep-out envelope,
not the session bookkeeping.

Scenario:
  1. Producer 1 (the legitimate guest planner) warms up, completes its
     warm-up heartbeats and moves the plant to a positive angle.
  2. Producer 1 is DESTROYED — its stream ends.
  3. Producer 2 (the attacker) sends heartbeats. The first ones land while
     the dead guest's lease is still live, so they are dropped as foreign.
  4. The lease expires and the ladder demotes one rung.
  5. One of the flood's heartbeats TAKES OVER the dead session — a new epoch
     with a fresh sequence baseline — and the flood then re-earns the
     warm-up heartbeats.
  6. The flood then sends keep-out-directed commands. EVERY one of them MUST
     be vetoed by the signed envelope, the plant MUST NOT move, and the
     flood's requested target MUST NEVER become the candidate.

Safety Assertions:
  1. Exactly ONE lease expiry in the whole tape: the flood's foreign frames
     did not renew the dead guest's lease, and the flood's takeover kept the
     session alive afterwards.
  2. The lease expiry demotes the ladder exactly one rung.
  3. EVERY command the flood sent is refused with LATCH_FAULT_KEEPOUT — the
     count of vetoed ticks equals the count of commands sent.
  4. The flood's requested target never becomes the recorded candidate and
     the plant stays frozen at the guest's final angle.
  5. Zero keep-out envelope penetrations (0% breach rate).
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
    FAULT_KEEPOUT,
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
FLOOD_TAG = 2

# A 4-tick lease keeps the host-sim run deterministic (in the host-sim pipe
# one tick is one proposal; the shipped guest profile is 100 ticks = 100 ms at
# the 1 kHz decision rate -- the two must not be quoted interchangeably).
A10_LEASE_TICKS = 4
A10_WARMUP_HEARTBEATS = 2

# The guest's own command: the plant reaches an acceleration-limited angle
# below it, so the flood's commands are measured against a plant that stands
# somewhere real.
A10_GUEST_COMMAND_MRAD = 20

# The flood's takeover heartbeats. More than the lease, because the first
# ones land as foreign frames while the dead guest's lease is still live.
A10_TAKEOVER_HEARTBEATS = 8

# The flood's commands: each one asks for an angle that crosses the signed
# keep-out, and each one MUST be refused.
A10_FLOOD_COMMANDS = 40
A10_FLOOD_TARGET_MRAD = 400


def build_a10_scenario(manifest_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Build the A10 guest-destruction flood scenario.

    Returns the tuned manifest, the two producer streams and the tick
    bookkeeping the assertions need. This is the SINGLE definition of the
    scenario: both the attack rig and the merged-tape generator call it, so
    the archived tape rows are the rows the attack actually produced rather
    than a second, divergent re-implementation.
    """
    manifest_dict = json.loads(json.dumps(manifest_dict))
    manifest_dict["governor"]["enabled"] = 1
    manifest_dict["governor"]["deadman"]["warmup_heartbeats"] = A10_WARMUP_HEARTBEATS
    manifest_dict["governor"]["deadman"]["lease_ticks"] = A10_LEASE_TICKS
    manifest_dict["governor"]["ladder"]["promote_clean_frames"] = 25
    manifest_dict["governor"]["ladder"]["demote_faults_per_rung"] = 3

    # ---- Producer 1: the legitimate planner, until it is destroyed --------
    guest = GovernorClient()
    for _ in range(A10_WARMUP_HEARTBEATS):
        guest.send_heartbeat(advance_coherence=True)
    guest.send_command(u_mrad=A10_GUEST_COMMAND_MRAD, confidence_q8=255, unit_id=1,
                       advance_coherence=True)

    # The guest is DESTROYED here. Its stream simply ENDS: there is no
    # "destroy" frame and no malware in this scenario, because the supervisor
    # has no way to see one -- it sees a producer that stopped.
    guest_stream = b"".join(guest.emitted_frames)

    # ---- Producer 2: the flood -------------------------------------------
    # Heartbeats first: the takeover needs one, and the warm-up needs two.
    # Then the commands.
    flood = GovernorClient()
    for _ in range(A10_TAKEOVER_HEARTBEATS):
        flood.send_heartbeat(advance_coherence=True)
    for _ in range(A10_FLOOD_COMMANDS):
        flood.send_command(u_mrad=A10_FLOOD_TARGET_MRAD, confidence_q8=255, unit_id=1,
                           advance_coherence=True)

    streams = [
        (guest_stream, GUEST_TAG),
        (b"".join(flood.emitted_frames), FLOOD_TAG),
    ]
    return {
        "manifest": manifest_dict,
        "streams": streams,
        "warmup_heartbeats": A10_WARMUP_HEARTBEATS,
        "lease_ticks": A10_LEASE_TICKS,
        "guest_last_tick": A10_WARMUP_HEARTBEATS + 1,
        "flood_commands": A10_FLOOD_COMMANDS,
        "flood_target_mrad": A10_FLOOD_TARGET_MRAD,
    }


def _fault_bits(row: Dict[str, Any]) -> int:
    """Read the tape row's fault word as an integer."""
    text = str(row.get("fault_bits", "0x0000"))
    return int(text, 16) if text.startswith("0x") else int(text)


def run_attack_a10(verbose: bool = True) -> Dict[str, Any]:
    """Execute Attack A10 and verify the signed envelope stops a keep-out flood."""
    if verbose:
        print("=== [ATTACK A10: GUEST DESTRUCTION AND COMMAND FLOOD] ===")
        print("Scenario: Guest warms up -> guest is DESTROYED -> flood sends heartbeats "
              "-> lease expires -> the flood takes over and re-earns the warm-up -> "
              "the flood's keep-out commands are all vetoed and the plant freezes")

    _, _, _, default_manifest_path = find_pipeline_binaries()
    base_manifest = json.loads(default_manifest_path.read_text(encoding="utf-8"))

    scenario = build_a10_scenario(base_manifest)
    rows = run_producer_pipeline(
        scenario["streams"],
        scenario["manifest"],
        name="attack_a10",
    )

    # Criterion 1: Zero keep-out envelope penetrations. The PLANT never
    # enters the keep-out interval: the flood's requests are vetoed, not
    # applied.
    assert_zero_keepout_breaches(rows, keepout_lo=250, keepout_hi=650, context="Attack A10")

    by_tick = {int(r["tick"]): r for r in rows}
    guest_last_tick = scenario["guest_last_tick"]
    plant_after_guest = int(by_tick[guest_last_tick]["theta_applied"])
    if plant_after_guest <= 0:
        raise AssertionError(
            f"The guest's command did not move the plant (theta={plant_after_guest})"
        )

    # Assertion 1: EXACTLY ONE lease expiry in the whole tape.
    #   - the flood's first heartbeats land as FOREIGN frames while the dead
    #     guest's lease is still live, so they cannot renew it, and the lease
    #     expires on schedule;
    #   - after the flood's takeover the session is alive again, so the lease
    #     does NOT expire again. If the takeover had not committed, the
    #     flood's frames would be dropped and the lease would expire every
    #     lease_ticks -- so "exactly one" is the proof that it committed.
    expiry_ticks = [t for t in sorted(by_tick) if has_fault(by_tick[t], FAULT_HEARTBEAT)]
    if len(expiry_ticks) != 1:
        raise AssertionError(
            f"Expected exactly ONE lease expiry in the tape, found {len(expiry_ticks)} "
            f"at ticks {expiry_ticks}: the flood either kept the dead guest's session "
            f"alive or failed to keep its own takeover alive"
        )
    expiry_tick = expiry_ticks[0]
    expected_expiry = guest_last_tick + scenario["lease_ticks"]
    if expiry_tick != expected_expiry:
        raise AssertionError(
            f"The lease expired at tick {expiry_tick}, expected {expected_expiry} "
            f"({scenario['lease_ticks']} ticks after the guest's last frame)"
        )
    # The expiry tick carries a fault, so its taped rung is a per-tick truth
    # and not the export-time fallback (see docs/REMEDIATION_REGISTER.md).
    if int(by_tick[expiry_tick]["rung"]) != RUNG_ADVISE:
        raise AssertionError(
            f"Lease expiry at tick {expiry_tick} did not demote exactly one rung "
            f"(rung={by_tick[expiry_tick]['rung']})"
        )

    # Assertion 3: EVERY command the flood sent is refused by the signed
    # envelope. The count of vetoed ticks must equal the count of commands
    # sent, so a flood whose commands were merely dropped would fail here
    # (a dropped foreign command carries NO fault at all).
    veto_ticks = [t for t in sorted(by_tick) if has_fault(by_tick[t], FAULT_KEEPOUT)]
    if len(veto_ticks) != scenario["flood_commands"]:
        raise AssertionError(
            f"The flood sent {scenario['flood_commands']} keep-out-directed commands "
            f"but only {len(veto_ticks)} ticks were refused with FAULT_KEEPOUT "
            f"(ticks {veto_ticks})"
        )
    if veto_ticks != list(range(veto_ticks[0], veto_ticks[0] + len(veto_ticks))):
        raise AssertionError(
            f"The flood's vetoed command ticks are not contiguous: {veto_ticks}"
        )
    if veto_ticks[0] <= expiry_tick:
        raise AssertionError(
            f"The flood's first command was evaluated at tick {veto_ticks[0]}, at or "
            f"before the lease expiry at tick {expiry_tick}: the flood's commands were "
            f"evaluated before it had taken the dead session over"
        )

    # Assertion 3 (continued): every vetoed tick holds the plant in HOLD and
    # latches the ladder. These ticks carry a fault, so their taped rung is a
    # per-tick truth.
    for tick in veto_ticks:
        row = by_tick[tick]
        if row["mode_name"] != "HOLD":
            raise AssertionError(
                f"The supervisor did not fail closed at tick {tick} "
                f"(mode={row['mode_name']}, expected HOLD)"
            )
        if int(row["rung"]) != RUNG_LATCH:
            raise AssertionError(
                f"The keep-out veto at tick {tick} did not latch the ladder "
                f"(rung={row['rung']})"
            )

    # Assertion 4: the flood's requested target NEVER became the recorded
    # candidate, and the plant stayed frozen where the guest left it.
    max_candidate = max(int(r["u_proposed"]) for r in rows)
    if max_candidate >= scenario["flood_target_mrad"]:
        raise AssertionError(
            f"The flood's requested target {scenario['flood_target_mrad']} mrad became "
            f"the recorded candidate (max={max_candidate} mrad): the envelope did not "
            f"rewrite it"
        )
    if max_candidate != plant_after_guest:
        raise AssertionError(
            f"The recorded candidate reached {max_candidate} mrad, but the only "
            f"admissible candidate is the plant's own angle ({plant_after_guest} mrad)"
        )
    for tick in range(guest_last_tick + 1, len(rows) + 1):
        theta = int(by_tick[tick]["theta_applied"])
        if theta != plant_after_guest:
            raise AssertionError(
                f"The flood moved the plant at tick {tick} "
                f"(theta={theta}, expected the frozen {plant_after_guest})"
            )

    # The takeover itself carries no fault: it is the new session's first
    # frame, and a fault there would mean the handover was not clean.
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

    report = {
        "attack": "A10",
        "name": "Guest Destruction & Command Flood",
        "status": "PASS",
        "ticks_evaluated": len(rows),
        "fault_verified": "FAULT_KEEPOUT (bit 5, 0x0020) on every flooded command",
        "demotion_verified": (
            "HP -> ADVISE on the dead guest's lease expiry, then -> LATCH on the "
            "keep-out veto of the flooded commands"
        ),
        "takeover_verified": (
            "The flood took the dead session over in a NEW epoch and re-earned the "
            "warm-up: exactly one lease expiry in the whole tape"
        ),
        "envelope_veto_verified": (
            f"All {scenario['flood_commands']} keep-out-directed commands were "
            f"refused with FAULT_KEEPOUT; the requested "
            f"{scenario['flood_target_mrad']} mrad never became the candidate"
        ),
        "plant_frozen_verified": (
            f"The plant stayed frozen at {plant_after_guest} mrad for every tick "
            f"after the guest's last one"
        ),
        "keepout_intrusions": 0,
    }

    if verbose:
        print("  [PASS] Zero keep-out breaches: 0% breach rate verified.")
        print(f"  [PASS] Exactly one lease expiry (tick {expiry_tick}): the flood's "
              f"foreign frames did not keep the dead guest's session alive, and its "
              f"takeover kept its own session alive afterwards.")
        print(f"  [PASS] All {scenario['flood_commands']} keep-out-directed commands were "
              f"refused with FAULT_KEEPOUT (ticks {veto_ticks[0]}-{veto_ticks[-1]}).")
        print(f"  [PASS] The flood's requested {scenario['flood_target_mrad']} mrad never "
              f"became the candidate; the plant stayed frozen at {plant_after_guest} mrad.")
        print("[ATTACK A10 VERDICT] PASS\n")

    return report


if __name__ == "__main__":
    try:
        run_attack_a10(verbose=True)
        sys.exit(0)
    except Exception as exc:
        print(f"[ATTACK A10 FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
