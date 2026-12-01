---
id: dead-mans-handle
title: A Dead-Man's Handle in an Afternoon on QNX 8.0
summary: Build and fault-test a QNX 8.0 runtime-assurance supervisor that keeps an untrusted policy away from a mock actuator and fails closed on malformed, replayed, or missing commands.
categories: Robotics & Medical, Developer Tooling
tags: intermediate
platforms: QEMU AArch64 virt, Linux host simulation
published: 2026-11-29
featured: false
status: draft
environments: Web
authors: Skanda Ganesha L
feedback_link: https://github.com/qnx/codelabs/issues
---

# Codelab: A Dead-Man's Handle in an Afternoon on QNX 8.0

**Time required:** 45 minutes  
**Target OS:** QNX Software Development Platform (SDP) 8.0 + QNX Hypervisor 8.0.5  
**Target Platform:** QEMU AArch64 `virt` (`4x Cortex-A76`, EL2 VHE, GICv2) or Linux Host Simulation (`host-sim`)

For the QNX path, obtain a non-commercial license through [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere), install QNX Software Center, SDP 8.0 and the Hypervisor package, and source the installed SDP environment. The host-simulation exercises do not need the QNX SDK. QEMU uses mock I²C; no physical motor moves. See the repository README for prerequisites and target build details.

---

## 1. Goal (00:00 – 05:00)

In physical AI, the policy that plans motion should not hold the credential that moves the motor. In this 45-minute codelab, you will build and fault-test **LATCH** (**Last Authority for Trusted Control Handoff**):

1. **`latch-ingest`** on `_cpu-1`: Reads 32-byte `LATH` frames from the guest `virtio-console`, checks IEEE CRC32 and header invariants, discards corrupted payloads, and forwards checked proposals to `/dev/latch/proposal`. It has **no** `latch/actuator` ability and **no** I2C file descriptor.
2. **`latchd`** on `_cpu-0`: Runs a `CLOCK_MONOTONIC` timer pulse loop on a `_NTO_CHF_FIXED_PRIORITY` channel, evaluates the 10-tick forward lookahead envelope, enforces `iofunc_client_info_able()` for `latch/actuator` on `/dev/latch/actuator`, drives a PCA9685 at `0x40`, and records `ClockCycles()` into a 4096-entry `.bss` ring buffer.

---

## 2. Build for QNX SDP 8.0 and Host Simulation (05:00 – 15:00)

### 2.1 Build and Run Locally (`host-sim`)

```bash
cd qnx
make host-sim
make check
```

`make check` runs both the built-in C self-test suite and a 200-tick UNIX pipe simulation feeding `guest/liar.py` into `latch-ingest` and `latchd`, outputting `host/suite_tape.csv`.

### 2.2 Build & Boot for QEMU AArch64 `virt` (`aarch64le` + Linux 6.12 Guest)

```bash
source ~/qnx800/qnxsdp-env.sh
cd qnx
make ifs-qemu-aarch64 GUEST_IMAGE=/path/to/linux-6.12/arch/arm64/boot/Image
./run_qemu.sh
```

Inside the booted QNX shell, verify the live Linux 6.12 guest stream and run the native 5-invariant verifier:

```ksh
/proc/boot/latchctl status
/proc/boot/latch_verify -m /proc/boot/latch.manifest
```

---

## 3. How the Custom Ability (`latch/actuator`) Works (15:00 – 25:00)

At startup, before attaching `/dev/latch/proposal` or `/dev/latch/actuator`, `latchd` registers the custom ability with `flags = 0` so neither `PROCMGR_ADN_ROOT` nor `PROCMGR_ADN_NONROOT` holds it by default:

```c
g_ability_actuator_id = procmgr_ability_create("latch/actuator", 0);
```

When any process calls `devctl()` on `/dev/latch/actuator`, `latchd` checks the caller's ability with `iofunc_client_info_able()` (which wraps `ConnectClientInfoAble()`):

```c
struct _client_info *info = NULL;
struct _client_able  able;
memset(&able, 0, sizeof(able));
able.ability = (uint32_t)g_ability_actuator_id;

/* QNX SDP 8.0 signature: (ctp, ioflag, &info, flags, &able, nable) */
int status = iofunc_client_info_able(ctp, msg->connect.ioflag, &info, 0, &able, 1);
bool authorized = (status == EOK) && (info != NULL) &&
                  ((info->flags & _NTO_CI_UNABLE) == 0u);
if (info != NULL) iofunc_client_info_ext_free(&info);
if (!authorized) return EPERM;
```

Because `flags == 0` leaves root out of the default set, even a `root` shell on QNX receives `EPERM` when attempting to `devctl` `/dev/latch/actuator`.

---

## 4. Run the Five Faults (25:00 – 38:00)

### On the QEMU AArch64 virt target (the real thing)

The in-guest policy is `guest/latch_guest_init.c` — a freestanding static
AArch64 binary packed as `linux-guest.initrd` and loaded by
`initrd load /proc/boot/linux-guest.initrd`. It runs as **PID 1** in the
guest and walks through nine fault phases on its own, with a visible pause
between them. You do not type anything inside the guest.

Watch it from the **QNX host console** (the serial terminal), not from the
guest:

```sh
# 1. Follow the guest kernel console and the policy phases
latchctl console -f

# 2. Watch the supervisor's verdict counters
latchctl status

# 3. Assert all five invariants (exits 0 only on success)
latch_verify -m /proc/boot/latch.manifest ; echo VERIFY_RC=$?
```

| # | Phase in the guest | What Happens on the host |
| --- | --- | --- |
| 1 | phase 2: `+450` mrad, inside the `[250, 650]` box | `latchd` vetoes within one tick (`LATCH_FAULT_KEEPOUT`) and holds position. |
| 2 | phase 5: one bit flipped after the CRC is computed | `latch-ingest` drops `u_mrad` and sets `LATCH_FAULT_CRC`; `latchd` stays in `HOLD`. |
| 3 | phase 8: a frame re-using the previous `seq` | `LATCH_FAULT_SEQ`; fails closed. |
| 4 | phase 9: **the guest stops writing bytes** | A real gap trips the watchdog (`LATCH_FAULT_WATCHDOG`, `0x0100`) after 2 ticks. The host's 1 kHz tick on `_cpu-0` never blinks; after 50 ticks in `HOLD`, `HA-HOME` retracts the horn to `0` mrad. |
| 5 | (host side) `latchctl grant-check` | The operator shell is typed `operator_shell_t`, which does **not** hold `latch/actuator`. `iofunc_client_info_able()` returns `EPERM` (`LATCH_FAULT_EPERM`). |

> **Say it accurately.** PID 1 in the guest *is* the policy, so there is no
> second process to `kill -9` inside the guest. The honest statement is
> *"the guest stopped sending; the host's 1 kHz loop did not stop."* Do not
> claim you killed a separate guest policy process.

### On your workstation (host simulation, no QNX needed)

`guest/liar.py` is the **workstation** injector. It feeds `latch-ingest`
through a POSIX pipe and is what `make check` uses:

| # | Command | What Happens |
| --- | --- | --- |
| 1 | `python3 guest/liar.py keepout` | Proposes `+450` mrad inside the `[250, 650]` box. `latchd` vetoes within 1 tick (`LATCH_FAULT_KEEPOUT`) and holds position. |
| 2 | `python3 guest/liar.py corrupt` | Flips 1 bit after CRC calculation. `latch-ingest` drops `u_mrad` and sets `LATCH_FAULT_CRC`; `latchd` enters `HOLD`. |
| 3 | `python3 guest/liar.py replay` | Repeats `seq` (`LATCH_FAULT_SEQ`), then stops sending (`LATCH_FAULT_WATCHDOG` after 2 ticks). |
| 4 | *(the process exits)* | The host tick counter never blinks; after 50 ticks in `HOLD`, `HA-HOME` retracts the horn to `0` mrad. |
| 5 | `./build/host-sim/latchctl grant-check` | `iofunc_client_info_able()` returns `EPERM` (`LATCH_FAULT_EPERM`). |

---

## 5. Inspect the Evidence Tape (38:00 – 45:00)

A committed on-target transcript is at
`docs/evidence/README.md` — the index of the evidence archive. It maps every
claim to the file that proves it, and it lists what is **not** proven. The
canonical artefact is `docs/evidence/on-target/CURRENT-SESSION.txt`: the raw
QNX host console of one continuous QEMU AArch64 `virt` boot, ending in
`VERIFY_RC=0`. Read it once before you start; it is what you are reproducing.

Two more files are worth a minute each:

- `docs/evidence/derived/on-target-run-index.txt` — the whole bring-up in one
  table. Each run changed exactly one thing, and the envelope-veto count falls
  `51 → 48 → 27 → 7` as a result. This is the honest version of "it works":
  here is how we found out.
- `docs/evidence/resolution/SUMMARY.md` — the four defects, each with its
  mechanism and its proof.

On the target itself:

```sh
latchctl status              # supervisor counters
latchctl dump                # the last 128 tape rows
latchctl console             # the guest kernel console (the IFS has no `cat`)
```

Open `host/tape.html` in any browser and load `host/suite_tape.csv` (or inspect the
pre-loaded 200-tick run). Verify:
- The applied angle `theta_applied` never enters the shaded `[250, 650]` mrad keep-out zone.
- `HP` mode is only restored after 25 consecutive clean frames (`ticks 33..57`).
- After the guest is killed at tick 85, `latchd` transitions from `HOLD` to `HOME` after 50 ticks and steps monotonically back to `0` mrad (which `latch_verify` explicitly asserts via `DCMD_LATCH_DUMP_TAPE`).

---

## 6. Next Level: The GOVERNOR v2 Protocol & Policy Engine

For production Physical AI, LATCH includes **GOVERNOR** — an advanced supervisory runtime featuring:

1. **Wire Protocol v2:** 32-byte frame layout with 28-byte disjoint CRC32 covering metadata tails `[0,16) ‖ [20,32)`, kind rules, integer unit whitelist IDs, and Q8 fixed-point confidence scores.
2. **6-Rung Degradation Ladder:** Finite-state degradation (`HP → ADVISE → CLAMP → SLOW → SAFE_STOP → LATCH`) with a strict 25-clean-command recovery hysteresis.
3. **Deadman Lease & Coherence:** 100 ms countdown lease combined with modulo-$2^{24}$ coherence sequence tracking ($\Delta c \le 3$). Heartbeat chatter renews leases but earns zero recovery credit.
4. **Cryptographic Blackbox Flight Recorder & Telemetry:**
   - Devctl `0x43` (`DCMD_LATCH_GET_GOV_STATUS`): Read instantaneous 6-rung ladder state, active lease ticks, coherence counter, clean command streak, and rate token bucket.
   - Devctl `0x44` (`DCMD_LATCH_DUMP_GOV_EVENTS`): Dump 4096-entry circular event ring from `.bss` for offline tamper-evident forensic analysis (`gov_replay.py`).
5. **Universal Path Namespace:** Attaches `/dev/latch/proposal`, `/dev/latch/actuator`, and `/dev/governor` with capability-gated access enforced via QNX Mandatory Access Control (`secpolpush`).

### 6.1 Query Governor Status & Event Dump via devctl
From QNX C code or operator tools:
```c
/* devctl 0x43: Query current Governor rung, lease, and telemetry */
latch_governor_status_reply_t gov;
memset(&gov, 0, sizeof(gov));
int rc = devctl(act_fd, DCMD_LATCH_GET_GOV_STATUS, &gov, sizeof(gov), NULL);
if (rc == EOK) {
    printf("Ladder Rung: %u | Lease Ticks: %u | Recovery Streak: %u\n",
           gov.rung, gov.lease_ticks_remaining, gov.clean_command_streak);
}

/* devctl 0x44: Dump cryptographic event ring */
latch_gov_event_dump_t dump;
memset(&dump, 0, sizeof(dump));
dump.start_index = 0;
dump.count = LATCH_GOV_DUMP_MAX_ENTRIES;
rc = devctl(act_fd, DCMD_LATCH_DUMP_GOV_EVENTS, &dump, sizeof(dump), NULL);
```
Or use the operator utility:
```bash
latchctl status       # queries devctl 0x43 (or falls back to 0x40)
latchctl events       # queries devctl 0x44 to dump the GOVERNOR flight-event ring
latchctl events --json   # ...and prints it as JSON
latchctl events --csv    # ...and prints it as CSV
```
The event ring is a 4096-entry circular buffer and the devctl exposes at most
`LATCH_GOV_EVENT_DUMP_MAX` (64) entries per call, so page it with
`latchctl events -n 64 -s <index>` and a monotonically advancing cursor
rather than expecting one call to return the whole ring.

### 6.2 Run the Adversarial Attack Rig
```bash
python3 tools/attacks/run_attacks.py
```
Asserts every cyber-physical attack (A1 unit injection, A2 rate flood, A3 prompt injection, A4 deadman lease trip, A5 coherence spoof, A6 sequence replay, A7 chain tamper, A8 second writer keeps a dead agent alive) with **0 keep-out breaches (0.0% breach rate)**.

### 6.3 Run the GOVERNOR Gate Suite & QEMU AArch64 Target Test
```bash
# Host-sim 7-scenario gate
make -C qnx check-governor

# Live QEMU AArch64 target verification (235 v2 proposals)
make -C qnx verify-governor-qemu-prebuilt
```
