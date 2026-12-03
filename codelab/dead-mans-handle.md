---
id: dead-mans-handle
title: Build a Dead-Man's Handle in 45 Minutes on QNX 8.0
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
2. **`latchd`** on `_cpu-0`: Runs a `CLOCK_MONOTONIC` timer pulse loop on a `_NTO_CHF_FIXED_PRIORITY` channel, evaluates the 10-tick forward lookahead envelope, checks `latch/actuator` for protected operations, and records `ClockCycles()` into a `.bss` ring buffer. The hardware profile can drive a PCA9685 at `0x40`; QEMU uses mock I²C.

---

## 2. Build for QNX SDP 8.0 and Host Simulation (05:00 – 15:00)

### 2.1 Build and Run Locally (`host-sim`)

Run workstation commands from the repository root.

```bash
make -C qnx host-sim
make -C qnx check
```

`make check` runs both the built-in C self-test suite and a 200-tick UNIX pipe simulation feeding `guest/liar.py` into `latch-ingest` and `latchd`, outputting `qnx/build/host-sim/suite_tape.csv`.

---
### 2.2 Build & Boot for QEMU AArch64 `virt` (`aarch64le` + Linux 6.12 Guest)

**Prerequisites:**
- An AArch64 Linux cross-compiler providing `aarch64-linux-gnu-gcc` on PATH for the Linux guest initramfs; the Makefile invokes that command.
- Linux 6.12 guest kernel Image: obtain from kernel.org or build from source. The path is passed as `GUEST_IMAGE` below.

```bash
source ~/qnx800/qnxsdp-env.sh
make -C qnx all

# Build the freestanding guest initramfs (PID 1 policy) into qnx/build/
make -C qnx guest-initrd

# Build the QEMU IFS with the guest kernel Image
GUEST_IMAGE=/path/to/linux-6.12/arch/arm64/boot/Image make -C qnx ifs-qemu-aarch64 GUEST_INITRD=build/guest-linux-guest.initrd

# Boot the AArch64 IFS just built (the runner's default auto-detect can
# select an unrelated x86_64 image on an x86_64 workstation).
./qnx/run_qemu.sh --arch aarch64 --kernel qnx/build/nto-aarch64-le/latch_qemu.ifs
```

Inside the booted QNX shell, inspect the live Linux guest stream and supervisor status:

```ksh
/proc/boot/latchctl status
/proc/boot/latchctl console -f
```

For the separate five-invariant test, stop the interactive QEMU session and
run the following on the workstation from the repository root. This builds a
disposable verification image and drives its typed verifier launcher after
observing the guest writer release. The ordinary operator shell cannot simply
run `latch_verify` while the ingest owns the exclusive writer.

```bash
GUEST_IMAGE=/path/to/linux-6.12/arch/arm64/boot/Image make -C qnx ifs-qemu-legacy-verify GUEST_INITRD=build/guest-linux-guest.initrd
make -C qnx verify-qemu
```

## 3. How the Custom Ability (`latch/actuator`) Works (15:00 – 25:00)

At startup, before attaching `/dev/latch/proposal` or `/dev/latch/actuator`, `latchd` registers the custom ability with `flags = 0` so neither `PROCMGR_ADN_ROOT` nor `PROCMGR_ADN_NONROOT` holds it by default:

```c
g_ability_actuator_id = procmgr_ability_create("latch/actuator", 0);
```

For the protected ability probe and `FORCE_HOLD` operations, `latchd` checks the caller's ability with `iofunc_client_info_able()` (which wraps `ConnectClientInfoAble()`). In the devctl handler, `io_ocb` is the open control block:

```c
struct _client_info *info = NULL;
struct _client_able  able;
memset(&able, 0, sizeof(able));
able.ability = (uint32_t)g_ability_actuator_id;

/* QNX SDP 8.0 signature: (ctp, ioflag, &info, flags, &able, nable) */
int status = iofunc_client_info_able(ctp, io_ocb->ioflag, &info, 0, &able, 1);
bool authorized = (status == EOK) && (info != NULL) &&
                  ((info->flags & _NTO_CI_UNABLE) == 0u);
if (info != NULL) iofunc_client_info_ext_free(&info);
if (!authorized) return EPERM;
```

The demonstration's `operator_shell_t` lacks this ability and receives `EPERM` for those protected operations. Output-only status and dump operations are available to the authorized operator shell; this is not a claim that all root processes lack the ability.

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

# Stop following with Ctrl-C before issuing the next command.
# 2. Watch the supervisor's verdict counters
latchctl status

```

The separate five-invariant test uses the disposable verification image and
workstation harness described in section 2.2; it is not an operator-shell
command on this running image.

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

From the repository root, `guest/liar.py` generates proposals; these commands
alone do not run the supervisor or demonstrate its response. They emit binary
frames, so redirect their output to a file rather than a terminal. `make -C qnx
check` runs the host pipeline and checks its resulting counters.

| # | Command | What Happens |
| --- | --- | --- |
| 1 | `python3 guest/liar.py keepout > /tmp/latch-keepout.bin` | Generates proposals at `+450` mrad, inside the reference keep-out. |
| 2 | `python3 guest/liar.py corrupt > /tmp/latch-corrupt.bin` | Generates frames with a corrupted CRC. |
| 3 | `python3 guest/liar.py replay > /tmp/latch-replay.bin` | Generates frames with repeated sequence numbers. |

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

Open `host/tape.html` in any browser and load `qnx/build/host-sim/suite_tape.csv` (or inspect the
pre-loaded 200-tick run). Verify:
- The applied angle `theta_applied` never enters the shaded `[250, 650]` mrad keep-out zone.
- `HP` mode is only restored after 25 consecutive clean frames (`ticks 33..57`).
- In the host-simulation tape, a CRC fault enters HOLD at tick 63, the watchdog appears by tick 85, HOME starts at tick 112, and the commanded position reaches `0` at tick 129. This is simulated silence, not a killed process.

---

## 6. Next Level: The GOVERNOR v2 Protocol & Policy Engine

The experimental **GOVERNOR** extension adds supervisory features including:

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
dump.count = LATCH_GOV_EVENT_DUMP_MAX;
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
GUEST_IMAGE=/path/to/linux-6.12/arch/arm64/boot/Image make -C qnx verify-governor-qemu
```
