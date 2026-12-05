# LATCH v3.0 & GOVERNOR Implementation Architecture & Target Verification Report

**Author**: SkandaGanesha1 (contact address removed — see the repository's public issue tracker)  
**Target Environment**: QNX Neutrino RTOS 8.0.0 (`x86_64`, `aarch64le`)  
**Microkernel**: `procnto-smp-instr` (SMP Instrumented Kernel)  
**Security Model**: Microkernel Custom Ability (`latch/actuator`) with Default-Deny Policy  
**Flagship Safety Extension**: GOVERNOR Deterministic Safety Interlock & Dead Man's Switch for Physical AI  

---

## 1. End-to-End System Architecture

LATCH (**Last Authority for Trusted Control Handoff**) is a Simplex-style supervisory prototype for QNX Neutrino RTOS 8.0.0. It checks proposals from untrusted high-performance (HP) guest control policies operating under virtualization (e.g., Linux guest under QNX Hypervisor 8.0) or unprivileged POSIX userspace. Its tests do not establish a safety guarantee for a physical system.

```text
+---------------------------------------------------------------------------------------+
|  UNTRUSTED GUEST / AGENT                                                              |
|  - Autonomous AI Policy (RL / DNN / LLM Agent / Heuristic)                            |
|  - Generates 32-byte wire frames (Protocol v2):                                       |
|    [MAGIC:4][VER:2][JOINT:1][KIND:1][SEQ:4][U:4][CRC:4][CONF:4][STATE:1][COH:3][UNIT:4]|
+---------------------------------------------------------------------------------------+
                                          |
                                          | (virtio-console / POSIX pipe)
                                          v
+---------------------------------------------------------------------------------------+
|  QNX 8.0 INGESTION BRIDGE (`latch-ingest`)                                            |
|  - Reads wire proposals from standard input                                           |
|  - Validates wire framing, kind codes (0..3), and 28-byte CRC-32                      |
|  - Writes proposals to `/dev/latch/proposal`; the resource manager reads the message |
|  - Translates 32-byte wire v2 into 56-byte LPR2 IPC proposal structure                |
+---------------------------------------------------------------------------------------+
                                          |
                                          | (QNX Resource Manager `io_write`)
                                          v
+---------------------------------------------------------------------------------------+
|  LATCH & GOVERNOR SIMPLEX SUPERVISOR (`latchd`) - High-Criticality Domain             |
|                                                                                       |
|  +---------------------------------------------------------------------------------+  |
|  | Lockless 256-Slot Ring Buffer (`latch_ring_t`)                                  |  |
|  | - Power-of-2 indexed (`head & (N - 1)`), cache-line aligned (64-byte padding)     |  |
|  | - Single-producer (`io_write`), single-consumer (`decision_thread`)              |  |
|  | - Atomic session reset on ingest connect (`session_reset_pending`)               |  |
|  +---------------------------------------------------------------------------------+  |
|                                          |                                            |
|                                          v                                            |
|  +---------------------------------------------------------------------------------+  |
|  | 1 kHz Pulse-Driven Decision Thread (`latch_decision_thread`)                    |  |
|  | - Priority 63 (`SCHED_FIFO`), bound to dedicated safety core                     |  |
|  | - Monotonic 1 ms tick (`CLOCK_MONOTONIC`, `ChannelCreate` / `ChannelCreatePulsePool`)|  |
|  | - Seqlock Protected State (`latch_seqlock_t`) with `atomic_thread_fence`        |  |
|  | - Discrete-Time Control Barrier Function (DT-CBF) Enforcer                     |  |
|  | - NIST FIPS 180-2 SHA-256 Attested Contract Manifest Integration                 |  |
|  | - GOVERNOR Precheck Gate: Rational Units, Token Bucket, Q8 Confidence Shrink   |  |
|  | - Deadman Liveness & Coherence Lease: Modulo-2^24 Bounded Forward Difference    |  |
|  | - 6-Rung Supervisory Degradation Ladder FSM (HP -> ADVISE -> CLAMP -> ...)       |  |
|  | - 4096-Entry Circular Event Ring with Rolling Tamper-Evident SHA-256 Blackbox   |  |
|  | - Fail-Closed Fallback: Tri-State Mode (HP -> HOLD -> HOME)                      |  |
|  +---------------------------------------------------------------------------------+  |
|                                          |                                            |
|                                          v                                            |
|  +---------------------------------------------------------------------------------+  |
|  | Actuator Gatekeeper (`/dev/latch/actuator`)                                     |  |
|  | - Protected by QNX Ability `procmgr_ability(PROCMGR_ADN_NONROOT, "latch/actuator")|  |
|  | - Restricts PWM / I2C physical actuation to authorized processes                 |  |
|  | - Unprivileged processes rejected with `EPERM`                                  |  |
|  +---------------------------------------------------------------------------------+  |
+---------------------------------------------------------------------------------------+
```

### Key Architectural Invariants
1. **Startup-Only Manifest Allocation & Zero Tick Heap Activity**: All ring buffers, state structs, and evidence tapes reside in pre-allocated `.bss` memory. `malloc` is used strictly once at process initialization inside `latch_manifest_load()` and freed before entering the tick loop; zero heap allocations occur during runtime decision ticks.
2. **Manifest Latency Budget (measured max, not a WCET)**: Pulse delivery directly unblocks the decision thread via microkernel pulse event handling (`_NTO_CHO_CUSTOM_EVENT`). Every decision tick measures its own latency and compares it against the manifest's `timing.wcet_budget_us` (100 µs in `latch.manifest`); an exceedance increments the reported `wcet_overruns` counter instead of being hidden. The measured maxima are archived per capture: the Linux host-sim's figures are in `docs/evidence/host-sim/`, and the demonstrated QEMU AArch64 `virt` session's are in `docs/evidence/derived/on-target-numbers.txt`. These are measured maxima on emulated hosts, never worst-case execution-time bounds; see the latency note in §7.1.
3. **Seqlock Consistency**: Telemetry snapshots use an atomic generation sequence guard (`snapshot_gen`). Readers (such as verification inspectors and telemetry reporters) execute optimistic lock-free retry loops without blocking the safety-critical decision loop.

---

## 2. Mathematical Formulation of Discrete-Time CBF (DT-CBF)

The safety envelope enforces kinematic invariance over the physical state space $\mathcal{X} = \{(\theta, v, a) \in \mathbb{R}^3\}$.

### 2.1 State Evolution
Given sampling period $\Delta t = 1\text{ ms}$:
$$
v_{k} = \frac{\theta_k - \theta_{k-1}}{\Delta t}, \quad a_k = \frac{v_k - v_{k-1}}{\Delta t}, \quad j_k = \frac{a_k - a_{k-1}}{\Delta t}
$$

### 2.2 Forward Invariance via Barrier Functions
Let the safe set be $\mathcal{C} = \{\theta \in \mathbb{R} \mid h(\theta) \ge 0\}$.
For a single-sided position limit $\theta_{\text{max}}$:
$$
h(\theta) = \theta_{\text{max}} - \theta
$$
Under discrete-time CBF with decay parameter $\alpha \in (0, 1]$:
$$
\Delta h(\theta_k, u_k) = h(\theta_{k+1}) - h(\theta_k) \ge -\alpha h(\theta_k)
$$
Substituting $\theta_{k+1} = \theta_k + v_k \Delta t + \frac{1}{2} u_k \Delta t^2$ guarantees that if $\theta_0 \in \mathcal{C}$, then $\theta_k \in \mathcal{C}$ for all $k \ge 0$.

### 2.3 Multi-Constraint Kinematic Clamping
At each decision tick $k$, proposal $u_k$ is accepted if and only if all the following conditions hold simultaneously:
1. **Position Bounds**: $\theta_{\text{min}} \le u_k \le \theta_{\text{max}}$
2. **Velocity Slew Limit**: $|u_k - \theta_{k-1}| \le v_{\text{max}} \Delta t$
3. **Acceleration Slew Limit**: $|(u_k - \theta_{k-1}) - (\theta_{k-1} - \theta_{k-2})| \le a_{\text{max}} \Delta t^2$
4. **Jerk Bounds**: $|a_k - a_{k-1}| \le j_{\text{max}} \Delta t$
5. **Keep-Out Interval Invariance**: For every forbidden region $[K_{\text{lo}}, K_{\text{hi}}]$, $u_k \notin (K_{\text{lo}}, K_{\text{hi}})$, and the trajectory cannot tunnel through the keep-out zone without triggering a barrier violation.

If any constraint is violated, the proposal is rejected (`veto`), the fault bitmask is updated, and the supervisor commands safe hold ($u_k = \theta_{k-1}$) or initiates a controlled, jerk-bounded return to `home_mrad`.

---

## 3. Dissection & Root-Cause Proof: Run 3 Telemetry Anomaly

### 3.1 Observed Symptom in Historical Run 3
During end-to-end telemetry streaming over a POSIX pipe, the supervisor recorded:
- Proposals received: 200
- Wire faults caught: 12 (expected injected CRC / SEQ / MAGIC corruption)
- Envelope vetoes: **76** (expected: **7**)
- Root Cause: 69 excess envelope vetoes!

### 3.2 Sequence of Events & Race Condition
1. **Unsynchronized Session Arming**: In historical revisions, `latch_io_open()` on `/dev/latch/proposal` immediately asserted:
   ```c
   g_simplex.session_active = true;
   g_simplex.last_rx_tick = g_simplex.tick;
   ```
2. **Ingest Bridge Startup Latency**:
   The ingest process (`python3 liar.py | ./latch-ingest`) opened `/dev/latch/proposal` before the first 32-byte frame was received from standard input.
3. **Watchdog Starvation**:
   The 1 kHz decision timer on `_cpu-0` fired continuously. Because `session_active == true` but no proposal was present in the ring buffer, `silent_ticks` incremented:
   $$\text{silent\_ticks} \ge W_{\text{budget}} \implies \text{FAULT\_WATCHDOG (0x0100)}$$
   The supervisor entered `LATCH_MODE_HOLD` with frozen position $\theta_{\text{applied}} = 0\text{ mrad}$.
4. **Cascading Slew Vetoes**:
   When Frame #1 finally arrived at $t \approx 10\text{ ms}$, the plant was frozen in `HOLD` at $\theta = 0$.
   Frames #2 through #25 (commanding smooth ramp from $-10$ to $-250$) were evaluated against $\theta = 0$. Because $|-20 - 0| > v_{\text{max}}$, the velocity slew check failed on every frame!
   - 24 slew vetoes on ramp
   - 7 keep-out vetoes
   - 44 slew vetoes on recovery and replay sequences
   Total: $1 + 24 + 7 + 44 = 76$ vetoes.

### 3.3 The v3.0 Mathematical & Concurrency Solution
The session lifecycle was refactored into a two-phase decoupled handshake:
1. **Phase 1: Arming**: `latch_io_open()` flushes stale ring slots and atomically sets `session_reset_pending = 1u`. `session_active` remains **FALSE**. The watchdog timer is disarmed.
2. **Phase 2: Activation on Frame #1**:
   When the first wire proposal is dequeued by `latch_simplex_tick()`:
   ```c
   if (atomic_exchange(&st->session_reset_pending, 0u) != 0u) {
       st->session_active = true;
       st->last_seq = 0;
       st->theta_mrad = g_manifest.envelope.home_mrad;
       st->v = 0;
       st->a = 0;
       st->last_rx_tick = st->tick;
       st->last_rx_cycles = cycles_in;
   }
   ```
3. **No artificial pacing in the bridge**: `latch_ingest.c` defers opening `/dev/latch/proposal` until the first valid 32-byte wire frame is read from `stdin`, and then hands each frame to the supervisor as fast as the transport delivers it. The supervisor's ring, bounded by the manifest's `ingest.queue_depth`, is the only buffer in the path.

### 3.4 Telemetry Proof
Under the new lifecycle:
- Proposals received: **200**
- Wire faults caught: **12**
- Envelope vetoes: **7** (exactly the 7 keep-out frames #26..#32)
- Unexpected rate faults: **0**
- Watchdog trips during streaming: **0**
- Max decision latency: host-load dependent — recorded per capture in `docs/evidence/host-sim/` rather than quoted here

---

## 4. GOVERNOR Subsystem Architecture

GOVERNOR extends LATCH with an industrial-grade safety supervisor, adding Wire Protocol v2, rational unit normalization, token-bucket rate shaping, a 24-bit advancing coherence lease, a 6-rung supervisory degradation ladder, and tamper-evident event ring blackbox forensics.

### 4.1 Wire Protocol v2 Ingest Pipeline & 28-Byte CRC-32 Math

The wire transport exchanges strictly packed 32-byte frames (`gov_wire_frame_t`).

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Magic: 0x4C415448                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Version (2)          |   Joint (0)   |   Kind (0..3) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Sequence Number (seq)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Signed Payload u_mrad / shrink_v_max               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      IEEE 802.3 CRC-32                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Confidence Q8 (confidence_q8)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Agent State  |           Coherence Counter (24-bit)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Unit ID (unit_id)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

#### CRC-32 Split-Buffer Calculation
The CRC field covers all payload bytes except the checksum itself:
$$\text{CRC Coverage} = \text{Frame}[0..16) \mathbin{\Vert} \text{Frame}[20..32) \quad (\text{exactly } 28 \text{ bytes})$$
Calculated using the IEEE 802.3 reflected polynomial ($0xEDB88320$), initialized to $0xFFFFFFFF$ and final XOR $0xFFFFFFFF$:
```c
uint32_t expected_crc = latch_crc32_buf(0xFFFFFFFFu, (const uint8_t *)frame, 16u);
expected_crc = latch_crc32_buf(expected_crc, (const uint8_t *)frame + 20u, 12u) ^ 0xFFFFFFFFu;
```

#### Frame Kind Codes
- `0 = CMD`: Legacy command proposal (treated as unit_id=0).
- `1 = HEARTBEAT`: Deadman liveness lease renewal; carries zero payload; plant must not move.
- `2 = CMD_V2`: Version 2 motion command with explicit `unit_id`, `confidence_q8`, and `agent_state`.
- `3 = SHRINK_REQ`: AI dynamic envelope tightening request ($v_{\text{max}}' \le v_{\text{max}}$).

### 4.2 Precheck Gate Mathematical Formulation

#### 1. Rational Unit Normalization Arithmetic
To eliminate non-deterministic floating-point conversions inside the safety microkernel, GOVERNOR implements 64-bit integer rational normalization:
$$
u_{\text{canonical}} = \frac{u_{\text{raw}} \cdot N_i}{D_i}
$$
where $(N_i, D_i)$ is declared in the manifest's `governor.units` dictionary. If `unit_id` is unknown or undeclared, the proposal is rejected fail-closed with `LATCH_FAULT_UNIT` (bit 12, `0x1000`).

The two contracts declare these exact rationals — all conversion is exact 64-bit integer arithmetic, and a non-integral remainder, a zero denominator, or an overflow is rejected fail-closed with `LATCH_FAULT_UNIT` (tested by `gov_gate_precheck_test.c`: raw `100` under the servo's `1/57` scale has a remainder and is rejected; raw `37000` under `1/1000` converts to exactly `37`):

| Contract | `unit_id=1` (canonical) | `unit_id=2` | `unit_id=3` |
|---|---|---|---|
| `governor_servo.manifest` | `mrad` | ×1/57 — milli-degree-scale raw → `mrad` (1 mrad = 57.2958 mdeg; `57` is the declared integer stand-in) | ×1/1000 — µrad-scale raw → `mrad` (attack A1 phase 4: `37000 → 37`) |
| `syringe_governor.manifest` | `µL` | ×1000/1 — mL-scale raw → `µL` (raw `50` → `50000`) | ×1/1000 — nL-scale raw → `µL` |

Every ratio lives only in the manifest: no unit conversion factor is a C literal, and the command's magnitude is never used to guess a unit.

#### 2. Token-Bucket Rate Burst Smoother
To defend against velocity flood attacks ($A2$), the precheck gate maintains a discrete leaky token bucket:
$$
b_k = \min\left(B_{\max}, \; b_{k-1} + r \cdot \Delta t\right)
$$
$$
\text{Cost} = |u_k - \theta_{k-1}|
$$
If $\text{Cost} > b_k$, the burst exceeds available tokens. The proposal is clamped to $v_{\text{max}}$ and flags `LATCH_FAULT_RATE` (bit 7, `0x0080`).

#### 3. Confidence Contraction (Q8 Arithmetic)
When an agent reports lower certainty ($c_{Q8} < 255$), the precheck floors the reported value at the contract's `ladder.min_confidence_q8` (128 in both contracts — the historical Q8 half-scale floor; the key is required, range 1–255) and contracts the *motion* envelope:
$$
\text{scale} = \frac{\max(c_{Q8},\ \text{min\_confidence\_q8})}{256}
$$
$$
v_{\text{effective}} = \lfloor v_{\text{max}} \cdot \text{scale} \rfloor, \quad a_{\text{effective}} = \lfloor a_{\text{max}} \cdot \text{scale} \rfloor
$$
Maximum slew velocity and acceleration limits contract proportionally; an active `SHRINK_REQ` takes the minimum of its own value and the confidence-scaled value. **Keep-out intervals do not move** — they remain at their manifest bounds and are checked against applied steps.

#### 4. Cumulative DOSE Limit Check (Medical Syringe Mode)
In infusion contracts, precheck computes the delivered volume step $\Delta V$:
If $\Delta V > \text{rung\_max\_step}$, `LATCH_FAULT_DOSE` (bit 15, `0x8000`) is asserted, preventing dangerous bolus over-infusion.

### 4.3 Modulo-$2^{24}$ Bounded Forward Difference Coherence Engine

To detect frozen control loops, infinite agent spins, and clock glitches, the deadman lease is governed by an advancing 24-bit counter $c_k \in [0, 2^{24}-1]$:
$$
\Delta c = (c_k - c_{k-1}) \pmod{2^{24}} = (c_k - c_{k-1}) \mathbin{\&} \text{0x00FFFFFF}
$$

**Lease Renewal Rules**:
1. **Admissible Advance**: $1 \le \Delta c \le \text{coherence\_max\_gap}$ (default 3). The lease timer is reloaded to `lease_ticks` (100 ms).
2. **Frozen Counter**: $\Delta c = 0$. Indicates stalled computation; lease is **NOT** renewed; trips `LATCH_FAULT_HEARTBEAT` (bit 13, `0x2000`).
3. **Discontinuous Jump**: $\Delta c > \text{coherence\_max\_gap}$. Counter desynchronization; lease is **NOT** renewed; trips `LATCH_FAULT_HEARTBEAT`.

### 4.4 6-Rung Degradation Ladder & 25-Frame Hysteresis Recovery FSM

The supervisor executes a deterministic 6-rung finite state machine:

| Rung | Name | Motion Authority | Velocity Bound | Fault/Lease Transition |
|---|---|---|---|---|
| **0** | `HP` (High Performance) | Full AI Proposal Authority | $v_{\text{applied}} \le v_{\text{max}}$ | Trips down to `ADVISE` on lease expiry or advisory fault |
| **1** | `ADVISE` | AI Proposals Subject to Strict Rate Clamps | $v_{\text{applied}} \le v_{\text{advise}}$ | Demotes to `CLAMP` after 3 consecutive faults or lease expiry |
| **2** | `CLAMP` | Actuator Step Clamped to Minimal Slew | $v_{\text{applied}} \le \text{clamp\_step}$ | Demotes to `SLOW` on repeated lease expiry |
| **3** | `SLOW` | Limp-Home Velocity Clamping | $v_{\text{applied}} \le 0.2 \cdot v_{\text{max}}$ | Demotes to `SAFE_STOP` on lease expiry |
| **4** | `SAFE_STOP` | AI Authority Revoked; Actuator Slew to Decelerate | $v_{\text{applied}} \to 0$ | Demotes to `LATCH` on lease expiry |
| **5** | `LATCH` | Software Interlock / Fail-Closed `HOLD` (mock I²C on the QEMU take — no physical actuation there) | Zero Movement ($v = 0$) | Operator Release Required (`latchctl hold 0`) |

#### Hysteresis & Recovery Invariants
- **Heartbeat Chatter Non-Recovery**: Heartbeat-only frames (`kind=1`) renew the liveness lease, but **explicitly reset** `clean_command_streak = 0`. An agent cannot regain authority simply by repeating health pings.
- **25-Frame Clean Command Recovery**: Promotion from a demoted rung up one level requires exactly $N = 25$ (`promote_clean_frames`) consecutive clean, valid, coherent motion proposals (`kind=2`). Any fault, CRC error, or sequence drop immediately resets the streak to 0.

---

## 5. Versioned Extension Devctls

GOVERNOR extends the native QNX resource manager interface with out-of-band diagnostic and forensic devctls while keeping legacy devctls byte-for-byte backward compatible.

### 5.1 `DCMD_LATCH_GET_GOV_STATUS` (0x43)

Queries real-time supervisory status, lease counters, rate tokens, and degradation rungs.

#### Binary Layout (228 Bytes)
```text
+---------------------------------------------------------------------------------------+
|  Legacy latch_status_reply_t (Bytes 0 .. 167)                                         |
|  - uint64_t tick, uint64_t cycles, uint32_t seq, int32_t theta, int32_t v, int32_t a  |
|  - uint16_t active_faults, uint16_t latched_faults, uint8_t mode, uint8_t reserved     |
|  - uint32_t telemetry counters (proposals, wire, env, eperm, drops, wcet, backlog)    |
|  - uint8_t  manifest_sha256[32]                                                       |
+---------------------------------------------------------------------------------------+
|  GOVERNOR Extension Payload (Bytes 168 .. 231)                                        |
|  - uint32_t extension_version        (Offset 168: ABI version = 3)                     |
|  - uint32_t enabled                  (Offset 172: 1 if governor active, 0 if disabled) |
|  - uint32_t rung                     (Offset 176: Active rung 0..5)                    |
|  - uint32_t v2_session               (Offset 180: 1 if v2 protocol active)             |
|  - uint32_t lease_ticks_remaining    (Offset 184: Remaining lease window ticks)        |
|  - uint32_t lease_age_ticks          (Offset 188: Ticks since last advancing renewal)  |
|  - uint32_t warmup_heartbeats_seen   (Offset 192: Count of valid warmup pings)         |
|  - uint32_t agent_state              (Offset 196: Reported agent status 0..4)          |
|  - uint32_t rate_tokens_remaining    (Offset 200: Token bucket fill level)             |
|  - uint32_t shrink_active            (Offset 204: 1 if dynamic envelope tightened)     |
|  - uint32_t shrink_v_max             (Offset 208: Active shrunk velocity limit)        |
|  - uint32_t shrink_scale_q8          (Offset 212: Active shrink scale 0..255)          |
|  - uint32_t coherence_ctr            (Offset 216: Last valid 24-bit coherence counter) |
|  - uint32_t coherence_valid          (Offset 220: 1 if coherence sequence healthy)     |
|  - uint32_t clean_command_streak     (Offset 224: Streak towards next promotion 0..25) |
|  - uint32_t deadline_misses          (Offset 228: Tick deadline overrun count)         |
+---------------------------------------------------------------------------------------+
```

### 5.2 `DCMD_LATCH_DUMP_GOV_EVENTS` (0x44)

Retrieves historical event telemetry from the 4096-entry circular buffer in `.bss` memory.

#### Data Structures
```c
typedef struct __attribute__((packed)) latch_gov_event {
    uint64_t event_index;          /* Monotonic global event index */
    uint64_t tick;                 /* Supervisor 1 kHz tick */
    uint64_t cycles;               /* Sub-microsecond ClockCycles timestamp */
    uint32_t seq;                  /* Proposal sequence number */
    int32_t  raw_u_mrad;           /* Unscaled proposal from wire */
    int32_t  normalized_u_mrad;    /* Canonicalized proposal */
    int32_t  theta_applied_mrad;   /* Final actuator command issued */
    uint32_t unit_id;              /* Manifest rational unit ID */
    uint32_t coherence_ctr;        /* 24-bit coherence counter */
    uint32_t lease_remaining;      /* Ticks remaining in lease */
    uint16_t fault_bits;           /* Instantaneous microkernel fault mask */
    uint8_t  mode;                 /* Simplex mode (HP, HOLD, HOME) */
    uint8_t  rung_before;          /* Ladder rung before evaluation */
    uint8_t  rung_after;           /* Ladder rung after evaluation */
    uint8_t  kind;                 /* Wire v2 frame kind (0..3) */
    uint8_t  verdict;              /* Decision verdict (ACCEPT, CLAMP, VETO) */
    uint8_t  agent_state;          /* Agent state reported in frame */
    uint8_t  confidence_q8;        /* Scaled confidence value */
    uint8_t  coherence_valid;      /* Coherence continuity boolean */
} latch_gov_event_t;
_Static_assert(sizeof(latch_gov_event_t) == 62u, "Packed event record must be 62 bytes");
```

#### Tamper-Evident SHA-256 Rolling Hash Chain
Each event emitted into the blackbox is linked into a cryptographic hash chain:
$$
H_0 = \text{SHA-256}(\text{manifest\_sha256})
$$
$$
H_k = \text{SHA-256}\left(H_{k-1} \mathbin{\Vert} \text{EventBytes}_k\right)
$$
An unkeyed hash chain can reveal changes relative to an independently retained trusted checkpoint. It does not authenticate the records or prevent someone who can replace the records and checkpoint from recomputing the chain. Offline replay checks consistency of the exported records; it cannot establish their origin by itself.

---

## 6. Multi-Plant Contracts: Servo Gripper vs. Syringe Pump

The plant contracts carry parameters, constraints, and hardware calibration in JSON manifests. The loader compares each manifest with a SHA-256 sidecar. This unkeyed digest detects a mismatch but is not a digital signature or proof of origin: an attacker able to replace both files can recompute it. Protect the manifest and sidecar through the deployment's trusted storage and update process.

| Architectural Parameter | Robotic Servo (`qnx/latch.manifest`) | Syringe Infusion Pump (`qnx/contracts/syringe_pump_bolus.manifest`) |
| :--- | :--- | :--- |
| **Domain Type** | Angular (`mrad`, symmetric `[-1000, +1000]`) | Linear (`mm` scaled units, unidirectional `[0, 5000]`) |
| **$\theta_{\text{min}} \dots \theta_{\text{max}}$** | `-1000 .. +1000` mrad | `0 .. 5000` (axis unit `mm`) |
| **Home Position** | `0` mrad | `0` (fully retracted) |
| **Max Velocity ($v_{\text{max}}$)** | `25` mrad/tick | `20` units/tick |
| **Max Acceleration ($a_{\text{max}}$)** | `10` mrad/tick² | `10` units/tick² |
| **Max Jerk ($j_{\text{max}}$)** | `20` mrad/tick³ | `15` units/tick³ |
| **Forbidden Keep-Out** | `[+250, +650]` (`PERSON`) | `[+4200, +5000]` (`ENDSTOP_BUFFER`) |
| **Actuator Hardware** | PCA9685 PWM (`0x40`, `50 Hz`, `205..410` counts) | PCA9685 PWM (`0x40`, `50 Hz`, `205..410` counts) |
| **Watchdog Budget** | `2` ticks (`2 ms` at `1000 us` period) | `2` ticks (`2 ms` at `1000 us` period) |
| **Attestation Hash** | `1a8e10234f8aabbdfe1ce2d5a8b67459e0c9d0cf386963e9deed8ebd5d27f823` | `a9d877ebf63d5670006593ac8eadc7303b324c52c1d30e29aeacb8b9253e0e5e` |

Both contracts validate with 100% cryptographic integrity using native NIST FIPS 180-2 SHA-256 sidecars.

### 6.1 The Attested Contracts — every one of them, with its digest

The table above carries the two schema-2 plant contracts.  The repository
ships **five** contracts, and every digest is recorded here,
in the README and in the SBOM.  The digests below are computed from the
files; `tools/consistency_check.py` re-derives them and fails the build if
a document quotes a digest that the file no longer has.

| Contract | Plant | Schema | SHA-256 |
|:---|:---|:---:|:---|
| `latch.manifest` | servo-horn-1d | 2 | `1a8e10234f8aabbdfe1ce2d5a8b67459e0c9d0cf386963e9deed8ebd5d27f823` |
| `syringe_pump_bolus.manifest` | syringe-pump-bolus | 2 | `a9d877ebf63d5670006593ac8eadc7303b324c52c1d30e29aeacb8b9253e0e5e` |
| `governor_servo.manifest` | servo-horn-1d | 3 | `a29b81341077ac0e4276d91b5ff703c700243db69b674f7cbb466c0689ddc53b` |
| `syringe_governor.manifest` | syringe-pump-bolus | 3 | `7378df8166a4a83c6a91cd4fc74f7c434819ee417165710a65bd9e5328e046fd` |
| `homeostat_servo.manifest` | servo-horn-1d | 3 | `4e65a92283e30e84898e332db1be9e510e8200f95094d28e6bb999e93dc9ba30` |

---

## 7. Target Validation & Build Architecture

Validation across host simulation and QNX target environments:

### 7.1 x86_64 QNX SDP 8.0 Target VM (`qnxqemu`)
- **Kernel**: `procnto-smp-instr` x86_64
- **Safety Invariant 1 (Ability Gatekeeper)**: `./latchctl grant-check` (`open(..., O_RDONLY)` + `DCMD_LATCH_PROBE_ABILITY`) returns exit code 2 (`EPERM`) when invoked without custom `latch/actuator` ability.
- **Safety Invariant 2 (NIST SHA-256 Attestation)**: Sidecar validation confirms exact manifest match. Modifying 1 byte or supplying a stripped manifest triggers immediate fail-closed abort (`EXIT_FAILURE`).
- **Safety Invariant 3 (DT-CBF Boundary Invariance)**: Ingesting 200 verification frames results in 0 keep-out breaches ($[250, 650]$). 12 corrupted frames rejected cleanly.
- **Safety Invariant 4 (Decoupled Session Handshake & EOF)**: Zero premature watchdog trips (`7` keep-out vetoes); writer disconnect completes controlled `WATCHDOG -> HOLD -> HA-HOME` retraction before freezing the tape.
- **Safety Invariant 5 (Decision Timing)**: Every decision tick measures its own latency and reports it; a measured maximum is archived per capture, and it is a measurement on an emulated host, never a worst-case execution-time bound. The archived figures are `docs/evidence/host-sim/` (the Linux host-sim) and `docs/evidence/derived/on-target-numbers.txt` (the demonstrated QEMU AArch64 `virt` session, §7.3).

### 7.2 ARM64 Raspberry Pi 4 Model B (`latch_rpi4.build`)
- **Kernel**: `procnto-smp-instr` aarch64le
- **I2C Actuation**: `/dev/i2c1` via `i2c-bcm2711 -p0xfe804000 -i149 --b400000 --u1` (`GIC_SPI 117 + 32 = IRQ 149`)
- **Hypervisor Support**: `/lib/dll/qvm` packaged into `/proc/boot` with `latch.qvmconf` (`gicd 0xff841000`, `gicc 0xff842000`; QEMU virt uses `latch_qemu_virt.qvmconf` with `0x08000000`, `0x08010000`).
- **Real-Time Actuator Safety**: Fail-closed exit if PCA9685 fails initialization while `actuator.required == true`.

### 7.3 QEMU AArch64 `virt` — the demonstrated target

This is the target the submission demonstrates on, and the only one with a committed evidence trail.

| Property | Value |
|---|---|
| Guest OS | Linux 6.12 (AArch64), freestanding static `/init`, no libc/shell/Python |
| Host | QNX Neutrino RTOS 8.0 (`procnto-smp-instr`) + QNX Hypervisor 8.0 (`qvm`), EL2 VHE |
| Machine | QEMU `virt`, 4x Cortex-A76, GICv2 (`0x08000000`/`0x08010000`), 62.5 MHz architectural timer |
| Accel | **TCG** (the host is x86_64, so there is no KVM for AArch64) |
| Actuation | `latchd -n` — **mock I²C**. There is no PCA9685 on this machine and **the horn does not move**. |
| Guest suite | 84 frames · 12 wire faults · 7 envelope vetoes · 0 ring drops · last accepted seq 80 · latched `0x01AE` |
| Verification | `[1/5]`…`[5c/5]` all PASS, `VERIFY_RC=0` |
| Evidence | `docs/evidence/` — every run's raw console, with an index and a run-output manifest |

The full on-target evidence is archived in `docs/evidence/`, indexed by `docs/evidence/README.md`. The canonical artefact is `docs/evidence/on-target/CURRENT-SESSION.txt`; the defect record is in `docs/evidence/resolution/SUMMARY.md`.

**Note on the latency figures.** The archived timing evidence is from the QEMU AArch64 `virt` session of §7.3 (the Linux host-sim's figures are in `docs/evidence/host-sim/`). The AArch64 `virt` figures are measured under **TCG** — software emulation of AArch64 on an x86_64 host — and are therefore *not* a WCET. The project reports the **last** and the **max** decision latency, in cycles and in nanoseconds, against the manifest's `timing.wcet_budget_us`, and names the machine. On the archived AArch64 `virt` session the **last** decision latency was **161 cycles (2,576 ns)** and the **max** was **82,119 cycles (1,313,904 ns)**; the authoritative copy is `docs/evidence/derived/on-target-numbers.txt`, which names the session it was derived from.

**The U-4 decision-latency measurement.** The `last`/`max` pair above is a **snapshot**, not a distribution, and it cannot say how the supervisor behaves over a long run. The project therefore also carries a **measured distribution**: the trusted supervisor's own per-tick decision latency, sampled **once per tick** for more than a million ticks and aggregated in a histogram **on the target**, read back through the output-only devctl `latchctl latency`. It lives in `docs/evidence/governor/LATENCY.md`, it is **generated** by `make -C qnx evidence-governor-latency` (so no figure in it is typed in by hand), and it replaces a **withdrawn** claim — the old "61 µs WCET", whose generator inserted fixed values. The archive also carries the **achieved** rate of the producer that drove it, measured over the streaming window and **checked** against the rate the workload declares — because a distribution measured under a producer running at two thirds of the declared rate is a distribution of a different experiment, and the rate is a **result**, not an input.

The caveats are the same as the snapshot's, and one is stronger: under TCG the supervisor shares host cores with the guest and with QEMU itself, so the distribution's maxima are the **host's** scheduling noise rather than the supervisor's own worst case. Its percentiles are **bucket ranges**, not exact values, and its workload is **one** workload — a HOLD at 100 mrad. **It is not a WCET, and it must never be quoted as one.**

---

## 8. Documented Gaps — what this tree does NOT do

A gap that is written down is a limitation a reader can plan around. A gap that only the team knows about is a defect waiting for a judge. This section is the register of the gaps the sprint matrix left open: for each one, what the tree actually does, what it deliberately does **not** do, the decision that closed it, and the condition that would reopen it.

| Gap | Matrix row | Status |
|---|---|---|
| The diagnostic tape and the hash chain do not survive power loss | `H-R07` | Documented limitation (§8.1) |
| Typed memory, `mlockall()` and cross-process sharing are not used | `H-R12` | **NO-GO for code** — documented gap (§8.2) |
| The timing figures are QEMU/TCG observations, and the real-time setup fails closed | `H-R14` | Documented limitation (§8.3) |
| The agent loop is an API fallback and a scripted replay | `G-10` | **NO-GO for a new framework** — documented gap (§8.4) |

The two **NO-GO** rows are decisions, not omissions: in both cases the mechanism is available on the platform, and in both cases adopting it would have added surface without adding a safety property. The revisit criteria below are what would change that answer.

### 8.1 The diagnostic tape and the hash chain do not survive power loss (`H-R07`)

**What the tree ships.** Two diagnostics, both bounded, both RAM-backed:

* the **flight-recorder ring** — a 4096-entry circular event ring in the supervisor's `.bss`, dumped out of band with devctl `0x44`; and
* the **`slog2` live channel** — one 8-page buffer set registered by `qnx/latch_slog.c`, written on **edges** only (a latched fault, the first lease expiry, a rung change, a rejected frame whose reason changed), with the write retry **explicitly bounded** (`SLOG2_LIMIT_RETRIES`, `max_retries = 2`) so a full buffer cannot spin inside the 1 kHz decision loop. It is followed live with `slog2info -W`.

The SHA-256 rolling hash chain is computed **at dump time** by `tools/gov_replay.py`, over the records that were in RAM at that moment.

**What this does not cover.** **Power loss is not covered.** The ring lives in the supervisor's RAM, the `slog2` buffer set is a shared-memory object in RAM, and the hash chain is a function of what was in RAM when the dump happened. A power cut destroys all three: the ring is gone before it can be dumped, the buffer set goes with it, and a chain computed afterwards over nothing is a chain over an empty record. The chain therefore proves *continuity of what was exported*, not *completeness of what happened* — the same limit §5.2 states, and the reason a completeness claim needs an **independently retained trusted checkpoint**.

**The warm-reset case is different, and it is why the wording is precise.** QNX's own `slogger2` offers `-D`/`-d`, which back a buffer set with "a known range of physical memory, for possible recovery after a warm reset", and which save the pre-reset state under `/dev/shmem` "if the pre-reset state of the logs is determined to be intact". That is a **warm reset** guarantee: physical RAM is retained across a reset and is lost when the power goes. The shipped images start `slogger2` with **no** `-D` and no `-d`, and the physical-memory-backed flight-data-recorder configuration stays on this project's **do-not-build** list: it needs a physical-memory region reserved in the system page, it adds platform configuration the tree does not otherwise use, and it still would not cover a power loss.

**What would change this.** A power-loss-survivable record needs a medium that is not RAM — a persistent filesystem write, a separate recorder with its own power domain, or an external log shipper. None of those is in this project's scope, and each changes the trust story rather than the safety envelope.

### 8.2 Typed memory, `mlockall()` and cross-process sharing are not used (`H-R12`)

**Decision: NO-GO for code. This row is a documented gap.**

**The research corrected the rationale; the decision did not change.** This row was re-researched against the QNX SDP 8.0 documentation on 2026-12-05, and the earlier wording of this section was **wrong in one direction**: it implied that a cross-process design on SDP 8.0 would require typed memory, a configured physical-memory pool and a privileged ability. It does not. The mechanism **is** implementable, and the cheap tier adds **no** build, boot or security-policy surface at all. What blocks it is not the platform — it is that there is no named, separately tested cross-process consumer, which is the exit criterion this row itself names.

**`mlockall()` is a no-op on SDP 8.0.** The System Architecture guide's "Locking memory" section says the POSIX memory-locking APIs are supported "only for compatibility reasons" and "will silently succeed, but in this release all memory is **superlocked**" (`MAP_LAZY` is silently ignored in the same breath). So the call `qnx/latchd.c` makes in `main()` buys no determinism and is **not** credited as a determinism technique anywhere in this tree.

**A cross-process buffer needs none of typed memory's machinery.** The cheap tier is `shm_open()` + `shm_ctl(fd, SHMCTL_ANON, 0, size)` + `mmap(MAP_SHARED)`: `SHMCTL_ANON` on its own only "requests mostly contiguous memory", and the SDP 8.0 Abilities Reference says the `mem_phys` ability — the one that covers `SHMCTL_PHYS` — is **not needed** when `MAP_ANON` is specified. The objects such a call creates are **implicitly locked**: "Shared memory objects that are populated with `shm_ctl()` are implicitly locked." The no-op `mlockall()` is therefore not a hole in that design either — the platform has already done the locking.

**Typed memory proper IS heavier, and it is not what a consumer needs.** A typed-memory object derives from an **asinfo** segment created **only in startup** via `as_add()`, its name is derived from that segment rather than from the shared-memory namespace, and `posix_typed_mem_open()` needs `PROCMGR_AID_MEM_PHYS` covering the whole address range (`EPERM` otherwise). The direct physical-mapping route, `SHMCTL_PHYS`, is what QNX's own reference calls "extremely dangerous, and you should avoid it"; `SHMCTL_GET_FLAGS` exists so a physical address can be detected before an object is handed to an unknown client. (SDP 7.1's `mem_global` ability and `SHMCTL_GLOBAL` do **not** exist in 8.0, so neither may be cited here.)

**QNX also ships the secure handoff, for when one is needed.** The platform's own recipe for a controlled handoff is `shm_open(SHM_ANON, …)` — an anonymous object with no `/dev/shmem` name and no path-resolution race — plus `SHMCTL_REVOCABLE` and `SHMCTL_SEAL`, then `shm_create_handle()` / `mmap_handle()` / `shm_revoke()`. `SHMCTL_SEAL` locks the object's **layout and attributes**, not its contents: "A sealed object is not write-protected." A write lock would still have to be built and tested.

**The sharing that exists is same-process.** The proposal ring, the actuator target and the publish path are **same-process** structures published with C11 atomics, explicit fences, a whole-tick guard and a session flush epoch. They are tested that way, and they are the only readers there are.

**There is no acceptance criterion that requires a second process.** Nothing in the envelope, the wire contract or the signed contract asks a separate process to consume the ring. Adopting a cross-process buffer for a consumer that does not exist would add a **new, untested participant on the supervisor's data path** — and a consumer nobody has specified is a larger change than the buffer itself would be. The real cost is the **consumer's** failure and ownership semantics (who owns the buffer, what happens when the consumer dies, what the supervisor does about a partial read), and those are exactly what the exit criterion asks for and exactly what does not exist yet. A speculative rewrite of a tested atomic publication path would also violate the "smallest honest increment" and "one architecture" rules.

**Revisit criterion.** `H-R12` reopens when a **named, separately tested cross-process consumer** is required, with its failure and ownership semantics specified: who owns the buffer, what happens when the consumer dies, and what the supervisor does about a partial read. At that point the comparison is against the C11-atomic path this tree already has — not against a straw man.

### 8.3 The timing figures are QEMU/TCG observations, and the real-time setup fails closed (`H-R14`)

**Every latency number this project publishes is a QEMU/TCG observation.** The demonstrated target is QEMU AArch64 `virt` under **TCG** — software emulation of AArch64 on an x86_64 host — so the supervisor shares host cores with the guest and with QEMU itself. What is reported is the **last** and the **max** decision latency (and, for the long run, an observed distribution whose percentiles are **bucket ranges**), measured against the contract's `timing.wcet_budget_us` and named as a measurement on a named machine. **None of them is a WCET**, and the repository enforces that: `tools/consistency_check.py` fails the build if a shipped document asserts a bounded worst-case execution time in microseconds. The figures themselves live in the archive — `docs/evidence/governor/LATENCY.md` for the distribution and `docs/evidence/derived/on-target-numbers.txt` for the snapshot — and they are **pointed at** rather than copied into prose, because a copied figure rots the moment the archive is refreshed.

**The real-time setup is contract-governed and it fails closed.** The signed contract names the decision loop's CPU (`decision.cpu`) and its priority (`decision.priority`); every shipped contract names `SCHED_FIFO 63` on CPU 0. The supervisor asks for exactly that, and then **reads the priority back** with `pthread_getschedparam()` — because `pthread_setschedparam()` returning 0 is the platform's word that the priority was set, and a thread that was set to 63 and is running at 40 has not got what the contract names. A refusal to pin, a refusal to set the priority, or a readback that shows the wrong priority is **fatal to the decision loop**: the supervisor prints `FATAL: … refusing to run the control loop (Fail-Closed)` and stops, rather than controlling the plant from a loop that is not running at the priority the contract names. That is the same failure mode as the other four refusals in that function (`ChannelCreate`, `ConnectAttach`, `timer_create`, `timer_settime`), and it is deliberate: **no hard-real-time bound is claimed** for this tree, and the setup it does perform is checked, read back and enforced rather than assumed.

**What is not claimed.** The priority is a scheduling guarantee, not a timing guarantee: it reduces the chance that the safety loop is preempted, and it does not bound the loop's execution time. Under TCG the host's own scheduling noise dominates the maxima, which is exactly why the distribution is archived as an observation and not as a bound.

### 8.4 The agent loop is an API fallback and a scripted replay (`G-10`)

**Decision: NO-GO for a new framework before the freeze. The existing API-fallback + scripted-replay story ships, and the limitation is recorded here.**

**What ships.** A bounded, host-side "plan → propose → observe" loop (`tools/agent_loop.py`) that proposes through the governor SDK (`tools/governor_client.py`), a grammar-constrained local LLM agent (`tools/llama_governor_agent.py`) that emits wire-v2 frames, the in-guest llama.cpp inference program whose proposals are relayed by the policy, and a scripted replay path (`tools/gov_replay.py`, `tools/governor_host_replay.py`) that re-runs a recorded tape against the supervisor and checks the hash chain.

**What does not ship.** There is **no** LangGraph-style closed observe loop and **no** on-target agent framework. The repository carries no LangGraph dependency, and the loop it does carry is **open-loop with respect to the supervisor's verdict**: the agent proposes, the supervisor decides, and the host-side harness observes — but there is no wired path that feeds the supervisor's verdict back into the agent's next planning step on the target. The consequence is stated plainly: **the agent cannot learn from a veto in flight**, and the replay path is the only way this tree demonstrates observe-then-adjust behaviour today.

**Why NO-GO.** Official LangGraph material describes stateful tool loops with explicit control-flow and termination boundaries; "plan→tool→observe" is a useful *description* of that shape, not evidence that adding the framework improves this system's safety case. A new framework in the final sprint window would add dependencies, failure modes and review surface while the **trusted control path stays exactly as it is** — and this project has one architecture, one guest policy, one plant, and no second framework.

**Revisit criterion.** `G-10` reopens when a closed observe loop has a **concrete acceptance test**: the supervisor's verdict must reach the agent's next planning step on the target, the loop must have a termination boundary that is enforced rather than hoped for, and the safety envelope must remain enforced solely by the supervisor (the agent may not be given any actuator path). Until then the honest statement is the one above.
