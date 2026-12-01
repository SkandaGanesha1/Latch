# Failure Mode and Effects Analysis (FMEA-Lite) — LATCH & GOVERNOR

**Document Version:** 2.0
**Scope:** Runtime Assurance Architecture for Physical AI on QNX SDP 8.0 & QNX Hypervisor 8.0
**Framework Alignment:** IEC 61508 / ISO 26262 **concepts** (hazard identification, failure-mode
rating, detectability) — **informative and NON-NORMATIVE.**

> ### What this document is, and what it is not
>
> This is an **informative engineering analysis** written in the vocabulary of
> IEC 61508 and ISO 26262. It is **not** a conformance assessment, **not** a
> certification, and **not** a qualification of any kind.
>
> **No ASIL, SIL, Class or Performance Level is claimed, assigned, or implied
> anywhere in this document**, and no row of §3 may be quoted as evidence that
> LATCH meets any of them. The standards are used for two things only: a
> vocabulary for rating failure modes, and a discipline for asking *how* each
> failure is detected. §4.2 reports two rows **above** the project's own RPN
> goal, because a risk register that cannot report a row over target is not a
> risk register.
>
> **Version 2.0 changed the Detection column.** Version 1.0 rated every one of
> the nine failure modes as **D = 1** ("immediately & deterministically
> intercepted"), which is not true of the system and which is what made every
> RPN fall under 100. The Detection column is now **derived from the detection
> mechanism** (§2.1), the arithmetic is machine-checked
> (`tools/consistency_check.py`, `verify_fmea_detectability()`), and the
> conclusion reports the real distribution. Version 1.0 also carried three
> factual errors, all corrected here and listed in §4.3.

---

## 1. System Components & Architecture Boundaries

1. **Untrusted Guest Channel:** Linux 6.12 guest VM running LLM / neural planning policy (SOUP).
2. **Black Channel Transport:** virtio-console serial port emitting **32-byte** binary wire frames
   (protocol v2; the CRC covers **28 of the 32** bytes — the 4-byte CRC field is the only
   uncovered range).
3. **Ingestion Bridge (`latch-ingest`):** Unprivileged worker validating CRC32 and translating wire frames to **56-byte** `LPR2` IPC messages (`latch_ipc_proposal_v2_t` is 56 bytes, asserted at compile time).
4. **Safety Supervisor (`latchd`):** Privileged QNX microkernel resource manager (`/dev/latch/proposal`, `/dev/latch/actuator`) on `_cpu-0`, `SCHED_FIFO 63`.
5. **Decision & Precheck Gate (`gov_gate_precheck.c`):** Evaluates units, rate burst, confidence shrinkage, keep-out barrier, and medical dose limits.
6. **Blackbox Flight Recorder (`latchlog` / `gov_replay.py`):** **4096-entry** `.bss` circular memory ring (`LATCH_TAPE_CAPACITY` / `LATCH_GOV_EVENT_CAPACITY` = 4096) with offline rolling SHA-256 seal.
7. **Actuator Controller:** PCA9685 hardware PWM controller / mock I²C bus.

---

## 2. Risk Rating Criteria

- **Severity (S):** 1 (Negligible) to 10 (Catastrophic: human harm / lethal dosing).
- **Occurrence (O):** 1 (Extremely Unlikely) to 10 (Inevitable: frequent AI hallucinations / prompt attacks).
- **Detection (D):** 1 (Immediately & Deterministically Intercepted) to 10 (Undetected Silent Failure).
- **RPN (Risk Priority Number):** $S \times O \times D$ (Maximum 1000; project goal: RPN $< 100$).
- **Goal, not a result.** The RPN $< 100$ figure is the project's *stated target*.
  §4.2 reports the achieved distribution against it, including the rows that
  exceed it.

### 2.1 The Detection classes — why D is derived and not typed

**D is a function of the detection mechanism, so it is read off the mechanism
rather than chosen.** A rating nobody can derive is a rating that cannot be
audited, and an audit that cannot be run cannot be repeated. There are four
classes, and each names the property that makes it what it is:

| Class | Name | $D$ | The property that puts a row in this class |
|:---:|:---|:---:|:---|
| **P** | pre-application | **1** | The property is evaluated in the supervisor's **decision cycle**, and the command is **rejected before the plant moves**. The offending command never reaches the actuator. |
| **B** | bounded-time | **2** | The failure is detected by a **signed, bounded** mechanism — the dead-man lease (`timing.deadman.lease_ticks` = 100 ticks = **100 ms** at `timing.period_us` = 1000 µs) or the watchdog (`timing.watchdog_ticks` = 2). The plant **can persist for that bound** before the supervisor retracts it, so the detection is deterministic but **not immediate**. |
| **U** | unbounded-time | **4** | The failure is detected **only when it happens** — here, by the supervisor's own deadline-overrun counter — and **no bound has been established** on when that is. The row's own control note says so. |
| **O** | offline, post-hoc | **6** | The failure is detected **after the fact** by an **offline** tool. The effect has **already occurred** and cannot be prevented, only evidenced. |

**"D = 1 for every row" is the specific thing this version fixes.** A rating
that is uniform is a rating that was not derived: the four classes above are
distinguishable by inspection of the code, and three of the nine rows are
**not** pre-application. §4.2 reports what the derivation costs in RPN.

---

## 3. FMEA Tabular Analysis

| Item ID | Component | Potential Failure Mode | Potential Effect of Failure | $S$ | Potential Cause | $O$ | Current Design Controls & Safety Mitigations | Detection class & basis | $D$ | RPN |
|:---:|:---|:---|:---|:---:|:---|:---:|:---|:---|:---:|:---:|
| **FM-1** | Guest AI Policy | Prompt injection / jailbreak payload commanding forbidden coordinate | Robot moves into human keep-out zone $[250, 650]$ mrad | 9 | Adversarial prompt in visual/text context | 8 | Precheck evaluates DT-CBF keep-out barrier (`LATCH_FAULT_KEEPOUT`, bit 5). Immediate fail-closed transition to `HOLD` mode ($v = 0$). | **P** — the keep-out barrier is evaluated in the precheck, in the same decision cycle; the command never reaches the actuator. | 1 | **72** |
| **FM-2** | Guest AI Policy | Unit hallucination (e.g., milliradians vs raw integers or microns) | Excessive physical excursion (370,000 raw counts) | 8 | Model tokenizer confusion / prompt drift | 7 | Manifest-declared rational unit matrix. Unknown `unit_id` trips `LATCH_FAULT_UNIT` (bit 12). Clamps candidate to current position; graded ladder demotion. | **P** — the unit check is in the precheck; the candidate is clamped to the current position before the actuator is commanded. | 1 | **56** |
| **FM-3** | Guest AI Policy | Excessive rate proposal / velocity spike ($\Delta u = 500$ mrad/tick) | High mechanical strain, collision, or motor burn-out | 7 | Planner divergence / loss of gradient stability | 8 | Leaky token-bucket rate limiter clamps step to legal $v_{\text{max}}$ (25 mrad/tick). Asserts `LATCH_FAULT_RATE` (bit 7). | **P** — the rate limiter clamps the step *before* it is applied; the clamped step, not the requested one, is what the plant would receive. | 1 | **56** |
| **FM-4** | Guest AI Policy | Agent crash, infinite loop, or host stall | Stale actuator command execution, loss of control | 8 | Guest kernel OOM, deadlock, or hypervisor vCPU deschedule | 6 | Advancing 24-bit coherence counter (`coherence_ctr & 0x00FFFFFF`) and 100 ms deadman lease. Silence trips `LATCH_FAULT_HEARTBEAT` (bit 13); graded ladder drops to fail-closed `LATCH`. | **B** — detected by the **signed 100-tick lease**, i.e. **100 ms** after the last frame. Deterministic, but the plant persists for that bound before the supervisor retracts it — so it is **not** "immediate". | 2 | **96** |
| **FM-5** | Transport Channel | Corrupted bits in wire frame during transmission | Undefined command execution by actuator | 7 | EMI interference, memory bit-flips, bus contention | 4 | CRC32-IEEE validation covering **28 of 32** bytes (`LATCH_FAULT_CRC`, **bit 1**). Corrupted frame dropped before supervisor queue. | **P** — the CRC is checked **in the bridge**, and the frame is dropped there, before it can reach the supervisor's proposal queue at all. | 1 | **28** |
| **FM-6** | Transport Channel | Replay of historical command frames | Stale motion execution out of context | 7 | Adversary intercepting virtio channel or delayed buffer flush | 5 | Monotonic sequence check ($seq > last\_seq$). Non-monotonic frame triggers `LATCH_FAULT_SEQ` (bit 2) and locks plant in `HOLD`. | **P** — the sequence check runs in the supervisor before the proposal is dequeued and applied. | 1 | **35** |
| **FM-7** | Medical Infusion Plant | Excessive single-bolus or rapid consecutive bolus delivery | Lethal overdose of insulin/narcotics | 10 | Faulty dosage proposal from medical assistant LLM | 6 | Medical schema-3 contracts (`syringe_governor.manifest`) enforce `max_bolus_uL`, `min_bolus_interval_ticks` lockout, and `max_cumulative_dose_uL`. Exceedance asserts `LATCH_FAULT_DOSE` (bit 15) and clamps step to 0. | **P** — the dose limit is in the **signed contract** and is evaluated in the precheck; the step is clamped to 0 before it is applied. | 1 | **60** |
| **FM-8** | Flight Recorder | Tampering with post-incident crash telemetry | Inability to audit liability / root-cause AI incident | 6 | Compromised guest attempting to cover up malicious commands | 5 | 4096-entry circular event ring is held in QNX `.bss` (inaccessible to guest). Offline `gov_replay.py` seals records into rolling SHA-256 chain; single bit-flip trips `TAMPER_DETECTED`. | **O** — the detection is the **offline** hash-chain check, run *after* the incident. The ring's inaccessibility is a **prevention** control, not a detection one; the effect (loss of auditability) has already occurred by the time anything detects it. | 6 | **180** |
| **FM-9** | Supervisor OS | Priority inversion or CPU starvation by guest VM | Safety gate misses 1 kHz deadline, loop jitter | 9 | Heavy AI inference workload on guest cores | 7 | QNX Hypervisor statically pins guest vCPUs to Cores 2-3 at priority 8; `latchd` pinned to Core 0 at `SCHED_FIFO 63`. No WCET bound has been established; archived QEMU TCG observations include deadline overruns. | **U** — the miss is counted by the supervisor's own **deadline-overrun counter**, but **no bound has been established** on when a miss occurs, and the row's own note records observed overruns. Detected when it happens, with no established bound on "when". | 4 | **252** |

---

## 4. Conclusion & Verification Record

### 4.1 What is verified, and by what

| Failure mode | Verified by | What it proves |
|:---|:---|:---|
| FM-1 | **Attack A3** (Prompt Injection) | `LATCH_FAULT_KEEPOUT` (bit 5) asserted; keep-out breach count 0 |
| FM-2 | **Attack A1** (Rogue Unit Injection) | `LATCH_FAULT_UNIT` (bit 12) asserted for `u = 370000` with an unmapped `unit_id` |
| FM-3 | **Attack A2** (Rate Flood) | `LATCH_FAULT_RATE` (bit 7) asserted for $\Delta u = 500$ mrad against $v_{\max} = 25$ mrad/tick; the actuator step is clamped |
| FM-4 | **Attacks A4** (Deadman) and **A5** (Coherence Spoof) | `LATCH_FAULT_HEARTBEAT` (bit 13) asserted on lease expiry and on a coherence gap > 3; exactly 25 clean commands recover `HP` |
| FM-5 | the **200-tick regression suite** (`make -C qnx check`) | 12 wire faults rejected in the canonical run (`rx=200 \| wire=12`) |
| FM-6 | **Attack A6** (Sequence Replay) | `LATCH_FAULT_SEQ` (bit 2) asserted; the supervisor transitions to `LATCH`/HOLD |
| FM-7 | the **second-plant gate** (`make -C qnx demo-syringe`, inside `make -C qnx check`) | the medical DOSE fault holds the simulated plant |
| FM-8 | **Attack A7** (Chain Tamper) | `LATCH_TAMPER_DETECTED` — an adversarial byte modification in the exported chain is caught |
| FM-9 | the **on-target deadline-overrun counter** and the decision-latency archive | the overrun counter is non-zero under host load, i.e. the miss is **detected when it happens** — but no bound is established, which is exactly why this row is class **U** |

**The attack rig is EIGHT scenarios (`A1`–`A8`), not seven.** A8 ("Second Writer
Keeps a Dead Agent Alive") has no dedicated failure-mode row of its own: it
exercises the **session-ownership** boundary, which is the control that makes
FM-4's lease trustworthy.

**Not every failure mode has a dedicated adversarial scenario, and this table
says so rather than implying coverage it does not have.** FM-5 and FM-7 are
covered by the regression suite and the second-plant gate rather than by a
named attack; FM-9 has **no** scenario that can force it, because a host-level
scheduling stall cannot be induced from inside the guest — it is observed, not
provoked.

### 4.2 The RPN distribution — stated as it is

| | Rows |
|---|---:|
| RPN $< 100$ | **7 of 9** — FM-1 (72), FM-2 (56), FM-3 (56), FM-4 (96), FM-5 (28), FM-6 (35), FM-7 (60) |
| RPN $\ge 100$ | **2 of 9** — **FM-8 (180)**, **FM-9 (252)** |

**Two rows are above the project's RPN goal, and no risk acceptance is claimed
for them.** They are reported above target on purpose:

- **FM-8 (180)** — the detection is necessarily **offline**, so $D$ cannot be 1.
  The residual is carried by a **prevention** control (the ring lives in the
  trusted supervisor's `.bss`, in a different hypervisor address space from
  the guest, which has no path to it), so the residual occurrence requires
  compromising the **trusted supervisor itself** — outside this threat model.
  Re-rating $O$ against that residual would bring the row under 100, but
  **that is a risk-acceptance decision for the project owner, not a
  documentation edit**, and it is not made here.
- **FM-9 (252)** — no bound on the deadline miss has been established, so $D$
  cannot be 1. The guest's load cannot reach the safety core (the hypervisor
  pins the guest's vCPUs to cores 2–3 and `latchd` to core 0 at
  `SCHED_FIFO 63`), so the residual is a **host**-level stall, which has been
  **measured** on this target under TCG. As with FM-8, re-rating $O$ against
  the residual is an **open risk-acceptance decision**.

**A register that cannot show a row over target is not a register.** The
project's goal stays RPN $< 100$; the achieved distribution is 7 of 9, with the
two exceptions named, their residual carried by a named prevention control,
and their acceptance **open**.

### 4.3 What changed in version 2.0, and why

| # | Version 1.0 said | Version 2.0 says | Why |
|:---:|:---|:---|:---|
| 1 | every row's $D = 1$ | $D$ is **derived** from one of four detection classes (§2.1) | a uniform $D$ is a rating that was never derived, and it is what put every RPN under 100 |
| 2 | "`LATCH_FAULT_CRC`, **bit 0**" | **`LATCH_FAULT_CRC` is bit 1** | `qnx/latch_protocol.h:158` — bit 0 is `LATCH_FAULT_MAGIC`; a fault-bit number that names the wrong bit is a claim a reader can check, and it was wrong |
| 3 | "the **seven** verified adversarial test scenarios (`A1` through `A7`)" | **eight** scenarios, `A1`–`A8` | `tools/attacks/` ships eight attack modules and the archived scorecard reports "Total Adversarial Attack Scenarios : 8" |
| 4 | "**Every** failure mode corresponds directly to one of the … scenarios" | §4.1 maps each mode to **what actually verifies it**, and names the modes with no dedicated scenario | nine modes, eight scenarios, and FM-5 / FM-7 / FM-9 are not covered by a named attack |

**The machine check.** `tools/consistency_check.py`'s `verify_fmea_detectability()`
parses this table and fails the build if a row's $D$ does not match its class,
if any row's RPN is not $S \times O \times D$, if a row has no class, if the
counts in §4.2 do not match the table, or if the fault-bit numbers quoted in
§3 disagree with `qnx/latch_protocol.h`. A claim that cannot be checked
silently rots; this one cannot.
