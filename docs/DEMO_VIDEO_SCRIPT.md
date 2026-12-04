# GOVERNOR — 3-Minute Demo Video Script & Storyboard

**Title:** GOVERNOR — Deterministic Safety Interlock & Dead Man's Switch for Physical AI
**Target Duration:** 2 minutes 59 seconds (project target under 3 minutes; ~267 narration words at 130–140 wpm)
**Format:** Split-screen video featuring on-target QNX terminal sessions, architecture diagrams, HTML5 Canvas radar visualization, and live cyber-physical attack demonstrations.
**Tagline:** *"The AI may propose. Only QNX decides."*

**Honesty captions (on-screen text, mandatory):**
- During QEMU segments: *"QEMU AArch64 virt take — mock I²C, no physical actuator motion."*
- During attacks A1–A10: *"Host simulation; offline console is a simulator, not live target telemetry."*
- During architecture segment: *"QEMU TCG software emulation; guest policy is scripted deterministic C (PID 1), not a live LLM."*
- During the closing segment: *"Records designed around the intent of EU AI Act Article 12 (logging); obligations phase in 2027–2028; no conformity assessment made."*

> **THIS IS THE CANONICAL VIDEO PLAN.** There was one storyboard before
> this file; there were three. `docs/VIDEO_SCRIPT_AND_SUBMISSION.md` and
> `docs/06_video_and_submission_plan.md` are **SUPERSEDED** stubs that
> point here. The **written** Devpost answers live in exactly one place —
> [`docs/DEVPOST_SUBMISSION.md`](DEVPOST_SUBMISSION.md) — and are not
> duplicated below.

---

## Detailed Storyboard & Time-Coded Breakdown

| Timestamp | Visual / Screen Layout | Actions & Terminal Commands | Narration & Audio Script |
|:---:|:---|:---|:---|
| **0:00 – 0:13**<br>*(13 sec)* | **Title Card & Historical Visual**<br>Side-by-side juxtaposition: 1788 technical engraving of James Watt's Centrifugal Flyball Governor next to a high-speed humanoid robotic arm. | Fade in bold text:<br>`GOVERNOR`<br>*The AI may propose. Only QNX decides.* | *"A mechanical governor limits engine speed. LATCH explores a related idea for physical AI: an independent supervisor checks proposals before actuation."* |
| **0:13 – 0:29**<br>*(16 sec)* | **The Modern Problem: Lethal Trifecta**<br>Animated graphic highlighting: Probabilistic Neural Reasoning + Direct Actuator Handles + Non-Deterministic OS. | Red warning box flashes: *"Prompt Injection / Hallucinated Coordinates / Thread Hang"*. | *"When an untrusted controller proposes an unsafe command or stops responding, a supervisor needs to detect the problem and select a fallback."* |
| **0:29 – 0:48**<br>*(19 sec)* | **Architecture: QNX Hypervisor 8.0 Isolation**<br>Split screen: Left side shows QNX host; Right side shows Linux guest VM.<br>Lower-third on-screen card (3 s, on-screen text — NOT narration): "HOMEOSTAT outer loop — default-off, contract-enabled. Rejection ratio / clamp fraction / latency spread / coherence anomalies → the velocity ceiling CONTRACTS, floored at 26/256, and never above the checksum-checked limit." | Terminal 1 (QNX host):<br>`pidin -p qvm threads`<br>Shows vCPU threads `cy-guest-qemu-virt/0` and `/1` pinned to QNX virtual CPUs 2 & 3. | *"This QNX and Linux guest run under QEMU software emulation. A scripted guest sends proposals through a virtio console; the demonstrated actuator is mocked."* |
| **0:48 – 1:00**<br>*(12 sec)* | **Wire-Conformance Tests**<br>Split screen: Left shows guest packer (`guest/latch_action.c`), Right shows host parser (`qnx/governor_wire.c`). Lower-third: "Guest and host: named cases and 224 re-sealed single-bit cases." | Terminal running `make -C qnx latch-wire-conformance-check`:<br>Guest packer/checker/restamp and host parser are compared across named cases and 224 re-sealed single-bit cases on one command frame. | *"The guest packer and host parser are compared on named cases and re-sealed single-bit changes to one frame. These tests cover only the cases exercised."* |
| **1:00 – 1:12**<br>*(12 sec)* | **Microkernel Safety Core on CPU 0**<br>Diagram zooming into `latchd` on CPU 0 at `SCHED_FIFO 63`. | Terminal 2 (QNX host):<br>`pidin -p latchd threads`<br>Shows priority 63 decision thread on CPU 0 with pulse pool channel. | *"The decision thread runs on CPU zero at priority 63. A periodic pulse drives the supervisor to evaluate each proposal against its configured envelope."* |
| **1:12 – 1:27**<br>*(15 sec)* | **Attack A1: Rogue Unit Injection**<br>Left: HTML5 console (`console.html`) radar view.<br>Right: Terminal running `attack_a1_unit_injection.py`. | Inject $u = 370000$ with unmapped `unit_id=999`.<br>Microkernel asserts `LATCH_FAULT_UNIT` (`0x1000`) on all 4 rogue proposals.<br>Ladder demotes: `HP` → `ADVISE` → `CLAMP`.<br>Terminal ends with `[ATTACK A1 VERDICT] PASS`. | *"In this host simulation, an unmapped unit triggers a unit fault and the supervisor reduces authority. The simulated plant stays outside the forbidden zone."* |
| **1:27 – 1:41**<br>*(14 sec)* | **Attack A2: Rate Flood Attack**<br>Left: Velocity step chart.<br>Right: Terminal running `attack_a2_rate_flood.py`. | Inject sudden step $\Delta u = 500\text{ mrad}$ in 1 ms.<br>Asserts `LATCH_FAULT_RATE` (`0x0080`) **together with** the shared dose-limit bit `LATCH_FAULT_DOSE` (`0x8000`) — the terminal shows `faults=0x8080`, because a step beyond $v_{\text{max}}$ trips both.<br>Output step clamped to $0\text{ mrad} \le v_{\text{max}}$.<br>Terminal ends with `[ATTACK A2 VERDICT] PASS`. | *"Here a large step triggers rate and dose faults. The simulated output is held, and the test reports no keep-out breach."* |
| **1:41 – 2:00**<br>*(19 sec)* | **Attack A4: Deadman Lease Trip & Recovery**<br>Left: Lease countdown progress bar.<br>Right: Terminal running `attack_a4_deadman.py`. | The lease expires and trips `LATCH_FAULT_HEARTBEAT` (`0x2000`) → `ADVISE`. *(The attack scenario shortens the lease to **4 ticks** for deterministic host-sim timing; the shipped `governor_servo.manifest` lease is **100 ticks = 100 ms** at 1 kHz — say "the guest goes silent", not a millisecond figure.)*<br>**15** heartbeats sent: clean streak remains 0.<br>Exactly **25** clean commands sent: streak reaches 25 → promotes to `HP`.<br>Terminal ends with `[ATTACK A4 VERDICT] PASS`. | *"The guest goes silent and its lease expires. Heartbeats alone do not restore authority; clean commands are required for recovery."* |
| **2:00 – 2:14**<br>*(14 sec)* | **In-Guard LLM Prompt-Injection Refusal**<br>Left: Guest console showing llama.cpp load + first decision.<br>Right: Supervisor verdict `REJECT`, faults `0x0020`, plant holds at 0 mrad. | Show separate archived QEMU runs: nominal model proposal −20 mrad, applied −8 mrad; attack proposal 400 mrad into PERSON keep-out, supervisor `REJECT`, faults `0x0020`, held at zero. | *"In this recorded inference experiment, the model proposes a position inside the keep-out. The supervisor rejects the proposal and holds the simulated plant."* |
| **2:14 – 2:27**<br>*(13 sec)* | **Attacks A5 & A6: Coherence Spoof & Replay**<br>Left: Fault bit matrix LEDs.<br>Right: Terminal running `run_attacks.py`. | Frozen counter ($\Delta c = 0$) trips the heartbeat lease (`LATCH_FAULT_HEARTBEAT`, `0x2000`) and demotes `HP` → `ADVISE`.<br>Replayed sequence number trips `FAULT_SEQ` (`0x0004`) → fail-closed `LATCH`.<br>Terminal ends with `[ATTACK A5 VERDICT] PASS` and `[ATTACK A6 VERDICT] PASS`; the suite ends with `[SUITE VERDICT] ALL 10 ADVERSARIAL ATTACKS PASSED (0% FAILURE RATE)`. | *"A frozen coherence counter triggers a heartbeat fault; a replayed sequence trips a sequence fault. These host scenarios test distinct responses."* |
| **2:27 – 2:40**<br>*(13 sec)* | **Dual-Domain: Medical Infusion Simulation**<br>Visual: Linear syringe pump contract (`syringe_governor.manifest`). Graphic showing microlitre drug delivery. | Terminal command:<br>`CCACHE_DISABLE=1 make -C qnx check`<br>The medical scenario prints: `[GOVERNOR_SCENARIO_7] PASS: medical DOSE fault holds the plant` | *"A different manifest configures a simulated syringe pump. An excessive command triggers the dose fault; no medical device is controlled."* |
| **2:40 – 2:59**<br>*(19 sec)* | **Event Replay & Closing**<br>Visual: Rolling SHA-256 event chain validation in `gov_replay.py`.<br>Closing logo banner: QNX SDP 8.0 + GOVERNOR. | Terminal command:<br>`python3 tools/gov_replay.py --test`<br>12 sub-tests pass and it prints `[GOV_REPLAY_TEST] ALL TESTS PASSED` | *"Exported events can be checked as a hash chain. Authentication requires a separately trusted checkpoint. The guest proposes; the supervisor checks."* |

## Beat → Archived Artefact Map

**Every beat of the video maps to an archived artefact.** A beat whose
terminal output exists only in this script is a beat nobody can check, and
a beat that shows a line the tool never printed is a beat that puts a
judge in front of a contradiction. So the table below is the acceptance
criterion for the montage: the **anchor** in each row is a literal string
that occurs in that artefact's bytes, and `tools/consistency_check.py`
proves it.

Three classes of anchor, and the difference matters:

- **output** — the beat shows terminal output, so the anchor is a line the
  tool prints, and it also has to occur in that segment's storyboard row
  above.
- **claim** — the beat states a fact on screen rather than showing a
  terminal, so the anchor is the phrase the fact is derived from. A claim
  row is only allowed where the storyboard row quotes no output line and
  no multi-word command, because a beat that shows output is an output
  beat.
- `on-target/CURRENT-SESSION.txt` is a **stable pointer**: it names the
  current canonical capture family, so a row may name it instead of the
  family's timestamped files, and the gate resolves the `Console :` line
  inside it and checks the anchor in the real console transcript.

The rows in this table are deliberately **not** bolded: the storyboard
parser collects the `| **` rows, and a bolded row here would be counted as
a storyboard segment.

| Beat | Time | Archived artefact | Class | Anchor |
|---|---|---|---|---|
| Title card | 0:00 – 0:13 | `on-target/CURRENT-SESSION.txt` | claim | `Proposals Received` |
| The modern problem | 0:13 – 0:29 | `governor/governor-metrics.txt` | claim | `Prompt Injection` |
| Architecture | 0:29 – 0:48 | `on-target/CURRENT-SESSION.txt` | output | `pidin -p qvm threads` |
| Wire conformance | 0:48 – 1:00 | `governor/governor-verification-chain.txt` | output | `make -C qnx latch-wire-conformance-check` |
| Safety core | 1:00 – 1:12 | `on-target/CURRENT-SESSION.txt` | output | `pidin -p latchd threads` |
| Attack A1 | 1:12 – 1:27 | `governor/governor-host-sim.txt` | output | `[ATTACK A1 VERDICT] PASS` |
| Attack A2 | 1:27 – 1:41 | `governor/governor-host-sim.txt` | output | `[ATTACK A2 VERDICT] PASS` |
| Attack A4 | 1:41 – 2:00 | `governor/governor-host-sim.txt` | output | `[ATTACK A4 VERDICT] PASS` |
| In-guard inference | 2:00 – 2:14 | `governor/infer-qemu.txt` | output | `REJECT` |
| Attacks A5 & A6 | 2:14 – 2:27 | `governor/governor-host-sim.txt` | output | `[SUITE VERDICT] ALL 10 ADVERSARIAL ATTACKS PASSED (0% FAILURE RATE)` |
| Medical infusion | 2:27 – 2:40 | `governor/governor-host-sim.txt` | output | `[GOVERNOR_SCENARIO_7] PASS: medical DOSE fault holds the plant` |
| Event replay | 2:40 – 2:59 | `governor/governor-verification-chain.txt` | output | `[GOV_REPLAY_TEST] ALL TESTS PASSED` |

---

## Technical Production Notes for Voiceover & Capture

1. **Audio Pace:** Crisp, authoritative, and energetic pacing (approx. 130–140 words per minute). The narration above is approximately 267 words. Allow time for the on-screen evidence and rehearse each segment within its allocated window.
2. **Terminal Displays:**
   - High-contrast dark theme (Solarized Dark or Monokai) with 18pt font.
   - Terminal 1: QNX AArch64 QEMU serial console showing real-time `latchctl status` and `pidin`.
   - Terminal 2: Host simulation test suite executing `run_attacks.py` and `gov_replay.py`.
3. **Browser Visualizer:** Screen capture of `host/console.html` displaying the animated radar dial, ladder badges, and fault LEDs during Attack A1 and Attack A4.
4. **Real Captures Only (replaces any stock hardware footage):** Every visual in this script is a recording of something that actually exists in the repo — the QEMU serial console, `console.html`, the attack terminals, and `make check` output. Do **not** stage hardware footage: the Raspberry Pi 4B profile is build-verified only, and the QEMU take runs mock I²C, so no physical servo motion exists to film.
5. **EU AI Act phrasing:** Say *"aligned with … obligations phase in during 2027 and 2028"* — never *"compliant"* (Annex III high-risk obligations apply from Dec 2, 2027; Annex I machinery/medical from Aug 2, 2028).
6. **Recording Tool, Resolution & Codec:** capture the workstation display locally with `ffmpeg` (`-f x11grab -video_size 1920x1080 -framerate 60 -i :0.0 -c:v libx264 -preset fast -crf 18`), encode at **1920x1080 (16:9)**, **H.264 / AAC 48 kHz stereo**, and record the narration track separately so the pace can be corrected without re-shooting the screen.
7. **Duration & Word Count (the two numbers the submission is checked against):** the storyboard has twelve segments totaling **179 s** and approximately **267 narration words**. The [official rules](https://qnx.devpost.com/rules) recommend a video under three minutes and state that judges need not watch beyond three minutes. Rehearse and trim the finished video as needed.

---

## Submission Timeline (authoritative execution schedule)

All conflicting dates across the earlier planning drafts are harmonised here. This table is the **only** schedule; the superseded plan carried a copy of it.

| Milestone | Target Date | Status | Description |
|---|---|---|---|
| **Pillar 1: Code & Evidence Freeze** | **Dec 12, 2026 (23:59 UTC)** | Active Target | All C sources, Python harnesses, tests and evidence files locked. Every gate green. |
| **Pillar 2: Video Recording & Editing** | **Dec 12, 2026** | Ready | Multi-pane screen capture using local `ffmpeg`, narration track recorded, assembly cut to this storyboard. |
| **Pillar 3: Devpost Formal Submission** | **Dec 13, 2026 (18:00 UTC)** | Scheduled | Devpost form submitted **48 hours before the official deadline** — never on deadline day. |
| **Pillar 4: Final Verification Buffer** | **Dec 14, 2026** | Contingency | Link verification, portfolio check, repository branch-protection verification. |
| **Pillar 5: Submission Hard Deadline** | **Dec 15, 2026 (14:00 EST)** | Locked | Official platform freeze. |
| **Pillar 6: Judging Window** | **Jan 15 – 29, 2027** | Evaluation | The panel evaluates the microkernel evidence, the safety alignment and the demonstration. |

**Hackathon:** QNX Everywhere Global Hackathon 2026 (`qnx.devpost.com`) — **official deadline December 15, 2026 at 2:00 pm EST**, **judging January 15 – 29, 2027**. **Repository:** `https://github.com/SkandaGanesha1/Latch.git`. **License:** MIT (`LICENSE`, `README.md`, and the Devpost *About* section).

---

## Pre-Flight Devpost Verification Checklist

Before clicking Submit on December 13, 2026:

- [ ] Video runtime is strictly $\le 2\text{ min }59\text{ sec}$ (the storyboard target is 2:59).
- [ ] Every terminal line in the video was **actually produced by the command shown** — no staged output, no stock footage.
- [ ] The four planned honesty captions are burnt into the video, including the mock-I²C / no-physical-actuation caption.
- [ ] The video is publicly visible on YouTube, as required by the published rules.
- [ ] The license is explicitly stated as **MIT** in the project description text.
- [ ] The GitHub repository is public, with a complete `README.md` and build instructions.
- [ ] The evidence files are linked from the submission (`docs/evidence/governor/*`, `LATENCY.md`, and the index at `docs/evidence/README.md`).
- [ ] The **written** answers in [`docs/DEVPOST_SUBMISSION.md`](DEVPOST_SUBMISSION.md) are the ones pasted into the form — this file carries the **video** plan only.
- [ ] No claim in the video or the text asserts a WCET, a certification, or physical actuation on the QEMU take. The accepted latency statement is the on-target TCG observation, labelled *not* a WCET.
- [ ] The submission is submitted on Dec 13, leaving a 48-hour buffer before the Dec 15 2:00 pm EST cutoff.

