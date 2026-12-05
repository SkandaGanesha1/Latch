# LATCH/GOVERNOR sprint execution plan

**Planning baseline:** Git HEAD `2c36bc79b56b6cf7fb7618e60f59643c46469a0a` (`main`, equal to `origin/main` at planning time).  
**Freeze:** code/content freeze 2026-12-11; Devpost submission deadline 2026-12-15 14:00 ET.  
**Execution rule:** the order below is mandatory. T1 blocks the video. Every external/operational action that needs the human's authentication (GitHub dispatch, codelab publication, Devpost form, video recording) is prepared as a runbook and recorded as a limitation until the human performs it.

## 1. Knowledge and constraint baseline

The validated brief, workflow, 50-row traceability matrix, primary role reviews, supporting role reviews, current source, CI workflows, evidence tooling, demo documents, and codelab were inspected before implementation. The matrix rows drive the work: `G-04`, `G-08`, `G-10`, `G-11`, `G-12`, `G-13`, `H-R04`, `H-R07`, `H-R12`, `H-R14`, `H-R20`, `H-R22`, `N-02`, `N-05`, `N-07`, `N-08`, and `TPM-07`.

### Repository state and provenance constraint

The actual Git repository is `~/Downloads/latch-qnx800/latch`. The working tree already contains extensive uncommitted work that predates this sprint (evidence/tooling changes, QNX source changes, and optional tracelogger work). It is preserved and never misrepresented as sprint output.

Consequences:

1. No evidence may be labelled with `2c36bc7` unless the capture actually ran from an exact clean `2c36bc7` tree.
2. T1/T4 captures therefore run from a clean temporary export or registered worktree of `2c36bc7`; generated artifacts are copied back into the current tree with their source binding and sidecars.
3. The sprint does not commit or push. `AGENTS.md` assigns commits, branches, and pushes to the human. The final artifact is a reviewable diff plus archives and logs.
4. Existing uncommitted edits are compared before/after each touched file. A conflict is reported rather than silently overwritten.

### Do-not-build list

HAM/Guardian, BFS Simplex fallback, VLA-RAIL splines, ellipsoid-QP shields, token slashing, physical-RAM `slogger2 -D`, a 1.44 MB image, Raspberry Pi work, hypervisor features beyond current use, and tracelogger remain out of scope. The sprint does not introduce certification, “impossible on Linux”, or WCET-under-TCG claims.

## 2. Dependency graph

```text
R1 research + this plan
  └─> T1 clean on-target evidence re-capture (2c36bc7)
        ├─> T2 slog2 transcript + README/sidecar
        ├─> T3 green on-target workflow receipt + artifacts
        ├─> T4 full mutation battery summary
        ├─> P1 HOMEOSTAT e2e transcript
        ├─> P3 power-loss limitation + T2 transcript
        ├─> P6 fresh scripted attack variants
        ├─> P8 3–8B in-guest refusal transcript
        │     └─> T5 evidence-mapped demo script
        │           └─> P9 3-minute montage evidence map
        └─> R2 final gates + sprint report

T5/P9 ──> T6 claim wording + claim-lint enforcement
T6 ──> T8 codelab doc-gate + form copy
T1 ──> T7 clean git-archive distribution zip + first-build smoke
P4 typed-memory decision ──> R2
P7 agent-loop decision ──> R2
```

Ordering rationale: T1 is the credibility gate; T5 and P9 cannot truthfully cite stale transcripts; T6 precedes external form text; T7 must be produced from the final accepted tree, not an earlier dirty snapshot.

## 3. Task plan and estimates

The STATUS column was added on 2026-12-04, after the sprint's first
week, because a plan that records only what was INTENDED cannot be
checked against what was DONE. Every status below is a claim about the
tree as it stands, and the machine gates in `tools/consistency_check.py`
are what back the claims that can be backed.

| Order | Task | Rows | Lead/supporting hats | Estimate | Deliverable and acceptance check | Status (2026-12-04) |
|---|---|---|---|---:|---|---|
| 1 | T1 re-capture on-target evidence | G-08, TPM-07 | SDET 08 / Integration 12 / TPM 03 | 3–6 h | Clean `2c36bc7` capture; 7 IFS builds + 7 QEMU verifiers; host gates; new SHA-bound archive, bundle verify PASS; no live `e0216c0` binding. | **PARTIAL — host-blocked.** The 84/8/74 regression was attributed to the supervisor's `slog2` write by an A/B matrix that compared two tool revisions on two different days on a host whose state had moved. A **CONTROL** (`dce5514`, rebuilt fresh, run through this tree's own capture tool, on this host, in one session) failed with the **identical** signature, so the tree is exonerated and the **host** is the cause. The `slog2` write was still moved off the SCHED_FIFO 63 safety core (kept, +4 KB, **not** claimed to have fixed the regression). The three-way `starvation_diagnosis()` and the corrected matrix are in. The **HEAD-SHA-bound capture is still outstanding**: this host cannot sustain the transport rate the 7-frame cover needs, so the capture tool correctly quarantines and refuses to publish. |
| 2 | T2 slog2 transcript | N-02 | Integration 12 / SDET 08 | 1–3 h | `make verify-slog2-qemu` full log, SHA sidecar, README §3.2/§3.3 pointer; matrix row satisfied. | **DONE.** The transcript used to land in the gitignored build directory, so the archive held **no** slog2 evidence at all. `tools/capture_evidence.py` now writes the pair into the archive — the report (`governor/governor-slog2-verify.txt`: the verifier's own summary, the HEAD commit and the SHA-256 of every input that ran, and a "WHAT THIS DOES NOT PROVE" block) and the raw serial transcript (`governor/governor-slog2-console.txt`) — with detached sidecars, and **fails closed**: a failed run writes nothing into the archive. `make -C qnx evidence-slog2` is the target, the index names both files, and the new consistency gate (rule 28) checks the pair against the **verifier's source**: the archived assertion set must EQUAL the set derived from `tools/verify_slog2_qemu.py`, every input must be bound by digest, the commit must be named, the limits must be stated, and **both** halves of the proof must be measurable in the archived console's own bytes (the event arrived live; a later follower got no replay). The `SLOG2-1` family proves the gate can fail in all of those directions. |
| 3 | T3 trigger on-target runner | N-07 | SDET 08 / Integration 12 | 0.5–1 h + run time | One green workflow at HEAD, build/verifier logs and artifacts archived. If authenticated dispatch is unavailable, exact dispatch runbook is the deliverable and the row remains blocked. | **BLOCKED — human credentials.** The workflow and its rules are in the tree; the self-hosted runner is not provisioned and dispatch needs the human's token. |
| 4 | T4 full mutation battery | N-08 | SDET 08 / Fuzzing 07 | ~17 min | `python3 tools/mutation_check.py` (full battery; count via `python3 tools/mutation_check.py --list`), full summary archived; exposed live defect enters `docs/REMEDIATION_REGISTER.md`. | **OPEN — final run at R2.** The focused families added this sprint (`A06`, `D-3`, `PROV-1`, `GAP-1`, `EVD-1`, `SLOG-1`, `STARV-1`, `QUAR-1`, `P9-1`, `SLOG2-1`, `PIN-1`) are each green on their own; the whole battery runs LAST and ALONE (AGENTS.md §4t). |
| 5 | T5 rebuild demo script | H-R20, G-13 | Marketing 10 / PR 16 / Systems 04 | 2–4 h | Every beat maps to a HEAD artifact; fixed Article 12 caption and A2 label; TCG labelled observation. | **DONE.** 12 segments, 179 s, 267 narration words; the derived count is gated. The beat→artefact map is **P9**, below. |
| 6 | T6 contradicted wording | H-R22, G-12 | PR 16 / Quality 11 / Cyber 05 | 1–2 h | Zero banned hits across shipped Markdown; claim-lint row(s); consistency and judge-command gates PASS. | **DONE.** Three new qualifier-sensitive rows in `tools/claim_lint.tsv` (`CLM-READINESS-CLAIM`, `CLM-SAFETY-STANDARD-CONFORMITY`, `CLM-QNX-ONLY-POSSIBLE`), three `A06` mutations that are all caught, and the shipped-Markdown grep is clean. |
| 7 | T7 clean distribution zip | TPM-09 / NC-01 | Tools 02 / Integration 12 | 0.5–1 h | `git archive` zip contains no `qnx/build`; blob comparison; fresh `make -C qnx host-sim` PASS. | **PARTIAL — regenerate after the commit.** The existing zip is a faithful HEAD export (367 files, zero `*.o`, extracted build PASS), but it PREDATES this sprint's diff. |
| 8 | T8 codelab + Devpost | N-05 | Ecosystem 14 / Marketing 10 / PR 16 | 2–4 h | Four codelab fixes; codelab included in machine gate; publish/form copy prepared. Actual publication/form entry requires human credentials. | **PARTIAL — human-owned publication.** CL-1/CL-2/CL-3/CL-4 are done and `verify_judge_commands.py` is green; `claat` is not installed, so publication and the Devpost form entry are the human's. |
| 9 | P1 HOMEOSTAT outer loop | G-04 | Systems 04 | 1–2 h | Existing checksum-checked contract path enabled; shrink-only confidence→envelope e2e transcript; no invented scorer. | **DONE.** `qnx/contracts/homeostat_servo.manifest` (schema 3, `enabled: 1`) — NOT `qnx/latch.manifest`. Measured ladder 24, 23, …, 1 over 36 epochs, 3502 ticks, mode HP, fault bits `0x0000`. |
| 10 | P2 four-observable wording | H-R04 | Systems 04 | 0.5 h | “Ashby-inspired, not Ashby-identical” in README/docs; no code. | **DONE.** README.md, `docs/plan/02`, `docs/DEVPOST_SUBMISSION.md`; comment-only edits in `qnx/latch_manifest.h` and `qnx/latchd.c`. |
| 11 | P3 slog2/power wording | H-R07 | Integration 12 | 0.5 h | Bounded tape/hash-chain retained; “power loss is not covered”; no `-D` FDR claim. | **DONE.** `docs/LATCH-implementation.md` §8.1 and the README's flight-recorder paragraph say **power loss is not covered**, and the register row `H-R07` is gated. |
| 12 | P4 typed-memory decision | H-R12 | Systems 04 | 0.5 h decision | Record GO/NO-GO and rationale; keep C11 atomics absent a real cross-process acceptance requirement. | **DONE — NO-GO.** See §6. Documented as a gap in `docs/LATCH-implementation.md` §8.2 and in `tools/documented_gaps.tsv`. |
| 13 | P5 RT/TCG wording | H-R14 | SDET PM 09 | 0.5–1 h | Fail-closed pin/priority wording; every latency value labelled QEMU/TCG observation, never WCET. | **DONE.** `docs/LATCH-implementation.md` §8.3; the `CLM-RT-BOUND` row bans any unqualified determinism claim — **no hard-real-time bound is claimed**. |
| 14 | P6 attack variants | G-08 | Offensive 06 | 1–3 h | Scripted, reproducible flood/ransomware-labelled VM-kill variants and HEAD transcript; no malware claim. | **DONE.** Two new scenarios, both **host-simulation** and both reproducible: **A9** "Guest Destruction & Frame Replay" (the guest's stream is truncated and the attacker replays the frames it captured — exactly one lease expiry, a takeover that moves the plant **not at all**, then `FAULT_SEQ` on every later tick) and **A10** "Guest Destruction & Command Flood" (the flood's takeover keeps the session alive, so exactly one expiry, and the **signed envelope** refuses every one of its 40 commands with `FAULT_KEEPOUT`). The suite is **10/10** over 202 evaluated ticks, 0 keep-out intrusions. The transcript is regenerated into `docs/evidence/governor/governor-host-sim.txt`. **No malware is shipped, simulated or claimed**: the label names the scenario class only. |
| 15 | P7 agent-loop decision | G-10 | Ecosystem 14 | 0.5 h decision | Record GO/NO-GO. Default smallest increment: existing API-fallback + scripted replay with limitation, not a new framework. | **DONE — NO-GO.** See §6. Documented as a gap in `docs/LATCH-implementation.md` §8.4 and in `tools/documented_gaps.tsv`. |
| 16 | P8 3–8B refusal | G-11 | Integration 12 | 3–8 h | Build/run a 3–8B GGUF model in the guest, capture refusal using `guest/prompts/injection_keepout.txt`; no oversized model. | **PARTIAL — the 3–8 B half is a documented gap.** The 135 M model is in scope, and its archived evidence was **REFRESHED** against the current tree on 2026-12-05: the nominal and the attack runs both PASS with `LATCH_FAULT_HEARTBEAT : NONE`, and the report names the CPU set it ran on. The refresh also found and fixed a **harness** defect — the inference verifier booted its QEMU **unpinned** while the capture tool pinned its own, and the host's contention pushed the guest's heartbeat past the signed lease — so the host CPU set is now **ONE derivation** with **ONE builder** in `tools/host_cpus.py`, every reader goes through it, and a gate keeps it that way. The 3–8 B half needs a model this machine does not have. See §6. |
| 17 | P9 montage map | G-13 | Marketing 10 | 1–2 h | <3-minute beat map to archived artifacts; remove “zero deadline misses” unless proven. | **DONE.** Two of the twelve beats had **no archived transcript of their own** — the wire-conformance sweep and the event-chain replay were both run by the Makefile and neither was captured. The capture tool now writes the **verification chain** (`docs/evidence/governor/governor-verification-chain.txt`: both transcripts, the HEAD commit and the SHA-256 of every input that ran, with a "WHAT THIS DOES NOT PROVE" block), and `docs/DEMO_VIDEO_SCRIPT.md` carries a **Beat → Archived Artefact Map** whose anchors a new consistency gate (rule 27) checks against the archive's own bytes, with the `P9-1` mutation family proving the gate can fail in all seven directions. |
| 18 | R2 final verification/report | all open rows | SDET 08 / TPM 03 | 2–4 h | Final gates archived; `docs/sprint_report.md` maps every row to evidence and states all limitations. | **OPEN.** |


## 4. Machine prerequisites and single-point-of-failure policy

| Requirement | Planning observation | Use |
|---|---|---|
| QNX SDP 8.0 | Present at `~/qnx800`; `qnxsdp-env.sh` sources successfully; `qcc`, `mkifs`, `secpolcompile` become available. | T1–T3 IFS builds and target execution. |
| AArch64 cross compiler | `aarch64-linux-gnu-gcc` is present. | Guest initramfs and consistency checks. |
| QEMU | `qemu-system-aarch64` is present. | QNX `virt`/TCG target runs. |
| Linux guest Image | Candidate: `~/Downloads/linux-6.12/arch/arm64/boot/Image`; must be hash/size checked before use. | Bootable Linux guest in IFS images. |
| Self-hosted GitHub runner | No local `Runner.Listener` process or runner installation was found in the initial scan; `gh` is absent. | T3 authenticated dispatch/run. Public API inspection remains possible; dispatch requires the human's token or local runner registration. |
| GitHub authentication | Repository remote is SSH; no GitHub CLI is installed. | T3 dispatch, workflow artifact download, and codelab push require human credentials or a configured authenticated tool. |
| 3–8B GGUF model | Not yet verified locally. | P8. Must be quantized, bounded, and sized for the guest's RAM; official llama.cpp docs do not publish a definitive RAM table, so memory is measured rather than guessed. |
| Python/GCC host tools | Present. | Host gates, consistency, mutation, attacks. |

The single equipped machine is a single point of failure. T1–T4 must run there or on the self-hosted runner. If it becomes unavailable, the sprint stops those target tasks and records a complete runbook; it does not fabricate target evidence.

## 5. Evidence archive layout and commit-SHA binding policy

```text
docs/evidence/
  on-target/<capture-family>-console.txt        # raw target transcript
  on-target/<capture-family>-console.txt.sha256 # detached SHA-256
  on-target/<capture-family>-*.txt              # verifier/tape/console outputs
  build/<capture-family>-ifs.txt               # IFS payload/size evidence
  derived/RUN-OUTPUT-MANIFEST.md               # generated output index
  bundle/EVIDENCE-BUNDLE.tsv                   # artifact inventory
  bundle/EVIDENCE-BUNDLE.sha256                # bundle sidecar
  bundle/RUN-MANIFEST.md                       # derived source revision + command ledger
  README.md                                    # generated index; also states what is not proven
```

Binding policy:

1. Capture source is a clean checkout/export of the exact commit named in the transcript header.
2. Every new raw transcript begins with the full 40-character source SHA and capture UTC timestamp.
3. Every new artifact receives a detached SHA-256 sidecar; the bundle inventory and bundle sidecar are rebuilt with `tools/evidence_bundle.py`.
4. `tools/evidence_bundle.py verify` and `self-test` must pass after the archive is rebuilt.
5. The bundle derivation must resolve the new source revision from tracked guest-initramfs and manifest digests. A SHA that merely appears in prose is not a binding.
6. Old `e0216c0` artifacts may remain only in a clearly labelled historical/quarantine location; live indexes and claims must point to the new capture.
7. Generated evidence files are never hand-edited. If a number is wrong, fix the generator/source and regenerate.
8. Human commits will bind the archive to the final submission commit; until then, the report must state that the target capture source was `2c36bc7` and the sprint diff is uncommitted.

## 6. Decision records

### T1 — G-08 / TPM-07 the on-target capture, and the host-block

**Decision: the `slog2` write moves off the SCHED_FIFO 63 safety core and is
KEPT; the off-core writer is NOT claimed to have fixed the 84/8/74 regression;
the HEAD-SHA-bound capture is BLOCKED on this host and the archive's existing
canonical session remains the quotable evidence until a quiet host is
available.**

**What went wrong, and what was recorded first.** The `slog2` integration
(written in commit `2c36bc7`) put the supervisor's diagnostic write on the
decision thread — the SCHED_FIFO 63 safety core, whose signed dead-man is
2 ms. From 2026-12-04 onward, every on-target capture on this host came
back **84 / 8 / 74** instead of the designed **84 / 12 / 7**: 74 envelope
vetoes where the guest policy designs 7, a latched fault word of `0x01AA`
against the healthy `0x01AE`, and a proposal-backlog peak of **1–3 frames**
against the healthy **24–28**.

**The first diagnosis was WRONG, and the way it was wrong is the reason this
decision record exists.** An A/B matrix was recorded in `AGENTS.md` §4x that
compared the changed tree against a known-good tree **on two different days,
on a host whose state had moved**, and read the host's state as the tree's
property. It concluded that the supervisor-side `slog2` write was the cause.

**The control that settled it changed exactly ONE variable.** The known-good
tree `dce5514` was built fresh (its `latchd` is `0x14000` bytes, so the
`slog2` module really is absent), its IFS was swapped into the working
tree's IFS path, and the **working tree's own capture tool** was run against
it with `--out` pointed at a scratch directory — so the tool, the parser,
the pinning derivation and the verdict logic were the working tree's, and
the published archive was untouched.

| run | tree | `slog2` module | pinning | signature | worst decision latency | proposal-backlog peak |
|---|---|---|---|---|---|---|
| **A** | `dce5514` (**the control**) | **none** | 2-11 | 84 / 8 / 74 **FAIL** | 1 779 872 ns | 3 frames |
| B | `3d4e668` + the off-core fix | present | 2-11 | 84 / 8 / 74 **FAIL** | 1 989 712 ns | 2 frames |
| C | `3d4e668` + the off-core fix | present | 0-11 | 84 / 8 / 74 **FAIL** | 3 982 688 ns | 1 frame |

**Run A is the finding: the known-good tree fails exactly like the changed
one.** The `slog2` integration is **exonerated**; the **host** is the
cause. For contrast, the healthy archived sessions are
`09-canonical-session.txt` (84 / 12 / 7, worst latency **435 888 ns**,
backlog peak **28**) and `20261129-231342-status.txt` (84 / 12 / 7,
**1 313 904 ns**, backlog peak **24**).

**The guest was exonerated by its own timeline.** The control guest paced its
nine phases at **73.9 ms** and finished its 84-frame suite in **3.398 s**,
against the healthy archived session's **80.2 ms** and **3.409 s** — so the
guest was marginally *faster* than the healthy run, with a byte-identical
guest binary (`1db472e7…`) and a byte-identical signed contract
(`1a8e1023…`). The delay is host-side. The supervisor's own per-tick cost
says the same thing: the median `latency_cycles` is **160** on the healthy
archived tape and **186** on the control's — the typical cost is unchanged —
while the maximum is **4 082** against **10 126**.

**What was kept, and what was NOT claimed.** The diagnostic write moved to a
dedicated writer thread at `LATCH_SLOG_WRITER_PRIO` = 40, handing off
through a lock-free SPSC ring (no mutex on the safety core: a priority-40
writer holding one is a priority-inversion hazard for a priority-63
decision thread). The writer reads its own priority back and refuses to
write if it is not SCHED_FIFO 40; `latch_slog_init()` waits for that
verdict **sleeping**, never spinning. The drop counter is public, because a
silent drop is a lie. The measured cost is **+4 KB** of `latchd` in the IFS
(`0x14000` → `0x15000`), inside this tree's own 2 MB stop-limit.

**The off-core writer is kept because a bounded write on the safety core is
still a write on it — and it is NOT claimed to have fixed the regression.**
Run B is the tree *with* the off-core writer, and it fails the way run A
fails without any `slog2` module at all.

**The capture stays blocked, and the archive stays honest.** All three
captures above were quarantined by the capture tool and refused publication;
the good archive was not replaced. This host cannot currently sustain the
transport rate the 7-frame cover needs, so a HEAD-SHA-bound capture will
keep coming back starved until the machine is quiet (Chrome / ptyxis / gnome
are the competing load; `MemAvailable` was ~6.0 GiB with ~667 MB of swap in
use). **Until then the archive's existing canonical session remains the
quotable evidence, and T1 is PARTIAL, not DONE.** The tree's fail-closed
behaviour in the meantime is CORRECT: the 2 ms dead-man fired, the
supervisor retracted `theta` to home, re-based the sequence baseline, and
turned the guest's later frames into spurious RATE vetoes.

**The record.** The archive's own generated record of the experiment is
`docs/evidence/resolution/07-slog2-blame-is-the-host.txt`; it carries the
three images' digests as its own input. The corrected matrix is in
`AGENTS.md` §4x, and the diagnosis now has **three** branches (HOST /
DELIVERY-PATH / GUEST), because a two-case diagnosis sends the reader to
the wrong tree.

**The general lesson, and it is the one that cost the day: A CONTROL HAS TO
CHANGE EXACTLY ONE VARIABLE.** The original matrix compared two tool
revisions on two different days on a host whose state had moved, and read
the host's state as the tree's property. A diagnosis that sends the reader
to the wrong tree costs more than no diagnosis at all.

### P4 — H-R12 typed memory / `mlockall` / cross-process sharing

**Decision: NO-GO for code in this sprint; document as a gap. The
rationale below was researched against the QNX SDP 8.0 documentation on
2026-12-05 and CORRECTED: the blocker is not the platform, and the
earlier wording overstated what typed memory would cost. The decision
itself did not change.**

Reasons:

- The current publish ring and actuator target already use C11 atomics, explicit fences, a whole-tick guard, and a session flush epoch. They are same-process structures.
- **`mlockall()` is a documented no-op on QNX SDP 8.0.** The System Architecture guide's "Locking memory" section says the POSIX memory-locking APIs are supported "only for compatibility reasons" and "will silently succeed, but in this release all memory is superlocked"; `MAP_LAZY` is silently ignored in the same breath. The call `qnx/latchd.c` makes in `main()` therefore buys no determinism and is not credited as one anywhere in this tree.
- **The mechanism IS implementable, and the cheap tier needs no new surface at all.** Cross-process shared memory does **not** require typed memory, a physical-memory pool or a privileged ability: `shm_open()` + `shm_ctl(fd, SHMCTL_ANON, 0, size)` + `mmap(MAP_SHARED)` is enough, `SHMCTL_ANON` on its own only "requests mostly contiguous memory", and the SDP 8.0 Abilities Reference says the `mem_phys` ability — the one that covers `SHMCTL_PHYS` — is "not needed" when `MAP_ANON` is specified. The objects such a call creates are **implicitly locked** — "Shared memory objects that are populated with shm_ctl() are implicitly locked" — so the no-op `mlockall()` is not a hole in that design either.
- **Typed memory proper IS heavier, and it is not what a cross-process buffer needs.** A typed-memory object derives from an **asinfo** segment created **only in startup** via `as_add()`, its name comes from that segment rather than from the shared-memory namespace, and `posix_typed_mem_open()` needs `PROCMGR_AID_MEM_PHYS` covering the whole address range (`EPERM` otherwise). Direct physical mapping (`SHMCTL_PHYS`) is what QNX's own reference calls "extremely dangerous, and you should avoid it"; `SHMCTL_GET_FLAGS` exists so a physical address can be detected before an object is handed to an unknown client. (SDP 7.1's `mem_global` ability and `SHMCTL_GLOBAL` do **not** exist in 8.0, so neither may be cited here.)
- **The blocker is the missing consumer, and it is this sprint's own exit criterion.** Nothing in the envelope, the wire contract or the signed contract requires a separate process to consume the ring, and there is no **named, separately tested** cross-process consumer with specified failure and ownership semantics. Without one, the cost is not a pool to configure but a **new, untested participant on the supervisor's data path**, and a consumer nobody has specified is a larger change than the buffer itself would be. The existing atomic publication path is already tested; a speculative rewrite of it would violate the "smallest honest increment" and "one architecture" rules.

Exit criterion for reconsideration: a named, separately tested cross-process consumer is required and its failure/ownership semantics are specified. Until then, H-R12 remains a documented gap.

### P7 — G-10 full LangGraph-style agentic loop

**Decision: NO-GO for a new LangGraph framework before the freeze; ship the existing API-fallback + scripted-replay story and document the limitation.**

Reasons:

- The repository already contains a bounded host-side agent loop, a local llama-server JSON-schema tool loop, a governor SDK, and scripted replay. It does not contain a LangGraph dependency or an on-target closed observe loop.
- Official LangGraph material describes stateful tool loops and explicit control-flow/termination boundaries; “plan→tool→observe” is a useful description, not proof that adding LangGraph improves the safety case.
- A new framework in the final sprint would add dependencies, failure modes, and review surface while the trusted control path remains unchanged.
- The smallest honest increment is to preserve and document the existing local API path and scripted replay, including the fact that the agent cannot bypass the supervisor. A closed observe loop can be a later increment if it has a concrete acceptance test.

### P8 — G-11 the in-guest inference capture, and the host's core affinity

**Decision: the host CPU set a TCG measurement is pinned to is ONE
DERIVATION with ONE BUILDER, every reader goes through it, and the gate
that keeps it one is in the tree. The archived 135 M inference evidence
was REFRESHED against the current tree and the pin it ran on is named in
the report. The 3–8 B half remains a DOCUMENTED GAP: this machine does
not have that model, and no oversized model was built.**

**What went wrong, and it was the HARNESS's defect, not the guest's.** The
in-guest inference capture failed, fail-closed, with a `LATCH_FAULT_HEARTBEAT`
during the 25 s hold, and it wrote **nothing** into the archive — the
capture tool refuses to publish a failed run, so the published archive was
untouched and no stale measurement was left standing as if it were current.

**The mechanism, measured.** The guest policy heartbeats every 10 ms against
the signed 100-tick lease. `AGENTS.md` §4a records the TCG heartbeat jitter
on this platform as a median of **13 ticks**, p90 **23**, p99 **41** and a
maximum of **66**. On this host the interval **ramped 13 → 100 ticks** and
the lease expired: the jitter's tail crossed the lease. The guest's boot was
**twice** as slow as the November capture's (**16.0 s** against **8.0 s**) and
the model took **~158–161 s** to its first proposal against **77 s** in the
archive. The host was giving the guest a fraction of a core it had expected.

**The defect was that the tree had TWO readers and only ONE of them pinned.**
`tools/capture_evidence.py` pinned the QEMU it booted for the plain guest's
suite. `tools/verify_infer_qemu.py` — the second reader, for the
EXPERIMENTAL inference profile — launched its own QEMU with **no** pin. An
unpinned TCG emulator lands its threads wherever the host's scheduler likes,
and the host's busiest cores are the ones the browser and the compositor are
using. Two readers of the same property, two opinions, and the second one
was the one nobody cross-checked.

**The two controls.**

| control | what changed | result |
|---|---|---|
| **A** | the identical command on a **quieter** host, still unpinned | **FAILED identically** — `LATCH_FAULT_HEARTBEAT` during the 25 s hold. The failure was **reproducible**, not a transient. |
| **B** | the same command **plus the derived pin** | **PASSED** — the nominal run and the attack run both reported `LATCH_FAULT_HEARTBEAT : NONE`, and the archive was rewritten with a new IFS digest and a `Host CPU set` line. |

**What the pin did NOT do, and this is the part that must not be
misread.** The model still took **~159 s** to its first proposal with the
pin in place. **The pin did not make the model faster.** It removed the
host-contention jitter whose tail was crossing the lease. Two different
things, and the report only claims the second.

**The limit of the attribution, stated rather than hidden.** The unpinned
failures and the pinned success were not run under an identical ambient host
state (`MemAvailable` moved 4.27 GiB → 4.30 GiB → 5.07 GiB, and the zram
swap grew 2.3 GB → 5.1 GB), so "the pin is the cause" rests on the
**mechanism** — the jitter tail no longer crossed the lease — and not on a
strictly paired A/B. The paired experiment is a same-session unpinned
re-run, and that is the experiment to run on a quiet host.

**The decision that follows from it.** The host CPU set is derived ONCE, in
`tools/host_cpus.py`: `sched_getaffinity(0)`, minus the **lowest two** cores
(the kernel's interrupt handling and housekeeping), overridable with
`LATCH_CAPTURE_CPUS` for a machine whose housekeeping cores matter. ONE
builder, `qemu_command()`, builds the pinned command line for every reader,
and it **fails closed** when `taskset` is not on `PATH` — a measurement whose
QEMU silently ran unpinned is a measurement whose result depends on where
the host's scheduler happened to put the emulator's threads, so the absence
of the command is an error rather than a reason to measure something else.

**And the gate that keeps it one.** The obligation set is **DERIVED**, not
written down: it is the verifiers the capture tool names, plus the capture
tool, so a verifier added to the capture tool is covered the moment it is
added. The proof is **BEHAVIOURAL** — the gate runs the shipped module and
asks it four questions (does the override come back verbatim, are the two
lowest CPUs dropped, does the builder prefix the pin, does it refuse without
`taskset`) — because a source-level "there is a pin in there" is a **claim**
and the command the shipped module actually builds is the **evidence**. The
gate's own non-vacuity proof exercises every rule, and the `PIN-1` family
proves the gate can fail in all of those directions.

**The 3–8 B half is still a gap, and it is recorded as one.** This machine
does not have that model, no oversized model was built, and
`docs/LATCH-implementation.md` §8 says so. The 135 M model's refusal of the
prompt-injection attack is the archived, measured evidence.

## 7. External research record

### QNX slog2

- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/slog2_register.html — `SLOG2_LIMIT_RETRIES` limits buffer-acquisition retries; exhaustion surfaces `EBUSY`.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/slog2_set_verbosity.html — changes verbosity for the whole buffer set.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slog2info.html — `-W` follows new records; `-w` includes older records.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slogger2.html — slogger2 owns shared-memory buffer sets.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/slog2f.html — `EBUSY` can occur when the retry bound is exhausted.

**Implication:** the repository's bounded registration and live-follow transcript format are directionally correct. No contradiction was found that requires stopping.

### QNX scheduling and IPC

- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/threadctl.html — `ThreadCtl(_NTO_TCTL_RUNMASK, ...)` sets the calling thread's runmask; invalid cluster masks fail.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/overview_Priority_range.html — priorities span 0–255, with system-reserved high levels.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/multicore_processor_affinity.html — affinity is tied to valid clusters and inherit masks.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_Scheduling_priority.html — higher-priority ready threads preempt lower-priority threads.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/kernel_Mutexes.html — mutex priority inheritance and its privileged-priority limits.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/ipc_Priority_inheritance_messages.html — message-driven priority inheritance.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/msgsendv.html — vectored message send semantics and limits.

**Implication:** use “fail-closed pin/priority enforcement” and “QNX message/mutex priority inheritance” only where the code actually uses those mechanisms. Do not add blueprint-specific 250–254/10–30 ranges or imply that `MsgSendv` exists where it does not.

### QNX POSIX/shared/typed memory

Re-researched against the QNX SDP 8.0 documentation on 2026-12-05, after
P4's rationale was found to be overstated. Every URL below was fetched and
read on that date.

- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/proc_memmgr.html — "Locking memory": the POSIX memory-locking APIs are supported "only for compatibility reasons" and "will silently succeed, but in this release all memory is superlocked"; `MAP_LAZY` is silently ignored.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/mlockall.html — lock current/future mappings.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/shm_open.html — named shared-memory objects; the namespace is `/dev/shmem/`, and `SHM_ANON` selects an anonymous object.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/mmap.html — `MAP_SHARED` and typed-memory mapping behavior.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/shm_ctl.html — `SHMCTL_ANON` alone "requests mostly contiguous memory"; `SHMCTL_GET_FLAGS` detects a physical address "before it is given to unknown clients"; direct physical sharing is "extremely dangerous, and you should avoid it"; `SHMCTL_SEAL` is a layout lock ("A sealed object is not write-protected"); `SHMCTL_TYMEM` requires `SHMCTL_ANON` and a `posix_typed_mem_open()` pool.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/shared_memory.html — "Shared memory objects that are populated with shm_ctl() are implicitly locked."
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/shared_memory_anon.html — an anonymous object needs no publicly visible name and no `/dev/shmem` entry.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/shared_memory_secure.html — the platform's own secure-handoff recipe: `shm_open(SHM_ANON, …)` + `SHMCTL_REVOCABLE` + `SHMCTL_SEAL` + `shm_create_handle()` / `mmap_handle()` / `shm_revoke()`.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/typed_memory_overview.html — typed memory is backed by a configured physical-memory pool; `PROCMGR_AID_MEM_PHYS` must cover the whole range.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/typed_memory_direct_allocation.html — "Your system's startup program can reserve memory pools to be used for special purposes."
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/typed_memory_examples.html — the pool is an **asinfo** segment added **only in startup**, with `as_add()`.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/posix_typed_mem_open.html — typed-memory names are derived from the asinfo segments; `EPERM` without `PROCMGR_AID_MEM_PHYS` for the range.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html — the 8.0 ability names: `mem_phys` is for physical mapping and is "not needed" with `MAP_ANON`; `mem_lock` covers `mlock()`/`mlockall()` only. **8.0 has no `mem_global`**, and 8.0 `shm_ctl` has no `SHMCTL_GLOBAL` — neither may be cited for 8.0.

**Implication:** the mechanism IS implementable on QNX SDP 8.0 in two tiers, and tier 1 — plain shared memory — needs **no** typed memory, **no** physical-memory pool and **no** privileged ability, so it would add no build or security-policy surface. P4 nevertheless remains **NO-GO for code**, because the blocker is not the platform: there is no named, separately tested cross-process consumer with specified failure and ownership semantics, which is the exit criterion P4 names. The earlier rationale, which said typed memory *would* require a pool and a boot- and policy surface, was correct only about typed memory and was corrected here.

### QEMU TCG timing

- https://www.qemu.org/docs/master/devel/tcg-icount.html — instruction counting is not cycle accurate and is incompatible with multi-threaded TCG.
- https://www.qemu.org/docs/master/about/emulation.html — TCG translates guest instructions; QEMU does not attempt cycle-accurate hardware timing.
- https://www.qemu.org/docs/master/devel/tcg.html — dynamic translator internals.
- https://www.qemu.org/docs/master/system/invocation.html — TCG invocation and host acceleration options.

**Implication:** every LATCH latency result under TCG is an observation of the emulated run, never a hardware WCET or hard-RT guarantee.

### llama.cpp and model sizing

- https://github.com/ggml-org/llama.cpp — official project and build entry point.
- https://raw.githubusercontent.com/ggml-org/llama.cpp/master/docs/build.md — native/cross-build instructions; use `GGML_NATIVE=OFF` when host and target differ.
- https://raw.githubusercontent.com/ggml-org/llama.cpp/master/docs/models.md — model acquisition/quantization guidance.
- https://raw.githubusercontent.com/ggml-org/llama.cpp/master/README.md — supported model formats and inference examples.

**Implication:** official docs do not provide a definitive 3–8B RAM table. P8 must measure the selected quantized model's resident memory and keep guest RAM within the QEMU allocation; no “recommended memory footprint” is asserted from memory.

### GitHub Actions self-hosted runners

- https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/use-in-a-workflow — `runs-on` label selection and self-hosted routing.
- https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/apply-labels — default/custom labels and matching.
- https://docs.github.com/en/actions/using-jobs/using-concurrency — concurrency groups, cancellation, and queueing.
- https://docs.github.com/en/actions/tutorials/store-and-share-data — artifact upload/download behavior.
- https://docs.github.com/en/actions/using-workflows/storing-workflow-data-as-artifacts — artifact v4 immutability/digest behavior.

**Implication:** `[self-hosted, linux, qnx-sdp]` requires all three labels. A green run must be confirmed from the actual runner, not inferred from workflow syntax.

### LangGraph

- https://docs.langchain.com/oss/python/langgraph/workflows-agents — agent = model + harness, with explicit state and feedback loops.
- https://docs.langchain.com/oss/python/langgraph/graph-api-control-flow — branches, loops, termination, and recursion limits.
- https://docs.langchain.com/oss/python/langgraph/agents — current agent API and tool loop.
- https://www.langchain.com/blog/planning-agents — plan-and-execute pattern.

**Implication:** P7 does not need a new framework to describe the smallest honest host-side loop.

### Devpost hackathon

- https://qnx.devpost.com/ — official hackathon page.
- https://qnx.devpost.com/rules — official rules.
- https://qnx.software/en/press-release/2026/qnx-launches-global-developer-hackathon — launch announcement.

**Verified facts:** registration/submission period ends 2026-12-15 at 14:00 ET; main category “Robotics & Medical” exists; the Best Codelab/Tutorial bonus requires a codelab/tutorial URL in the designated submission field; a public demo video must be under three minutes. The press release's broader “categories” wording is reconciled against the rules: five main categories plus separate bonus prizes.

### QNX codelabs

- https://qnx.github.io/codelabs/ — hosted codelab site.
- https://qnx.github.io/codelabs/codelab-to-create-codelab/index.html — author, build, preview, and contribution workflow.
- https://raw.githubusercontent.com/qnx/codelabs/master/markdown/markdown-template.md — frontmatter template (`id`, `title`, `summary`, `categories`, `tags`, optional `platforms`, `published`, `featured`, `status`, `authors`, `feedback_link`).

**Implication:** the local codelab must use the QNX frontmatter/step format and be published through the QNX codelabs contribution flow; a local draft is not a published URL.

## 8. Implementation strategy and verification

- Work task by task in the stated order; switch role hats explicitly and preserve each role's scope.
- For behavior changes, add a focused RED test first where a deterministic public-interface test exists; for documentation/copy, use structural greps and the machine gates.
- After each task, run its focused check. At R2, run the complete final gate set and archive raw logs.
- Any mutation failure or target failure is diagnosed and fixed within scope, or recorded honestly. Silent patching of a defect without a registered remediation entry is forbidden.
- The native Gentle AI review is an additional outside view, not a substitute for the functional checks. If the final candidate is high risk, assess it and follow the provider-issued lifecycle exactly.
- No push, PR, publication, Devpost submission, or video recording is performed without the human's separate action/credentials.
