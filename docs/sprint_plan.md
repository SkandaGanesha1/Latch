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

| Order | Task | Rows | Lead/supporting hats | Estimate | Deliverable and acceptance check |
|---|---|---|---|---:|---|
| 1 | T1 re-capture on-target evidence | G-08, TPM-07 | SDET 08 / Integration 12 / TPM 03 | 3–6 h | Clean `2c36bc7` capture; 7 IFS builds + 7 QEMU verifiers; host gates; new SHA-bound archive, bundle verify PASS; no live `e0216c0` binding. |
| 2 | T2 slog2 transcript | N-02 | Integration 12 / SDET 08 | 1–3 h | `make verify-slog2-qemu` full log, SHA sidecar, README §3.2/§3.3 pointer; matrix row satisfied. |
| 3 | T3 trigger on-target runner | N-07 | SDET 08 / Integration 12 | 0.5–1 h + run time | One green workflow at HEAD, build/verifier logs and artifacts archived. If authenticated dispatch is unavailable, exact dispatch runbook is the deliverable and the row remains blocked. |
| 4 | T4 full mutation battery | N-08 | SDET 08 / Fuzzing 07 | ~17 min | `python3 tools/mutation_check.py` (full battery; count via `python3 tools/mutation_check.py --list`), full summary archived; exposed live defect enters `docs/REMEDIATION_REGISTER.md`. |
| 5 | T5 rebuild demo script | H-R20, G-13 | Marketing 10 / PR 16 / Systems 04 | 2–4 h | Every beat maps to a HEAD artifact; fixed Article 12 caption and A2 label; TCG labelled observation. |
| 6 | T6 contradicted wording | H-R22, G-12 | PR 16 / Quality 11 / Cyber 05 | 1–2 h | Zero banned hits across shipped Markdown; claim-lint row(s); consistency and judge-command gates PASS. |
| 7 | T7 clean distribution zip | TPM-09 / NC-01 | Tools 02 / Integration 12 | 0.5–1 h | `git archive` zip contains no `qnx/build`; blob comparison; fresh `make -C qnx host-sim` PASS. |
| 8 | T8 codelab + Devpost | N-05 | Ecosystem 14 / Marketing 10 / PR 16 | 2–4 h | Four codelab fixes; codelab included in machine gate; publish/form copy prepared. Actual publication/form entry requires human credentials. |
| 9 | P1 HOMEOSTAT outer loop | G-04 | Systems 04 | 1–2 h | Existing checksum-checked contract path enabled; shrink-only confidence→envelope e2e transcript; no invented scorer. |
| 10 | P2 four-observable wording | H-R04 | Systems 04 | 0.5 h | “Ashby-inspired, not Ashby-identical” in README/docs; no code. |
| 11 | P3 slog2/power wording | H-R07 | Integration 12 | 0.5 h | Bounded tape/hash-chain retained; “power loss is not covered”; no `-D` FDR claim. |
| 12 | P4 typed-memory decision | H-R12 | Systems 04 | 0.5 h decision | Record GO/NO-GO and rationale; keep C11 atomics absent a real cross-process acceptance requirement. |
| 13 | P5 RT/TCG wording | H-R14 | SDET PM 09 | 0.5–1 h | Fail-closed pin/priority wording; every latency value labelled QEMU/TCG observation, never WCET. |
| 14 | P6 attack variants | G-08 | Offensive 06 | 1–3 h | Scripted, reproducible flood/ransomware-labelled VM-kill variants and HEAD transcript; no malware claim. |
| 15 | P7 agent-loop decision | G-10 | Ecosystem 14 | 0.5 h decision | Record GO/NO-GO. Default smallest increment: existing API-fallback + scripted replay with limitation, not a new framework. |
| 16 | P8 3–8B refusal | G-11 | Integration 12 | 3–8 h | Build/run a 3–8B GGUF model in the guest, capture refusal using `guest/prompts/injection_keepout.txt`; no oversized model. |
| 17 | P9 montage map | G-13 | Marketing 10 | 1–2 h | <3-minute beat map to archived artifacts; remove “zero deadline misses” unless proven. |
| 18 | R2 final verification/report | all open rows | SDET 08 / TPM 03 | 2–4 h | Final gates archived; `docs/sprint_report.md` maps every row to evidence and states all limitations. |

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

### P4 — H-R12 typed memory / `mlockall` / cross-process sharing

**Decision: NO-GO for code in this sprint; document as a gap.**

Reasons:

- The current publish ring and actuator target already use C11 atomics, explicit fences, a whole-tick guard, and a session flush epoch. They are same-process structures.
- QNX 8.0 supports `mlockall`, `shm_open`, `MAP_SHARED`, and typed-memory allocation, but availability does not establish a product requirement.
- There is no acceptance criterion requiring a separate process to consume the ring. Adding typed memory would introduce physical-memory pool setup, security-policy/configuration surface, and a new failure mode without increasing the safety invariant.
- The existing atomic publication path is already tested; a speculative rewrite would violate the “smallest honest increment” and “one architecture” rules.

Exit criterion for reconsideration: a named, separately tested cross-process consumer is required and its failure/ownership semantics are specified. Until then, H-R12 remains a documented gap.

### P7 — G-10 full LangGraph-style agentic loop

**Decision: NO-GO for a new LangGraph framework before the freeze; ship the existing API-fallback + scripted-replay story and document the limitation.**

Reasons:

- The repository already contains a bounded host-side agent loop, a local llama-server JSON-schema tool loop, a governor SDK, and scripted replay. It does not contain a LangGraph dependency or an on-target closed observe loop.
- Official LangGraph material describes stateful tool loops and explicit control-flow/termination boundaries; “plan→tool→observe” is a useful description, not proof that adding LangGraph improves the safety case.
- A new framework in the final sprint would add dependencies, failure modes, and review surface while the trusted control path remains unchanged.
- The smallest honest increment is to preserve and document the existing local API path and scripted replay, including the fact that the agent cannot bypass the supervisor. A closed observe loop can be a later increment if it has a concrete acceptance test.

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

- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/mlockall.html — lock current/future mappings.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/shm_open.html — named shared-memory objects.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/mmap.html — `MAP_SHARED` and typed-memory mapping behavior.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/typed_memory_overview.html — typed memory is backed by a configured physical-memory pool.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/posix_typed_mem_open.html — POSIX typed-memory allocation.
- https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/s/shm_ctl.html — `SHMCTL_TYMEM` allocation path.

**Implication:** the API exists, but P4 remains NO-GO for code because the current architecture has no cross-process acceptance requirement.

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
