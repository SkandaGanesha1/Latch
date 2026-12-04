# Latch — the METRONOME tier-0 plan (P0–P6)

Status: **approved, executing**. Baseline of record: `00-goose-baseline-20261204.md`
(commit `e956efc`). Research corrections that bind this plan:
`00-goose-research-notes.md`.

## 0. The rule that overrides every phase

**No claim without a run.** Every number this plan produces comes from a
command executed on this tree, recorded with its exit code. Anything not
executed is deleted from the submission, not softened. Specifically banned:
hard-RT / WCET / certification / authentication / replay-proof /
crypto-signing claims; every timing figure carries its TCG label.

Other non-negotiables, in force for all phases:

- **Default-off proven by diff test**: a feature with no manifest section
  must be byte-identical in behaviour to the baseline (HOMEOSTAT pattern).
- **Fail closed, never clamp**: a bad parameter is a load-time rejection.
- **No new control law**: reflexes reuse `latch_ha_hold()` / `latch_ha_home()`.
- **No allocation / MsgSend / file I/O on the dispatch path.**
- **No ABI drift on the existing status reply** — append-only, gated by
  `extension_version`.
- **QEMU AArch64 TCG only**; never APS/PPS/Qnet/Screen/qvm vdevs/HAM.
  **The submission target's QEMU path has no networking.** The shipped
  `qnx/run_qemu.sh` retains a `hostfwd=tcp::22` SLIRP forward **in its
  x86_64 development branch only** (`:224`, inside the
  `if [[ "$ARCH" == "x86_64" ]]` block); the aarch64 branch has no
  `-netdev`/`-device virtio-net` at all. x86_64 is not a submission
  target (no x86_64 QNX BSP is installed here — AGENTS.md §4 — and the
  Pi 4B board is a build target, not an exercised one). The rule is
  scoped to the target that is actually exercised, and the tree's own
  text is corrected rather than the rule being pretended away.
- **One commit, one number**; commit messages `fix(timing): …` form per task.
- **Never push.** Branch `feat/metronome-tier0`, local commits, tag
  `v-final` only at the end of P6.
- **No history-rewriting commands** — no `rebase`, no `reset --hard`,
  no `checkout --` (AGENTS.md §2.3). Integration is a **merge**; a
  return to an earlier state is a **checkout of a tag**. A rollback is
  a forward commit that undoes the change, not a rewrite of history.
- Stop and escalate if a phase gate fails twice.

## Phase 0 — baseline and plan (this document)

| Task | Deliverable | Test | Status |
|---|---|---|---|
| P0.1 | Verify + commit in-flight SLOG-1 work as its own commit | six gates green before commit | ✅ `e956efc` — **with gate 7 (anchors) known-RED at that commit**, which the baseline records; P0.1's precondition is therefore satisfied for gates 1–6 and P0.4 discharges gate 7 |
| P0.2 | Clean baseline worktree at `e956efc`, seven gates teed | exits in `00-goose-baseline` §2 | ✅ |
| P0.3 | This plan + research notes + baseline doc, committed; critic-role review | reviewer verdict recorded, every finding dispositioned | ✅ — critic verdict **REJECT**; all findings dispositioned in this revision |
| P0.4 | Integrate `origin/main` and make the anchor gate green | gate 7 → exit 0 on the integrated tree, all seven gates re-run | ✅ **demonstrated, not asserted** (see below) |

### P0.4 — what was actually run (F2: "demonstrate, don't assert")

The integration was performed on a **scratch branch**
(`integration/origin-main`, worktree `/tmp/opencode/latch-integ`) so the
shared working tree was never at risk:

```
git merge origin/main --no-edit
→ Auto-merging README.md
→ Auto-merging docs/GOVERNOR_JUDGE_READINESS.md
→ Auto-merging tools/mutation_check.py
→ Merge made by the 'ort' strategy.
→ 0 conflicts
```

The three files that both sides touched merged **cleanly**, because the
anchor re-derivation (`aa9bd11`) and this tree's own edits touch
different regions of them. On the integrated tree:

| Gate | Result |
|---|---|
| `update_api_index.py --check` | **`[ANCHORS] IN SYNC: README.md (18 reference(s) verified)` / `docs/GOVERNOR_JUDGE_READINESS.md (3 reference(s) verified)` / `[ANCHORS] OK`, exit 0** |
| `make -C qnx check` | exit 0 |
| `make -C qnx check-asan` | exit 0 |
| `make -C qnx governor-e2e-check` | exit 0 |
| `make -C qnx homeostat-e2e-check` | exit 0 |
| `make -C qnx governor-policy-check` | exit 0 |
| `tools/consistency_check.py` | **exit 1 on the first integrated run** — see below |

**The consistency gate caught a real defect in MY OWN plan documents, and
that is the point of it.** `verify_no_document_quotes_a_mutation_count()`
(freshly added in `e956efc`) rejects any shipped document that writes
down the battery's size, and `docs/plan/00-goose-plan.md` quoted it.
The fix is to **point at the deriving command** (`python3
tools/mutation_check.py --list`) instead of copying the number — never to
weaken the gate. The integrated tree is green after that fix.

**The mutation count is re-derived after the integration, not copied
across it** (F10): the integrated tree derives the same count as the
baseline, which is recorded as an observation, and the P5 battery's
expected count is always derived at run time.

**Gate P0**: all four tasks done; the critic's findings dispositioned;
no later phase started before then.

## Phase 1 — time truth (defect 4.1)

The 1 kHz loop is a pulse counter, not a clock: a relative periodic timer
whose coalesced pulses lose late ticks, so the 100-tick lease and 2-tick
watchdog are wall-clock elastic. This phase makes the tick index derive
from absolute time and makes loss **counted instead of silent**.

| Change | File | Test |
|---|---|---|
| Pure grid arithmetic header `latch_grid.h` (no I/O, saturating uint64, `latch_clock.h` pattern) + `latch_grid_test.c` | new `qnx/latch_grid.h`, `qnx/latch_grid_test.c` | unit checks: normal rearm, **synthetic** 12 ms gap → `skipped=12`, uint64 saturation, n never decreases |
| Replace relative arm at `latchd.c:3399-3404` (verified: `it_value`/`it_interval` set from `g_simplex.period_ns`, then `timer_settime(g_timer_id, 0, &it, NULL)` — a RELATIVE interval timer) with `TIMER_ABSTIME` grid rearm (`t0 + n*period`) | `qnx/latchd.c` | grid test + `make check`; pulse path unchanged (`MsgReceivePulse` on existing channel) |
| **Rearm check via `timer_gettime()`** — after each absolute rearm, read the expiry back and assert it lies in the window `[t0 + n*period − ε, t0 + (n+1)*period + ε]`, where **ε is an explicit tolerance** bounding the arming overhead (syscall entry/exit plus kernel processing) between computing `t0 + n*period` and the `timer_settime()` call. Replaces the abandoned `timer_getoverrun()` assertion: QNX 8.0 says pulses are queued per-process, so overruns occur only for signals — the check would be vacuous for `SIGEV_PULSE`. A rearm outside the window **fails closed** (the supervisor refuses to continue on an unknown grid) — never clamped | `qnx/latchd.c` | a deliberately broken rearm must trip the check and fail closed; ε is a named constant, not a magic number |
| `pulses_skipped` counter appended to the status reply as `extension_version = 8u`, **followed by an explicit `uint32_t` pad word** — the struct currently ends at `rt_obtained_priority` and satisfies `sizeof(latch_governor_status_reply_t) % 8 == 0`; appending ONE `uint32_t` would make the size `% 8 == 4` and **break the static assert** at `latch_protocol.h:899`. The pad keeps the append ABI-safe | `qnx/latch_protocol.h` (struct + static-assert comment), `latchd.c:2593` (fill `7u` → `8u`), **`latchd.c:4500` (read-back assert `!= 7u` → `!= 8u`)** | existing status ABI tests still pass; `extension_version` reads 8; `sizeof(...) % 8 == 0` still holds; every other assertion reading `== 7u` is updated in the same commit |
| `SKIPPED` row on the evidence tape | `tools/generate_governor_tape.py` / tape pipeline | tape row appears only when skipped > 0 |
| `governor-timing-check` make target — **created by this phase** (it does not exist in the tree today; the gate may only reference it after this row lands) | `qnx/Makefile` | target exists and is green |

**Gate P1**:
1. **The grid arithmetic is proved off-target, deterministically.**
   `qnx/latch_grid_test.c` feeds a **synthetic** 12 ms gap to the pure
   header and asserts `skipped == 12` exactly. This is the *only* place
   a "12 ms ⇒ 12" claim is made, and it is a unit test, not a measurement.
   **A 12 ms stall cannot be induced reproducibly on QEMU TCG** — the
   host, the guest and `latchd` share cores, AGENTS.md §4t measures
   transport gaps of 5843–6296 µs and decision latencies up to 3 982 688 ns
   under saturation, and there is no fault-injection hook. So an on-target
   "induced stall" gate would pass or fail with host load, and its
   evidence would have to be cherry-picked. It is therefore NOT a gate.
2. **On target, the counter is OBSERVED, not asserted.** The QEMU run
   records whatever gap TCG produced, labelled TCG, with its host-load
   context; `skipped > 0` is reported as a fact about that run.
3. `make -C qnx governor-timing-check` green, and `make -C qnx check`
   green with no gate regressed (the battery's size grows only by this
   phase's own new checks — derive it with
   `python3 tools/mutation_check.py --list`, never copy it).
4. **Default-profile tape byte-identical** to the baseline (diff test —
   the tape CSV from the baseline worktree vs the one from this tree).

Rollback: revert the `latchd.c` timer block to the relative arm — the
grid header is additive.

## Phase 2 — make failure safe (defects 4.2–4.7)

From the Independent Validation report; each is a separate commit.

| # | Defect | Change | Test |
|---|---|---|---|
| 4.2 | `latchd` exiting is not a safe state (returns `EXIT_SUCCESS` at `latchd.c:3784`, plant left at last angle) | park-at-home path on teardown, honest non-zero exit status, `SUPERVISOR GONE` tape row | kill `latchd` ⇒ plant parked, exit ≠ 0, tape row present |
| 4.3 | IFS evidence file false (claims Linux `Image`, wrong procnto, legacy profile) | regenerate from a real `dumpifs` build; add `check-ifs` gate (target does **not** exist yet) deriving listing from `dumpifs`, failing on nested images / unexpected binaries / size mismatch | `make -C qnx check-ifs` green; deliberately corrupt listing ⇒ red |
| 4.4 | MAC layer silently absent (`secpolpush` unchecked in **8** buildfiles — validation said 7) | fail-closed policy load + differential GRANTED/DENIED probe | boot without policy ⇒ loud failure, not a quiet pass |
| 4.5 | Guest can exhaust host memory (`latch_qemu_governor.qvmconf:139` unbounded `guest_console.log`, measured 1.8 GB) | bound it (ring or quota) | flood guest console ⇒ log capped, capture still completes |
| 4.6 | Claims the code contradicts ("signed contract" = 192 occurrences / 169 ex-`docs/evidence`; "no bidirectional feedback channel"; "prompt injection handled") | **wording only, no code** — "checksum-attested", fix the two refuted claims | `consistency_check` + claim-lint green; grep shows no forbidden phrase |
| 4.7 | On-target run not reproducible (guest `Image` acquisition) | fetch-or-build script + checked-in defconfig + a **pinned SHA-256 the script itself carries**, and the digest recorded in every capture. **The tree pins NOTHING today** — `646594cc…` exists only in an external review document (`review_verification/INDEPENDENT_REVIEW.md`), not in any script, manifest or gate here, and `tools/capture_evidence.py` still defaults to `~/Downloads/linux-6.12/…/Image` (the author's own home directory). So this defect is **entirely open**: the pin must be *created*, and the digest must be the one the capture actually used | script runs on a clean machine path; the digest the script pins equals the digest the capture records; `grep` finds the pin in the tree |

**Gate P2**: all six fixes committed separately, each with its test output
in the commit message; six baseline gates green; default profile still
byte-identical. Rollback per-commit (each is independently revertable).

## Phase 3 — METRONOME H1–H13 (hard gate 9 Dec 18:00)

Exactly the R2 hook table, nothing beyond it. Slot ownership as a layer:
GOVERNOR decides *whether*, METRONOME decides *when* and proves it ran.

| Hook | File (anchor verified against the tree on 2026-12-05) | Note |
|---|---|---|
| H1 | `qnx/latch_manifest.h` (the `latch_manifest_homeostat_t` shape at `:178`, the presence flag at `:209`) + `qnx/latch_manifest.c` | optional `metronome` section → `latch_manifest_metronome_t`; §2.4 rules; rejection = manifest-load failure |
| H2 | `qnx/latchd.c:533` (`latch_homeostat_config()`) | `latch_metronome_config()` beside it — same shape |
| H3 | `qnx/latchd.c:329` (`} latch_simplex_state_t;`) | `gov_metronome_state_t metro;` one struct, one seqlock |
| H4 | `qnx/latchd.c:479` (`latch_governor_init_state`), `:569` (`latch_governor_new_session`) | init/session reset; **receipt chain NOT reset** |
| H5 | `qnx/latchd.c:3279` (`latch_decision_thread`) — its timer arm is at `:3399-3404` | one-shot `TIMER_ABSTIME` rearm (P1 grid), `latch_metronome_release()` → `(slot_id, skipped)`, `last_beat_ns` |
| H6 | `qnx/latchd.c:1305` (`latch_simplex_tick`), the consume call at `:1356` | admission hook: non-owner ⇒ `gov_message_only=true` + `OUTSIDE_SLOT` receipt |
| H7 | `qnx/latchd.c:2408` (`tick_epilogue:` label; reached by `goto` at `:1494`) | receipt (slot, release, completion, margin, seq, action, prev_hash) into preallocated ring |
| H8 | `qnx/latchd.c` after the ladder step (the governor state is at `:179`, the ladder init at `:481`) | `metro.tripped` ⇒ `u_candidate = latch_ha_home(theta)`, mode HOLD — **same reflex code, no new control law** |
| H9 | new `latch_metronome_watchdog_thread()`, created in `main()` before the decision thread (`qnx/latchd.c:3751` is where the decision thread is created) | absolute wake, heartbeat-age check, trip latch — the decision thread never judges its own aliveness |
| H10 | **not** `latch_fill_governor_status()` (at `qnx/latchd.c:2584`) | separate struct + `DCMD_LATCH_GET_METRONOME` (0x4C) + `DCMD_LATCH_DUMP_METRONOME_RECEIPTS` (0x4D) — both free (the DCMD block ends at 0x4B) |
| H11 | `qnx/Makefile` | `gov_metronome.c` on `LATCHD_BIN`, `gov_metronome_test`, `governor-metronome-check`, `metronome-e2e-check`, ASan + consistency lines — **all created by this phase**; none exists today |
| H12 | `qnx/latch_qemu_metronome.build` (new) | derived from `latch_qemu_governor.build`; only the manifest path changes |
| H13 | `qnx/latch.secpol` | **no change** (watchdog is inside `latchd_t`; dashboard `latchctl_t` already connects) |

**The R2 document's own line numbers are STALE and are not reproduced here.**
They were measured against an earlier snapshot of the tree, and four named
metronome symbols (`latch_metronome_config`, `latch_metronome_release`,
`latch_metronome_watchdog_thread`, `gov_metronome_state_t`) **do not
exist anywhere in the tree** — this phase creates them. The anchors above
were re-derived against the tree on 2026-12-05 and are correct at that
commit; **P3 re-derives them again before it starts**, because P1 and P2
both move `latchd.c`.

Slot table (signed, load-time rejection never clamp): 1–8 slots,
`length_ticks ≥ 1`, `deadline ≤ length`, `sum(length) ≤ 100` and divides the
grid, exactly one `control` owner, ≤1 `guest`, `criticality ∈ {0..3}`,
`on_miss ∈ {hold,home}`, `receipt_capacity` power of two 256…16384.

**Gate P3 (hard, 9 Dec 18:00)** — two halves, and the halves are
**independent**, so a failure in one does not silently erase the other:

- **P3-host (5 proofs, all off-target, deterministic)**: (1) manifest
  default-off byte-identical diff test; (2) load-time rejection of each
  violated §2.4 rule; (3) receipt-chain verification; (4) grid/skipped
  arithmetic; (5) watchdog trip ⇒ `latch_ha_home` reflex in host-sim.
- **P3-qemu**: a QEMU AArch64 TCG run showing `AMBER → RED → reflex →
  RECOVERED` with the skipped-slot counter, labelled TCG.

**THE PARTIAL-P3 STATE IS DEFINED NOW, NOT AT 18:00.** This is the
difference between a plan and a hope:

| Outcome by **8 Dec 18:00** (the drop-dead date, leaving ≥1 day to
re-spin the gate and still meet the 9 Dec hard gate) | What ships |
|---|---|
| P3-host green **and** P3-qemu green | full P3: the demo, the receipts, the dashboard counters |
| P3-host green, P3-qemu red **twice** | **P3-host only**: the metronome ships as a *host-proved* facility with **no demo claim, no video segment, and no "AMBER→RED→RECOVERED" sentence anywhere**. The QEMU failure is archived as a quarantined transcript, not deleted |
| P3-host red | **P3 does not ship.** The whole phase is dropped; the tree keeps its 1 kHz grid from P1 only |

**Drop-dead date: 8 Dec 18:00.** The second QEMU attempt must have
started by then. After it, no further QEMU attempts are made — the
decision is made on the evidence in hand, because P4 and P5 do not depend
on the METRONOME demo and a third attempt would consume the P5 freeze
window. **If QEMU is red twice, revert H9/H8 and ship the P3-host-only
state; never ship an unproven reflex.** Rollback: the whole phase is one
branch; drop it.

## Phase 4 — observability and fuzzing (defect 4.8 + add-ons)

| Task | Detail | Test |
|---|---|---|
| tracelogger transcript | `tracelogger` present at `~/qnx800/target/qnx/aarch64le/usr/sbin/tracelogger`; render path via `traceprinter` (**binary `traceparser` absent** — verify in-run before claiming) | archived transcript + `traceprinter` output in evidence |
| wire fuzzing | **No libFuzzer harnesses exist** — write three (frame parser, manifest parser, action schema) | each harness runs N minutes, 0 crashes recorded honestly |
| portability matrix | per-feature: host-sim / AArch64 TCG / (explicitly not) hardware | matrix committed, every cell backed by a run or marked NOT RUN |
| `governor_wire.c:80-82` | unknown-kind → `LATCH_FAULT_MAGIC` mislabel fixed | mutation: unknown kind now faults with the right bit |
| defect 4.8 remainder | guest PID-1 packer offsets coverage, `-fsanitize=undefined` recover-default, missing-`cpio` 20-byte archive, x86_64 SLIRP/hostfwd-22 vs airgap docs (note: only in the x86_64 branch `run_qemu.sh:224`), `SHRINK_REQ` pinning authority | each: targeted test or doc fix |

**Gate P4**: three harness transcripts + tracelogger transcript in evidence;
`check-ifs` and all P2 gates still green.

## Phase 5 — evidence freeze

| Task | Detail |
|---|---|
| Full mutation battery | runs **LAST and ALONE** (~7.5 h at the baseline's per-mutation rate; tree byte-identical start-to-finish — no edits during the run). `python3 tools/mutation_check.py` ⇒ `[MUTATION BATTERY PASSED] <the derived count> mutations, all caught` — the count is DERIVED (`python3 tools/mutation_check.py --list`), never written down here |
| Integration onto `origin/main` | **DONE in P0** (merge, 0 conflicts, anchor gate green — see P0.4). The battery runs against the integrated tree; the mutation count is **re-derived after the integration** and that post-integration count is the one the battery is expected to report |
| Evidence refresh | re-capture on-target + host evidence from the final tree; every artefact SHA-bound to the commit |
| Commit-binding | archive index regenerated by the generator only (hand-edited index = gate failure, as proven on 2026-12-04) |
| Red-CI demo limitation | **no push** — the red-anchor CI state is demonstrated locally and documented; never claim a green remote CI we did not run |

### The battery's concurrency problem, and the mechanism that solves it

The battery asserts that the real tree is byte-identical from start to
finish. **Polling for quiescence is a snapshot, not a lock** — a session
can begin editing a millisecond after the poll — so "we polled and it was
quiet" does NOT discharge the claim. Up to three sessions share this tree.

**The enforcement mechanism is a LOCKFILE, and the battery refuses to
start without it.** Before the run:

1. `mkdir .latch-battery-lock` (atomic: it fails if the directory
   already exists) and write the owning session's PID and the start
   timestamp into it.
2. **Every other session must observe it.** The rule is in this plan and
   in `AGENTS.md`: while the lock directory exists, no session edits the
   tree. A session that finds it must wait, or work only in its own
   worktree.
3. The battery's own end-of-run byte-identity assertion remains the
   **independent check** that the mechanism worked — the lock prevents
   interference; the assertion proves it. Neither substitutes for the
   other: a lock with no assertion is a promise, and an assertion with no
   lock is a coin flip.

If the lock cannot be taken (another session holds it), the battery does
not run — it waits. **A battery that ran while the tree was being edited
is not evidence, and its "PASSED" line would be a lie.**

**Gate P5**: battery green; anchors green; `consistency_check` green;
bundle SHA verify green; all six baseline gates green on the frozen tree.

## Phase 6 — submission

README (one paragraph + one diagram + one receipt example for METRONOME),
codelab, Devpost copy — every sentence either executed or absent. Then:

```
git tag v-final     # only here, only if P5 gate is green
```

**Gate P6**: claim-lint green over the final README/Devpost; `v-final`
points at the commit whose battery output is archived.

## Schedule and risks

- 4–5 Dec: P0 done, P1. 6–7 Dec: P2. 8–9 Dec 18:00: P3 (hard gate).
  10 Dec: P4. 11 Dec: freeze (P5 must complete by here — battery alone is
  7.5 h, so the tree must be frozen by 10 Dec night at the latest).
  15 Dec 14:00 ET: submit (P6 artefacts ready before freeze).
- **Top risk**: concurrent sessions mutating the tree during the P5 battery
  ⇒ mitigated by quiescence polling + the battery's own byte-identity
  assertion (it detects interference and fails).
- **Second risk**: P3 QEMU red twice ⇒ planned demotion (revert H8/H9),
  schedule absorbs it because P4/P5 do not depend on METRONOME's demo.
- **Third risk**: anchor/rebase conflict non-clean ⇒ escalate before
  hand-resolving; the two remote commits are known-complementary.
