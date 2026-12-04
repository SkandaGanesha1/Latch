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
- **QEMU AArch64 TCG only**; never APS/PPS/Qnet/Screen/qvm vdevs/HAM, no networking.
- **One commit, one number**; commit messages `fix(timing): …` form per task.
- **Never push.** Branch `feat/metronome-tier0`, local commits, tag
  `v-final` only at the end of P6.
- Stop and escalate if a phase gate fails twice.

## Phase 0 — baseline and plan (this document)

| Task | Deliverable | Test | Status |
|---|---|---|---|
| P0.1 | Verify + commit in-flight SLOG-1 work as its own commit | six gates green before commit | ✅ `e956efc` |
| P0.2 | Clean baseline worktree at `e956efc`, six gates teed | exits in `00-goose-baseline` §2 | ✅ |
| P0.3 | This plan + research notes + baseline doc, committed | critic-role review | in progress |
| P0.4 | Rebase `main` onto `origin/main`, anchor `--check` green | gate 7 → exit 0, six gates re-run | ⏸ blocked on clean-tree window |

**Gate P0**: all four tasks done; critic review of the plan recorded; no
later phase started before then.

## Phase 1 — time truth (defect 4.1)

The 1 kHz loop is a pulse counter, not a clock: a relative periodic timer
whose coalesced pulses lose late ticks, so the 100-tick lease and 2-tick
watchdog are wall-clock elastic. This phase makes the tick index derive
from absolute time and makes loss **counted instead of silent**.

| Change | File | Test |
|---|---|---|
| Pure grid arithmetic header `latch_grid.h` (no I/O, saturating uint64, `latch_clock.h` pattern) + `latch_grid_test.c` | new `qnx/latch_grid.h`, `qnx/latch_grid_test.c` | unit checks: normal rearm, 12 ms stall → `skipped=12`, uint64 saturation, n never decreases |
| Replace relative arm at `latchd.c:3401-3404` with `TIMER_ABSTIME` grid rearm (`t0 + n*period`) | `qnx/latchd.c` | grid test + `make check`; pulse path unchanged (`MsgReceivePulse` on existing channel) |
| **Rearm check via `timer_gettime()`** — assert each absolute rearm took (future expiry within one period of `t0 + n*period`). Replaces the abandoned `timer_getoverrun()` assertion: QNX 8.0 says pulses are queued per-process, so overruns occur only for signals — the check would be vacuous for `SIGEV_PULSE` | `qnx/latchd.c` | a deliberately broken rearm must trip the check and fail closed |
| `pulses_skipped` counter appended to the status reply as `extension_version=8u` (append-only; static asserts in `latch_protocol.h` hold) | `qnx/latch_protocol.h`, `latchd.c` status fill | existing status ABI tests still pass; `extension_version` reads 8 |
| `SKIPPED` row on the evidence tape | `tools/generate_governor_tape.py` / tape pipeline | tape row appears only when skipped > 0 |
| `governor-timing-check` make target | `qnx/Makefile` | target exists and is green |

**Gate P1**: 12 ms induced stall ⇒ `skipped=12` on the tape; `make -C qnx
check` ≥ 566 mutations-worth green (i.e. no gate regressed, count grows
only by this phase's own new checks); **default-profile tape byte-identical**
to baseline (diff test). Rollback: revert the `latchd.c` timer block to the
relative arm — the grid header is additive.

## Phase 2 — make failure safe (defects 4.2–4.7)

From the Independent Validation report; each is a separate commit.

| # | Defect | Change | Test |
|---|---|---|---|
| 4.2 | `latchd` exiting is not a safe state (returns `EXIT_SUCCESS` at `latchd.c:3784`, plant left at last angle) | park-at-home path on teardown, honest non-zero exit status, `SUPERVISOR GONE` tape row | kill `latchd` ⇒ plant parked, exit ≠ 0, tape row present |
| 4.3 | IFS evidence file false (claims Linux `Image`, wrong procnto, legacy profile) | regenerate from a real `dumpifs` build; add `check-ifs` gate (target does **not** exist yet) deriving listing from `dumpifs`, failing on nested images / unexpected binaries / size mismatch | `make -C qnx check-ifs` green; deliberately corrupt listing ⇒ red |
| 4.4 | MAC layer silently absent (`secpolpush` unchecked in **8** buildfiles — validation said 7) | fail-closed policy load + differential GRANTED/DENIED probe | boot without policy ⇒ loud failure, not a quiet pass |
| 4.5 | Guest can exhaust host memory (`latch_qemu_governor.qvmconf:139` unbounded `guest_console.log`, measured 1.8 GB) | bound it (ring or quota) | flood guest console ⇒ log capped, capture still completes |
| 4.6 | Claims the code contradicts ("signed contract" = 192 occurrences / 169 ex-`docs/evidence`; "no bidirectional feedback channel"; "prompt injection handled") | **wording only, no code** — "checksum-attested", fix the two refuted claims | `consistency_check` + claim-lint green; grep shows no forbidden phrase |
| 4.7 | On-target run not reproducible (guest `Image` acquisition) | fetch-or-build script, checked-in defconfig, pinned SHA-256 (image already pinned `646594cc…` — verify the script points at it), digest recorded in every capture | script runs on a clean machine path; digest matches capture |

**Gate P2**: all six fixes committed separately, each with its test output
in the commit message; six baseline gates green; default profile still
byte-identical. Rollback per-commit (each is independently revertable).

## Phase 3 — METRONOME H1–H13 (hard gate 9 Dec 18:00)

Exactly the R2 hook table, nothing beyond it. Slot ownership as a layer:
GOVERNOR decides *whether*, METRONOME decides *when* and proves it ran.

| Hook | File | Note |
|---|---|---|
| H1 | `qnx/latch_manifest.h/.c` | optional `metronome` section → `latch_manifest_metronome_t`; §2.4 rules; rejection = manifest-load failure |
| H2 | `latchd.c:516` | `latch_metronome_config()` beside `latch_homeostat_config()` |
| H3 | `latch_simplex_state_t:147` | `gov_metronome_state_t metro;` one struct, one seqlock |
| H4 | `latch_governor_init_state():470`, `latch_governor_new_session():552` | init/session reset; **receipt chain NOT reset** |
| H5 | `latch_decision_thread():3260` | one-shot `TIMER_ABSTIME` rearm (P1 grid), `latch_metronome_release()` → `(slot_id, skipped)`, `last_beat_ns` |
| H6 | `latch_simplex_tick():1286` after `latch_consume_proposal():1337` | admission hook: non-owner ⇒ `gov_message_only=true` + `OUTSIDE_SLOT` receipt |
| H7 | `tick_epilogue:2389` | receipt (slot, release, completion, margin, seq, action, prev_hash) into preallocated ring |
| H8 | after ladder step `:1952` | `metro.tripped` ⇒ `u_candidate = latch_ha_home(theta)`, mode HOLD — **same reflex code, no new control law** |
| H9 | new `latch_metronome_watchdog_thread()` created `:3716` | absolute wake, heartbeat-age check, trip latch — the decision thread never judges its own aliveness |
| H10 | **not** `latch_fill_governor_status():2565` | separate struct + `DCMD_LATCH_GET_METRONOME` (0x4C) + `DCMD_LATCH_DUMP_METRONOME_RECEIPTS` (0x4D) — both free |
| H11 | `qnx/Makefile` | `gov_metronome.c` on `LATCHD_BIN`, `gov_metronome_test`, `governor-metronome-check`, `metronome-e2e-check`, ASan + consistency lines |
| H12 | `qnx/latch_qemu_metronome.build` (new) | derived from `latch_qemu_governor.build`; only the manifest path changes |
| H13 | `qnx/latch.secpol` | **no change** (watchdog is inside `latchd_t`; dashboard `latchctl_t` already connects `:229`) |

Slot table (signed, load-time rejection never clamp): 1–8 slots,
`length_ticks ≥ 1`, `deadline ≤ length`, `sum(length) ≤ 100` and divides the
grid, exactly one `control` owner, ≤1 `guest`, `criticality ∈ {0..3}`,
`on_miss ∈ {hold,home}`, `receipt_capacity` power of two 256…16384.

**Gate P3 (hard, 9 Dec 18:00)**: 5 host proofs (manifest default-off
byte-identical diff test; load-time rejection of each violated rule;
receipt-chain verification; grid/skipped arithmetic; watchdog trip ⇒
`latch_ha_home` reflex in host-sim) **plus** a QEMU AArch64 run showing
`AMBER → RED → reflex → RECOVERED` with the skipped-slot counter. **If QEMU
is red twice, revert H9/H8 and demote the demo — never ship an unproven
reflex.** Rollback: the whole phase is one branch; drop it.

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
| Full 564-mutation battery | runs **LAST and ALONE** (~7.5 h; tree byte-identical start-to-finish — no edits during the run). `python3 tools/mutation_check.py` ⇒ `[MUTATION BATTERY PASSED] 564 mutations, all caught` |
| Rebase onto `origin/main` | before the battery (a dirty/pre-rebase tree invalidates the run); anchor `--check` green |
| Evidence refresh | re-capture on-target + host evidence from the final tree; every artefact SHA-bound to the commit |
| Commit-binding | archive index regenerated by the generator only (hand-edited index = gate failure, as proven on 2026-12-04) |
| Red-CI demo limitation | **no push** — the red-anchor CI state is demonstrated locally and documented; never claim a green remote CI we did not run |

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
