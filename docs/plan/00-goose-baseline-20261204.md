# P0 baseline — 2026-12-04 (integrated 2026-12-05)

This is the **frozen starting state** for the METRONOME tier-0 plan
(`00-goose-plan.md`). Everything the plan later claims is measured against
this record. Nothing here is a prediction; every line was executed.

> **The baseline was re-recorded after the `origin/main` integration on
> 2026-12-05.** §2 records the ORIGINAL capture at `e956efc` (six gates
> green, the anchor gate known-red with a named fix); §2.1 records the
> INTEGRATED tree at `869419d`, where **all seven gates are green**. The
> second table is the one Phase 1 measures against, because the first
> one has a known-red gate in it.

## 1. The tree under test

| Item | Value |
|---|---|
| Repository | `github.com/SkandaGanesha1/Latch` (clone at `latch-qnx800/latch`) |
| Commit under test | `e956efc` — *fix: the diagnostic write leaves the safety core, and the diagnosis that named the wrong tree* |
| Branch at capture | `feat/metronome-tier0` (created at `e956efc`; `main` points at the same commit) |
| Baseline worktree | `git worktree add --detach /tmp/opencode/latch-baseline e956efc` — a **clean checkout**, immune to any concurrent edit of the main working tree |
| Mutation battery size | **564** at the frozen commit `e956efc` — derived in the baseline worktree with `python3 tools/mutation_check.py --list \| wc -l`. This row is a FROZEN record of that commit; a LIVE document must never copy this number (consistency gate 16) |
| Upstream | `origin/main` = `aa9bd11`, **2 commits ahead** of `3d4e668` (our merge-base): `be10445` (mutation re-anchor) + `aa9bd11` (21 judge-facing `file:line` anchors re-derived). Integration is a required P0/P5 item — see §4. |

## 2. Gate results at this commit

All gates run **inside the clean worktree** at `e956efc`, outputs teed to
`/tmp/opencode/baseline-out/` (01…07). Run order matches the sprint's own
ordering; no gate was skipped.

| # | Gate | Command | Exit | Terminal line of record |
|---|---|---|---|---|
| 1 | host suites | `make -C qnx check` | **0** | `[TAPE PASS] host/tape.html DEFAULT_TAPE is in sync with host/suite_tape.csv (200 rows)` |
| 2 | sanitizers | `make -C qnx check-asan` | **0** | `[ASAN/UBSAN] ALL SANITIZER SUITES PASSED (0 MEMORY / UB VIOLATIONS)` |
| 3 | governor e2e | `make -C qnx governor-e2e-check` | **0** | `[GOVERNOR_E2E] PASS: all 7 governor scenarios verified` |
| 4 | homeostat e2e | `make -C qnx homeostat-e2e-check` | **0** | `[HOMEOSTAT_E2E] PASS: contraction, recovery, contracting-only invariant, default-off, fail-closed parameter validation and the SHIPPED contract's own thresholds verified` |
| 5 | policy | `make -C qnx governor-policy-check` | **0** | `[GOVERNOR_POLICY] PASS: policy classification and ladder transitions` |
| 6 | consistency | `python3 tools/consistency_check.py` | **0** | `[SUCCESS] All architectural consistency checks PASSED with 0 errors.` |
| 7 | anchors | `python3 tools/update_api_index.py --check` | **1** | `[ANCHORS] DRIFT: README.md (18 reference(s) moved)` + `docs/GOVERNOR_JUDGE_READINESS.md (3 reference(s) moved)` |

### What gate 7's failure is (and is not)

It is **not** a regression of this commit. `origin/main`'s `aa9bd11`
re-derived exactly these 21 anchors from the same sources; our commit and
that fix were written in parallel from the same `3d4e668` base.

**It was DISCHARGED on 2026-12-05, by demonstration.** The integration
was run on a scratch branch (`integration/origin-main`, worktree
`/tmp/opencode/latch-integ`) so the shared tree was never at risk:

```
git merge origin/main --no-edit
→ Auto-merging README.md
→ Auto-merging docs/GOVERNOR_JUDGE_READINESS.md
→ Auto-merging tools/mutation_check.py
→ Merge made by the 'ort' strategy.
→ 0 conflicts
```

On the integrated tree, `python3 tools/update_api_index.py --check`
answers:

```
[ANCHORS] IN SYNC: README.md (18 reference(s) verified)
[ANCHORS] IN SYNC: docs/GOVERNOR_JUDGE_READINESS.md (3 reference(s) verified)
[ANCHORS] OK          (exit 0)
```

**A merge, not a rebase.** `AGENTS.md` §2.3 forbids history-altering
commands (`rebase`, `reset --hard`) in this repository; a merge commit
rewrites nothing and keeps both histories readable, which is why the
integration took that shape. The overlap on `README.md`,
`docs/GOVERNOR_JUDGE_READINESS.md` and `tools/mutation_check.py`
resolved cleanly because the two sides touch different regions of those
files — that was **verified by running it**, not assumed.

**The integration also caught a defect in THIS PLAN.** On the integrated
tree, `tools/consistency_check.py` exited **1** with
`verify_no_document_quotes_a_mutation_count()`: this repository's own
new gate rejects a shipped document that writes down the battery's size,
and `docs/plan/00-goose-plan.md` quoted it. The fix was to point at the
deriving command (`python3 tools/mutation_check.py --list`) instead of
copying the number — **the gate was right and the document was wrong.**
The §1 row above is a frozen record of a past measurement, which is why
it is marked as such and why the live documents no longer quote the
number.

### The seven gates on the integrated tree

| Gate | Integrated result |
|---|---|
| `make -C qnx check` | exit 0 |
| `make -C qnx check-asan` | exit 0 |
| `make -C qnx governor-e2e-check` | exit 0 |
| `make -C qnx homeostat-e2e-check` | exit 0 |
| `make -C qnx governor-policy-check` | exit 0 |
| `python3 tools/update_api_index.py --check` | **exit 0** — `[ANCHORS] OK` |
| `python3 tools/consistency_check.py` | exit 1 on the first integrated run (the mutation-count gate, above), green after the documents were corrected |

## 2.1 The integrated baseline — `869419d` (the one Phase 1 measures against)

The commit under test is now the **merge** of this tree and `origin/main`:

```
869419d  Merge remote-tracking branch 'origin/main'
├─ 45a8fe5  docs(plan): the critic's verdict was REJECT, and every finding is dispositioned
├─ 98b423e  feat: the slog2 transcript was never archived, so the live diagnostic channel had no evidence
├─ 55bfa23  docs(plan): the tier-0 plan of record, its baseline, and the research that binds it
├─ e956efc  fix: the diagnostic write leaves the safety core, and the diagnosis that named the wrong tree
└─ aa9bd11  fix: the judge-facing anchors have been stale since the review's own HEAD
   (on origin/main)
```

**The merge took 0 conflicts** (`Auto-merging README.md`,
`GOVERNOR_JUDGE_READINESS.md`, `tools/mutation_check.py` → `Merge made by
the 'ort' strategy`), and it is a **merge rather than a rebase** because
`AGENTS.md` §2.3 forbids history-altering commands in this repository.

| # | Gate | Command | Exit |
|---|---|---|---|
| 1 | host suites | `make -C qnx check` | **0** |
| 2 | sanitizers | `make -C qnx check-asan` | **0** |
| 3 | governor e2e | `make -C qnx governor-e2e-check` | **0** |
| 4 | homeostat e2e | `make -C qnx homeostat-e2e-check` | **0** |
| 5 | policy | `make -C qnx governor-policy-check` | **0** |
| 6 | consistency | `python3 tools/consistency_check.py` | **0** |
| 7 | anchors | `python3 tools/update_api_index.py --check` | **0** — `[ANCHORS] OK` |

**All seven are green.** The baseline worktree
(`/tmp/opencode/latch-baseline`) was moved to this commit, so the
default-profile tape diff in P1's gate compares against THIS tree.

**What is still NOT run at this baseline** (unchanged): the full mutation
battery (P5, under the lockfile), and the on-target QEMU captures (P5).

### What was NOT run at this baseline

- **The full mutation battery** — its size is derived (§1), never copied into
  a live claim. Deferred to P5 by design: it takes
  ~7.5 h empirically (the anchor run 10:16→17:45 was a 524-mutation run,
  ~51 s each;
  the sprint plan's "~17 min" is wrong), and it asserts the real tree is
  byte-identical start-to-finish, so no tree edits may happen during a run.
  It runs LAST and ALONE (AGENTS.md 4t).
- **On-target QEMU captures.** The baseline is host-side truth; on-target
  evidence refresh belongs to P5 and must be re-captured after the code
  phases, not before.

## 3. Environment of record

- QNX SDP 8.0 + Hypervisor 8.0.5, tools via `source ~/qnx800/qnxsdp-env.sh`
  (`mkifs`, `dumpifs`, `qcc`, `secpolcompile`, `slog2info`).
- QEMU **AArch64 TCG only**. No APS/PPS/Qnet/Screen/qvm vdevs/HAM. Every
  timing number in this tree is a TCG observation and is labelled so.
  **Networking:** the submission target's aarch64 path has none. The
  shipped `qnx/run_qemu.sh` retains a `hostfwd=tcp::22` SLIRP forward in
  its **x86_64 development branch only** (`:224`, inside
  `if [[ "$ARCH" == "x86_64" ]]`); x86_64 is not a submission target and
  no x86_64 QNX BSP is installed on this machine (AGENTS.md §4).
- Host-side extras present: `traceprinter`, `qchecksec` at
  `~/qnx800/host/linux/x86_64/usr/bin/`; `tracelogger` +
  `traceprinter` at `~/qnx800/target/qnx/aarch64le/usr/sbin/`.

## 4. Known integration items carried forward

1. **The `origin/main` integration is DONE and was demonstrated**
   (§2, "What gate 7's failure is"). It took the shape of a **merge** on
   a scratch branch, not a rebase: `AGENTS.md` §2.3 forbids
   history-altering commands in this repository, and a merge rewrites
   nothing. The result is **0 conflicts** and the anchor gate is green
   on the integrated tree.
2. **Concurrent sessions.** Up to three `opencode` sessions have sat at
   `latch-qnx800`. Every git operation in this plan is preceded by a
   quiescence poll (`find . -newermt …` over the tree excluding `.git/`
   and build dirs); a dirty tree from another session is a hard stop, not
   something to work around. **Polling is a snapshot, not a lock** — for
   the one operation that genuinely needs exclusivity (the full mutation
   battery, which asserts the tree is byte-identical start-to-finish),
   P5 uses a **lockfile** plus the battery's own assertion, and the
   mechanism is written down in the plan rather than left to chance.
3. **`odd/`** is an untracked scratch directory and is excluded from every
   commit in this plan.
4. **The guest `Image` is not pinned anywhere in the tree** (defect 4.7
   is fully open — see `00-goose-research-notes.md` entry 12). Any
   reproducibility claim is blocked until P2 creates the pin.

## 5. Rollback

The baseline is a commit (`e956efc`) plus a worktree. Returning to it
**does not need a history-rewriting command**, and this repository does
not use one (`AGENTS.md` §2.3 forbids `reset --hard` / `rebase` /
`checkout --`):

```
# the baseline survives as a TAG, so returning to it is a checkout, not a reset
git -C latch-qnx800/latch tag p0-baseline-20261204 e956efc
git -C latch-qnx800/latch checkout p0-baseline-20261204     # read-only inspection

# retire the scratch worktrees once P0 is signed off
git -C latch-qnx800/latch worktree remove /tmp/opencode/latch-baseline
git -C latch-qnx800/latch worktree remove /tmp/opencode/latch-integ
```

`git worktree remove` refuses to delete a worktree with modifications —
which is the behaviour we want: a worktree with another session's work
in it is not removable by accident.
