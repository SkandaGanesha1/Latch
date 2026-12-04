# P0 baseline — 2026-12-04

This is the **frozen starting state** for the METRONOME tier-0 plan
(`00-goose-plan.md`). Everything the plan later claims is measured against
this record. Nothing here is a prediction; every line was executed.

## 1. The tree under test

| Item | Value |
|---|---|
| Repository | `github.com/SkandaGanesha1/Latch` (clone at `latch-qnx800/latch`) |
| Commit under test | `e956efc` — *fix: the diagnostic write leaves the safety core, and the diagnosis that named the wrong tree* |
| Branch at capture | `feat/metronome-tier0` (created at `e956efc`; `main` points at the same commit) |
| Baseline worktree | `git worktree add --detach /tmp/opencode/latch-baseline e956efc` — a **clean checkout**, immune to any concurrent edit of the main working tree |
| Mutation battery size | **564** mutations (`python3 tools/mutation_check.py --list | wc -l`) |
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
that fix were written in parallel from the same `3d4e668` base. The fix is
the pending rebase of `main` onto `origin/main`, after which gate 7 must be
re-run green. It is recorded here as a **known-red gate with a named fix**,
never as passing.

### What was NOT run at this baseline

- **The full 564-mutation battery.** Deferred to P5 by design: it takes
  ~7.5 h empirically (anchor run 10:16→17:45 for 524 mutations, ~51 s each;
  the sprint plan's "~17 min" is wrong), and it asserts the real tree is
  byte-identical start-to-finish, so no tree edits may happen during a run.
  It runs LAST and ALONE (AGENTS.md 4t).
- **On-target QEMU captures.** The baseline is host-side truth; on-target
  evidence refresh belongs to P5 and must be re-captured after the code
  phases, not before.

## 3. Environment of record

- QNX SDP 8.0 + Hypervisor 8.0.5, tools via `source ~/qnx800/qnxsdp-env.sh`
  (`mkifs`, `dumpifs`, `qcc`, `secpolcompile`, `slog2info`).
- QEMU **AArch64 TCG only**. No APS/PPS/Qnet/Screen/qvm vdevs/HAM, no
  networking. Every timing number in this tree is a TCG observation and is
  labelled so.
- Host-side extras present: `traceprinter`, `qchecksec` at
  `~/qnx800/host/linux/x86_64/usr/bin/`; `tracelogger` +
  `traceprinter` at `~/qnx800/target/qnx/aarch64le/usr/sbin/`.

## 4. Known integration items carried forward

1. **Rebase `main` onto `origin/main`** (2 complementary CI fixes:
   mutation re-anchor + judge anchors). Overlap on `README.md`,
   `docs/GOVERNOR_JUDGE_READINESS.md`, `tools/mutation_check.py`;
   our re-derived anchor rows were verified byte-identical to theirs, so
   the conflict is expected-clean. Blocked while another session holds
   uncommitted files in the working tree; required by P5 at the latest,
   needed before the anchor gate can go green.
2. **Concurrent sessions.** Up to three `opencode` sessions have sat at
   `latch-qnx800`. Every git operation in this plan is preceded by a
   quiescence poll (`find . -newermt …` over the tree excluding `.git/`
   and build dirs); a dirty tree from another session is a hard stop, not
   something to work around.
3. **`odd/`** is an untracked scratch directory and is excluded from every
   commit in this plan.

## 5. Rollback

The baseline is a commit (`e956efc`) plus a worktree. Returning to it is:

```
git -C latch-qnx800/latch checkout main && git reset --hard e956efc   # last resort, never before escalation
git worktree remove --force /tmp/opencode/latch-baseline              # when P0 is signed off
```
