# tracelogger Integration Plan (QNX Kernel-Event Tracing)

**Scope:** engineering plan for the LATCH prototype; not a safety case or
target qualification report.

## 1. Objective

Add QNX kernel-event tracing (`tracelogger`) to LATCH as an opt-in,
judge-facing observability artifact:
- dedicated IFS variant (`latch_qemu_trace.build`) derived from the
  governor IFS;
- Makefile targets `secpol-trace`, `ifs-qemu-trace`,
  `verify-tracelogger-qemu`;
- QEMU capture of the bounded scripted governor scenario (235 proposals;
  default 180 s trace window, QEMU/TCG);
- host-side `.kev` parse with `traceprinter` (x86_64 host binary);
- archived evidence under `docs/evidence/`;
- **zero regression** to existing gates (prompt v15, GitHub HEAD `2c36bc7`).

## 2. Constraints & Non-Goals

| Constraint | Rationale |
|---|---|
| Default governor IFS **byte-identical** | Zero-regression witness for judge |
| Default-off / opt-in only | No implicit cost on the mainline flow |
| Fail-closed: trace start failure = FAIL | Observability must not silently disappear |
| All timings labeled **QEMU/TCG** | not crash-survivable FDR; no WCET; no certification claims |
| New docs registered in judge-command `DOCUMENTS` | `verify_judge_commands.py:67` |
| `claim-lint` clean | `tools/claim_lint.tsv` (11 rows) |
| Evidence bound to HEAD `2c36bc7` | Reproducible archive |

**Non-goals:** `TraceEvent()` emission in `latchd.c` (deferred — kernel
events only for this integration); no WCET analysis; no production
certification claims.

## 3. Stop-and-Ask Conditions (must resolve before proceeding)

- Instrumented kernel missing from SDP aarch64 → **verified present**
  (`procnto-smp-instr -v` used in all 7 buildfiles).
- Host `.kev` parser unavailable → **verified present** (`traceprinter`
  v1.02 at `$QNX_HOST/usr/bin/traceprinter`, i.e.
  `~/qnx800/host/linux/x86_64/usr/bin/traceprinter`, 182,216 B — the
  runnable Linux host binary; the `target/qnx/x86_64/...` copy is a QNX
  binary and does not run on Linux).
- IFS growth > 2 MB → **measured ≈661 KB** (well under limit).
- Any existing gate red → **baseline clean** (0 errors, 0 skips).
- Research questions unresolvable from official docs → Q5 (QEMU/TCG
  semantics) handled as runtime assumption.

## 4. Platform Facts (measured, load-bearing)

| Fact | Source |
|---|---|
| `PROCMGR_AID_TRACE = 32u`, ability `"trace"` | SDP 8.0 `sys/procmgr.h` (lines 138, 237) |
| `ABLE_ALLOW_ROOT` does NOT bypass explicit type grant | Secpol enforcement model |
| `tracelogger` aarch64le = 25,936 B, NEEDED `libtracelog.so.1` | `readelf -d` on SDP 8.0 target |
| `traceprinter` aarch64le (target, in IFS) = 191,544 B; Linux host = 182,216 B at `$QNX_HOST/usr/bin/traceprinter` (the `target/qnx/x86_64` copy, 177,832 B, is a QNX binary that does not run on Linux) | `readelf -d` / `du -b` / `file` |
| `toybox` aarch64le = 444,312 B, applets: `base64`, `ls`, `wc`, `dd`, `od`, `cat`, `sleep`, `head`, `tail`, `stat`, `xxd`, `grep`, `sed`, `tar`, `find`, … | `strings` + usage list |
| `tracelogger -s N` time-based leading mode (default 0 unlimited) | `/tmp/tracelogger.txt` (official doc) |
| `traceprinter [-nv] [-f file] [-o out_file] [-p fmt]`, exits 255 on missing input | `/tmp/tracelogger.txt` |

## 5. Design

### 5.1 Security Policy (`qnx/latch_trace.secpol`)

Derived from `qnx/latch.secpol` + least-privilege `tracelogger_t`:
```secpol
type tracelogger_t;
allow tracelogger_t self:ability { nonroot pathspace public_channel trace };
allow_attach tracelogger_t /dev/shmem/tracebuffer*;
```
Never edit shared `latch.secpol`. Validated by `secpol-trace` target →
`build/secpol-trace.bin` (secpolcompile).

### 5.2 Buildfile (`qnx/latch_qemu_trace.build`)

Derived from `latch_qemu_governor.build`:
- Adds `tracelogger` (usr/sbin), `libtracelog.so.1`, `traceprinter`
  (usr/bin), `toybox` (usr/bin) + its NEEDED libs
  (`libfsnotify.so.1`, `libz.so.2`, `libm.so.3`).
- Keeps secpol markers single and `waitfor /dev/latch/actuator 4`
  ordering.
- Startup script launches tracelogger **before** `latchd`:
  ```bash
  on -T tracelogger_t tracelogger -s @TRACE_SECONDS@ -f /dev/shmem/latch_trace.kev &
  waitfor /dev/shmem/latch_trace.kev 4
  display_msg "TRACE_START_WAIT_DONE"
  ```
  The startup script does not support subshells or `&&`/`||` chains (both
  were measured to fail there), so the launch is a bare backgrounded `on`
  and the probe prints its marker unconditionally.  Fail-closed is carried
  by the payload assertions instead: a tracelogger that never creates the
  file fails the target size probe and the base64 transfer assertions.
- `@TRACE_SECONDS@` placeholder substituted by `sed` recipe (mkifs does
  not substitute env vars in `[+script]` blocks).

### 5.3 Governor Scenario

The same bounded scripted governor scenario the GOVERNOR profile runs
(235 proposals). The default trace window is 180 s (`TRACE_SECONDS`),
which covers the scenario with margin: the governor verifier's measured
40 s + 15 s post-shell deadlines bound scenario completion, and the
operator shell comes up seconds after tracelogger starts. Time-based
`-s N` leading mode chosen; `-n N`/`-F` are size knobs — **measured on
the first QEMU boots** (a 300 s trace produced a `.kev` of at least
16.7 MB; a 180 s trace produced exactly 78,890,123 bytes), and the
window rather than the event classes was tuned, so the trace keeps
every event class.

### 5.4 Transfer Path

`toybox base64` the `.kev` over serial → host decode + host
`traceprinter` parse. Minimal IFS has no `sleep`/`cat`/`ls`/`dd`;
mitigated by shipping `toybox` (all applets confirmed present). The
transfer window is derived from the target-reported `.kev` size at a
conservative 40 KB/s (+30 s), clamped to [120 s, 3600 s] — the clamp
bounds a stalled transfer only, because `run()` returns the moment the
sentinel arrives. MEASURED DEFECT: an earlier 900 s cap cut a ~105.2 MB
base64 stream (78,890,123-byte `.kev`) after 62.5 MB, and the reader's
per-poll whole-buffer squash was O(n²) on that payload; both were fixed
(run 3, 2026-12-03, recorded in AGENTS §4y).

### 5.5 Verifier Assertions (`tools/verify_tracelogger_qemu.py`)

Cloned from `verify_slog2_qemu.py` grammar. Assertions:
1. Operator shell came up (sentinel with its exit-code digit).
2. `TRACE_START_WAIT_DONE` observed (the startup script's start probe).
3. Trace duration elapsed (`-s N` + 30 s margin).
4. `toybox wc -c /dev/shmem/latch_trace.kev` → rc 0, non-zero byte count
   (this target-reported size derives the transfer window).
5. `toybox base64 /dev/shmem/latch_trace.kev; echo TAG_$?` → rc 0,
   non-empty payload.
6. Host `traceprinter -f <decoded.kev>` exit 0.
7. Output contains `name:proc/boot/latchd`.
8. Output contains THREAD events carrying latchd's pid (pid resolved
   from the `PROCESS :PROCCREATE_NAME` block; the measured line shape is
   `THREAD :THREADY pid:<pid> tid:<tid>` — there is no `THREAD pid:`
   adjacency in traceprinter 1.02 output).
9. Non-empty `-- KERNEL EVENTS --` section.
Empty/unparsable trace → FAIL.

## 6. Makefile Targets (`qnx/Makefile`)

| Target | Pattern | Dependencies |
|---|---|---|
| `secpol-trace` | `:996` | `latch_trace.secpol` → `$(SECPOLC) -o $(BUILD_DIR)/secpol-trace.bin` |
| `ifs-qemu-trace` | `:1137` | `aarch64 secpol-trace guest-governor-initrd check-guest-image check-governor-initrd`; sed-substituted build copy for `TRACE_SECONDS` |
| `verify-tracelogger-qemu` | `:1440` | `ifs-qemu-trace`; env vars `LATCH_TRACE_IFS`/`LATCH_TRACE_TRANSCRIPT` |
| `.PHONY` entry | line 108 | add three targets |

`ifs-qemu-*` SDP prefix exemption (ci_exemptions:56) auto-covers
`ifs-qemu-trace`. `verify-tracelogger-qemu` needs its own SDP row
(template: `verify-slog2-qemu` row line 55).

## 7. CI Wiring

- `tools/ci_exemptions.tsv` row:
  `verify-tracelogger-qemu<TAB>SDP<TAB>requires QNX SDP + QEMU + traceprinter`
- `.github/workflows/on-target.yml`:
  - Build line: `make -C qnx ifs-qemu-trace GUEST_IMAGE="${GUEST_IMAGE}"`
  - Verify line: `make -C qnx verify-tracelogger-qemu`
- No on-target exemption row needed (transitive reach via `ifs-qemu-trace`).

## 8. Documentation Updates

- README opt-in paragraph (§3 area).
- `SUBMISSION_HANDOFF` section.
- `CHANGELOG` `[Unreleased] → ### Added`.
- Register plan doc in `tools/verify_judge_commands.py:67 DOCUMENTS`.
- README §2 file tree (```text fence, add next to
  `architecture/QNX_SCHEDULING_AND_STACK_USAGE.md` at line 432).
- AGENTS.md §4 new subsection.
- **Never write `make secpol-trace` in any shipped .md** — prose "the
  `secpol-trace` target" is safe.

## 9. Evidence Capture

New `capture_evidence.py` scenario `trace` (registered as
`make -C qnx evidence-trace`, NOT part of `--all` since it boots QEMU)
writing `docs/evidence/governor/trace/trace-qemu-verify.txt` +
`trace-qemu-console.txt` fail-closed (archive untouched unless the run
passes; the archived console elides the base64 payload with a marker
carrying the counts and the decoded `.kev`'s SHA-256), then `index` +
`evidence_bundle.py build`; final `evidence_bundle.py verify` PASS
re-run after human commits.

## 10. Verification Sweep (Step 4)

```bash
make -C qnx check
python3 tools/consistency_check.py
make -C qnx verify-qemu
make -C qnx verify-slog2-qemu
make -C qnx verify-governor-qemu
make -C qnx evidence-check
make -C qnx verify-evidence-bundle
python3 tools/verify_judge_commands.py
python3 tools/mutation_check.py
python3 tools/run_ci_locally.py
```
Governor IFS sha256 before/after as byte-identity witness.

## 11. Research Citations

- Q1: all 7 buildfiles use `procnto-smp-instr -v` (instrumented kernel present).
- Q2: `tracelogger` CLI options (`-s`, `-n`, `-F`, `-f`, `-b`, `-k`).
- Q3: host `traceprinter` runs (v1.02).
- Q4: `TraceEvent` in libc, `PROCMGR_AID_TRACE` (deferred).
- Q5: docs silent on QEMU/TCG → runtime assumption.
- Q6: sizes ≈661 KB < 2 MB stop-limit.

---

**Status:** Implementation authorized. Next: write plan doc, then
`qnx/latch_qemu_trace.build` and `qnx/latch_trace.secpol`.