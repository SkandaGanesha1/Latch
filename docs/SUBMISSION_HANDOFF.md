# Submission handoff

The local submission draft is `docs/DEVPOST_SUBMISSION.md` and the canonical
storyboard is `docs/DEMO_VIDEO_SCRIPT.md`. The requirement-by-requirement
checklist against the Devpost rules is **`docs/HACKATHON_COMPLIANCE.md`**: it
quotes each rule, names where this repository satisfies it, and separates
what is already met from what only the entrant can do. Review current official
[Devpost rules](https://qnx.devpost.com/rules) before submission: the rules
ask for a publicly visible YouTube video and a codelab URL in the designated
form field for the tutorial bonus. The rules do not require making a second
project entry merely to provide that URL.

Before recording, re-run `make -C qnx evidence-governor-latency GUEST_IMAGE=/abs/path/to/Image`
on an uncontended host so `docs/evidence/governor/LATENCY.md` clears the
`verify_latency_bucket_invariant()` gate (`900 Hz ±5%` achieved rate), then
rerun `python3 tools/run_ci_locally.py`. Capture real output and label host
simulation, the offline console simulator, QEMU TCG, mock I²C, and the medical
simulation explicitly.
Do not claim physical actuation, authenticated manifest signatures, a WCET,
certification, or durable event storage. The event hash chain is made after
export, and producer epochs are not authentication credentials.

Human actions still needed: execute and sign `docs/MANUAL_ACCEPTANCE.md`,
record and publish the video, publish the codelab and paste its URL into the
designated form field, enter and review the Devpost form, and check
repository visibility and license metadata. A physical Pi, actuator and
real-board measurements require separate equipment and a separately recorded
test. No submission, publishing or physical test has been performed by this
handoff.

---

## Opt-in Kernel-Event Tracing (tracelogger) — Judge-Facing Artifact

**Added at HEAD 2c36bc7 as an opt-in observability artifact:**

- **IFS variant**: `qnx/latch_qemu_trace.build` (derives from governor buildfile)
- **Security policy**: `qnx/latch_trace.secpol` (= latch.secpol + `tracelogger_t` with `trace` ability)
- **Makefile targets**: `secpol-trace`, `ifs-qemu-trace`, `verify-tracelogger-qemu`
- **Scenario**: bounded scripted governor run (235 proposals; default 180 s
  trace window, QEMU/TCG — the governor verifier's measured 40 s + 15 s
  post-shell deadlines bound the scenario)
- **Transfer**: `toybox base64` the `.kev` over serial, with the transfer
  window derived from the target-reported file size → host `traceprinter`
  parse
- **Verifier assertions**:
  1. `TRACE_START_WAIT_DONE` (the startup script's start probe)
  2. Trace duration elapsed (`-s N` + 30 s margin)
  3. Target-reported non-empty `.kev` (`toybox wc -c`, rc 0) — this also
     derives the transfer window
  4. `toybox base64` payload non-empty + rc 0
  5. Host `traceprinter -f` exit 0
  6. Output contains `name:proc/boot/latchd`
  7. Output contains THREAD events carrying latchd's pid (pid resolved
     from the `PROCCREATE_NAME` block)
  8. Non-empty `-- KERNEL EVENTS --` section
- **CI exemption**: `verify-tracelogger-qemu` registered as SDP class in `tools/ci_exemptions.tsv`
- **On-target wiring**: `on-target.yml` builds `ifs-qemu-trace` and runs `verify-tracelogger-qemu`
- **Documentation**: registered in `tools/verify_judge_commands.py:67 DOCUMENTS`,
  README §2 file tree, README §3.2 opt-in paragraph, CHANGELOG `[Unreleased]`
- **Evidence**: captured via new `capture_evidence.py` scenario → `evidence_bundle.py build`
- **Zero regression**: default governor IFS byte-identical (sha256 witness)
- **Claim-lint**: clean (no WCET/certification/FDR claims; all timings labeled QEMU/TCG)

**To capture trace evidence for the submission:**
```bash
source ~/qnx800/qnxsdp-env.sh
make -C qnx evidence-governor   # (host-sim only, ~20s)
make -C qnx evidence-governor-qemu GUEST_IMAGE=/abs/path/to/Image  # includes trace
```
The trace capture is part of the governor evidence family and does not require a separate `make` target.
