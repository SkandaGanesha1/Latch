# LATCH — Agent Notes

This repository is **LATCH** (Last Authority for Trusted Control Handoff): a
mixed-criticality runtime-assurance component for physical AI, built on
**QNX SDP 8.0** + **QNX Hypervisor 8.0**. If you are an AI agent working in
this tree, read this file, then read `docs/LATCH-implementation.md` (the
architecture) and `docs/envelope.md` (the safety envelope).

The project is **one** product with **one** story: *the guest may propose a
32-byte motion frame; only a pinned, ability-locked QNX process may write the
actuator, and it fails closed if the guest hangs, lies, or dies.* Do not add a
second architecture, a second guest policy, a second plant skin, or a second
framework. Scope discipline is the deliverable here, not just a nice-to-have.

---

## 1. Layout

```text
latch/
  qnx/        QNX SDP 8.0 sources, mkifs buildfiles, qvm guest configs, secpol
  guest/      the in-guest policy (freestanding C) + the workstation generator
  host/       the offline evidence-tape viewer and the committed tape
  tools/      cross-file invariant checker + the QEMU on-target harness
  docs/       architecture, envelope spec, research log, video script
  codelab/    the 45-minute hands-on tutorial
```

**The single guest policy** is `guest/latch_guest_init.c` — a freestanding
static AArch64 binary (`-nostdlib -ffreestanding -static`) packed as
`guest/linux-guest.initrd`. The **policy itself** has no libc, no shell and
no Python inside the guest. `guest/liar.py` is the *workstation* generator
used by `make check` through a POSIX pipe; it emits the same suite but never
enters the hypervisor guest. Keep exactly one of these paths alive at a
time.

**One exception, and it is deliberate.** The experimental in-guest
inference profile (`guest/latch_infer.cpp`) adds a second binary to the
guest: a statically linked AArch64 C++ program that links a libc and
llama.cpp, and runs the language model that proposes the motion. It is
**not** the policy and it does not become one:

- the policy stays PID 1, stays freestanding, and stays the **only**
  writer on the black channel (`/dev/hvc0`);
- the inference program writes to a **pipe**, and the policy relays;
- the inference program holds no actuator ability and cannot reach the
  QNX side at all — it is inside the untrusted guest;
- the safety envelope is **not** duplicated in the guest. The guest-side
  check is STRUCTURE only; the keep-out, the slew limit and the rate
  limit live in the signed manifest and are enforced only by the trusted
  QNX supervisor.

So "no libc inside the guest" is true of the POLICY and false of the
guest as a whole, for one experimental profile. Do not restate the old
claim, and do not let the inference program's presence turn the policy
into a library-using process.

---

## 2. Universal rules

These hold for every task, in this repository.

1. **Prove claims with command output before acting.** Do not assert platform
   behaviour, dependency state, or build results as fact without having run
   the command that shows it. This includes the facts written in this file:
   a doc is a strong prior, not evidence. When a statement here is
   load-bearing for what you are about to do, spend the one command to confirm
   it, and correct this file when it turns out to be wrong. "100%", "verified"
   and "certain" are specific claims, not tones — say them only after running
   the exact check that proves that claim against the authoritative artifact
   (the freshly built IFS, the current file on disk), never against a proxy
   such as an earlier build.

2. **Treat statements as claims, not evidence — including official ones, and
   including your own.** A ticket comment, a handoff note, an upstream doc, a
   previous session's notes are all strong priors and all equally capable of
   being stale. Either verify a claim or attribute it — "per the release note,
   X" is honest, bare "X" is not. Where two sources disagree, resolve the
   disagreement rather than picking the reading that lets you continue. Name
   the limits of the test in the same breath as the result.

3. **Never commit to a repository a human reviews, and never push.** Git is a
   tool you need: run it freely for inspection (`git status`, `log`, `diff`,
   `show`). What you never do: `git push`; commit; or run history-altering or
   destructive commands (`reset --hard`, `checkout --`, `rebase`, `clean`)
   that could discard work. Prepare the change and hand off — the human
   commits, branches, and pushes.

4. **Every safety parameter is signed data, not code.** The manifest
   (`qnx/latch.manifest` plus its `.sha256` sidecar) is the single source of
   truth for the plant geometry, the envelope, the timing, the paths and the
   actuator calibration. If you change a manifest, you must regenerate the
   sidecar and update the same digest in `README.md` and
   `docs/LATCH-implementation.md`. `tools/consistency_check.py` is the gate
   that proves you did.

5. **Fail closed.** The loader rejects unknown keys, missing required keys,
   a missing or mismatched sidecar, and out-of-range values. A new code path
   that silently falls back to a compiled-in default is a defect, not a
   convenience.

6. **Record confirmed facts back into this file** the moment they are proven,
   so the next session starts ahead of this one. A QNX platform fact that
   cost you an hour belongs in §4 below.

---

## 3. Build and verification

```bash
source ~/qnx800/qnxsdp-env.sh      # QNX SDP 8.0 environment

cd qnx
make check                         # host-sim: self-tests + 200-tick fault suite
make demo-syringe                  # the second plant, zero recompiles
make guest-initrd                  # build the freestanding AArch64 /init
                                  # (into qnx/build/; the SHIPPED initramfs
                                  #  is refreshed by `make guest-initrd-ship`)
make ifs-qemu-aarch64 GUEST_IMAGE=/abs/path/to/linux-6.12/arch/arm64/boot/Image
./run_qemu.sh --arch aarch64 --kernel build/nto-aarch64-le/latch_qemu.ifs
```

`python3 tools/consistency_check.py` asserts the cross-file invariants
(manifest ↔ sidecar ↔ README ↔ docs, buildfile payloads against the
**installed** SDP sysroot, the static vCPU pin form, the guest burst fitting
the ring, and the secpol grammar). It is the cheapest way to catch drift.

**And there is a gate on THAT gate.** A gate that cannot fail is a gate
that proves nothing, so `tools/mutation_check.py` mutates every property
the consistency checker checks — each mutation written against a
**real measured defect** — and requires the checker to fail on every
one. The battery's **size is derived, not written down here**: run
`python3 tools/mutation_check.py --list` to see the current list, and
`make -C qnx mutation-check` to run it (no QNX licence, no QEMU).

It runs against a scratch **copy** of the repository, so the tree it checks
is never written to, and it proves that at the end by comparing digests. A
mutation whose anchor no longer exists is a **SKIP**, and a skip is a
**failure** of the battery, not a warning: that is exactly how the previous
battery decayed after the transport changed from a PTY pair to the polled
verdict file, until nine of its twelve mutations were stale and it still
printed "PASSED" for the three that were left. Run this whenever a
consistency gate is added or changed.

**Run the whole CI job locally before you push:**

```bash
python3 tools/run_ci_locally.py     # every `run:` step of .github/workflows/ci.yml
```

This executes each workflow step locally with the same shell and working
directory GitHub Actions uses. It exists because this job had **three
independent faults** that each hid the next, and the job had been red for its
entire history (18/18 runs): a gcc-13-only `-Werror=stringop-overflow`, a
case-sensitive path prefix in the anchor checker, and a double-escaped regex
in the harness step. A failing step is found locally in seconds instead of
after a push and a CI cycle. Use `--only <substring>` to run one step and
`--keep-going` to see every failure at once.

**And a failing CI step must keep its OWN TRANSCRIPT.** The evidence
captures already follow that rule (§4d); it applies to the job as well, and
it matters more here, because **the job's raw log is NOT public**: GitHub's
API demands admin rights for a job's logs — `GET
/repos/<owner>/<repo>/actions/jobs/<id>/logs` returns **403** for a
non-admin **even on a public repository**. What *is* public on a public
repository is the **annotations** on the job page, the **step summary**, and
the **artifacts** (`GET /repos/<owner>/<repo>/actions/artifacts` answers
**200** unauthenticated). So every `run:` step is wrapped in
`tools/ci_step.sh`, which

- runs the step with `bash --noprofile --norc -e -x`, so the transcript
  shows **every command** and the failing one is the last line before the
  error;
- tees the transcript into `$RUNNER_TEMP/latch-ci-logs/`, which the job
  uploads as the public `latch-ci-logs` artifact (`if: always()`, so it is
  published for a red job too);
- on failure, copies the transcript into `$GITHUB_STEP_SUMMARY` and raises
  its last lines as `::error::` annotations.

So a red CI job carries its own diagnosis whether or not you can read the
raw job log — and `tools/run_ci_locally.py` exercises the same wrapper, so
the wrapper cannot rot unnoticed.

`tools/verify_qemu_aarch64.py` boots the built IFS under QEMU and asserts the
on-target signature. It is the only thing that proves the on-target numbers.

**The evidence archive** lives in `docs/evidence/` and is generated by
`tools/capture_evidence.py`:

```bash
make -C qnx evidence            # everything except the QEMU boot (~20 s)
make -C qnx evidence-on-target  # a fresh QEMU AArch64 `virt` capture (~5 min)
make -C qnx evidence-check      # the anti-rot gate
```

Rules for the archive:

- **Never hand-edit a file under `docs/evidence/`.** The tool writes every
  one of them. If a number is wrong, fix the code and regenerate.
  **`docs/evidence/README.md` and `derived/RUN-OUTPUT-MANIFEST.md` are
  GENERATED too** — by `tools/capture_evidence.py index` — so a hand-edit
  to them is silently replaced by the next `make -C qnx evidence-index`,
  and the commit that carried it is wrong in a way nobody can see. Put the
  change in the **generator**, and regenerate. The consistency checker
  now proves this: it regenerates the index into a scratch copy of the
  archive and **DIFFs** it against the committed files, and a byte
  difference fails the gate.
- **Every file in the archive has to be named in the index's file tree.**
  `governor/governor-qemu-verify.txt` and `governor-qemu-console.txt`
  used to be **orphans** — they had no generator anywhere in the tree,
  and the November capture was still quoted in 2026-11-26, long after the
  code had moved. An orphan in the evidence archive is a silent lie,
  because nothing notices it rotting. The checker now walks the archive
  and fails if any file is missing from the index's tree.
- **The archive is the target proof.** A judge without a QNX SDP licence
  cannot rebuild the IFS, so the raw console logs are what the claims rest
  on. `docs/evidence/README.md` is the index, and it also lists what is
  **not** proven — keep that section honest.
- **`make -C qnx evidence-check` must pass.** It re-runs the host-sim
  capture and compares the signature against the archived one. A mismatch
  means the code has drifted from the committed evidence, and CI must fail.
- **A GENERATED ARTEFACT THAT CANNOT BE RE-RUN MUST CARRY ITS OWN INPUT.**
  The fuzz / sanitizer campaign is 300 parser invocations and 25
  instrumented suites plus a second, uninstrumented pipeline run — too
  expensive for a gate the mutation battery runs several hundred times. So
  the campaign is archived in TWO files: the **log**
  (`docs/evidence/derived/fuzz-campaign-<YYYYMMDD>.log`) holds the raw
  output of both campaigns, and the **summary**
  (`docs/evidence/derived/fuzz-summary-<YYYYMMDD>.txt`) is a **pure
  function of that log**, re-derivable in milliseconds and DIFFable. This
  is the same arrangement `governor/LATENCY.md` already uses (§4d), and the
  consistency checker enforces it: it re-derives the summary from the
  archived log and compares it **byte for byte**, and it checks the log's
  suite list against the list derived from `qnx/Makefile`'s `check-asan`
  recipe. **The summary reports accepts and rejects SEPARATELY** — a byte
  corruption can leave a manifest admissible, and the harness does not
  require every mutant to be rejected; what it requires is that every
  mutant of a class that **had** to be rejected **was** rejected. So the
  summary states `0 must-reject violation(s)` and never an "N/N fail-closed"
  split.
  **Refreshing it is an ACT, not a check** — it rewrites the committed
  record, so it is RECORD-exempted in `tools/ci_exemptions.tsv` and is not
  run by CI. The maintainer runs `make -C qnx fuzz-summary-capture`, then
  rebuilds the archive (`python3 tools/capture_evidence.py index` and
  `python3 tools/evidence_bundle.py build`, twice, to a fixed point). CI
  **verifies** the record; it does not rewrite it.

- **The MUTATION BATTERY's result is archived the same way.** The battery
  is the gate ON the gate, and until now its result lived only on stdout:
  nothing in the repository recorded that it had ever been run, and a
  reader asking "does it pass?" had to run it — which copies the whole
  tree and re-runs the whole checker once per mutation. So its result is
  archived in TWO files: the **log**
  (`docs/evidence/derived/mutation-campaign-<YYYYMMDD>.log`) holds the
  battery's verbatim stdout, and the **summary**
  (`docs/evidence/derived/mutation-summary-<YYYYMMDD>.txt`) is a **pure
  function of that log**, re-derivable in milliseconds and DIFFable. The
  consistency checker enforces it the same way it enforces the fuzz
  record: it re-derives the summary from the archived log and compares it
  **byte for byte**, and it requires the battery's own verdict markers to
  be in the log.
  **The summary does NOT state the battery's size.** The set of mutations
  is a fact about the code, so a copied number is a stale sentence rather
  than a failing build; the summary states what ONE run found and points
  at `python3 tools/mutation_check.py --list` for the current set, and
  names the battery's own source **by digest** so a reader can tell which
  battery produced the record. That is also why there is no currency gate
  on the record: the battery's baseline IS the consistency checker, so a
  gate that demanded the archived run's set match the current one would
  make the record impossible to refresh.
  **Refreshing it is an ACT, not a check** — it rewrites the committed
  record and it runs the battery itself, so it is RECORD-exempted in
  `tools/ci_exemptions.tsv` and is not run by CI. The maintainer runs
  `make -C qnx mutation-summary-capture`, then rebuilds the archive
  (`python3 tools/capture_evidence.py index` and
  `python3 tools/evidence_bundle.py build`, twice, to a fixed point). CI
  **verifies** the record; it does not rewrite it.

---

## 4. QNX 8.0 platform facts (proven on this tree)

These cost real time to establish. They are the ones that are easy to get
wrong.

- On this workstation on 2026-11-25, `qcc -V` timed out after 15 seconds
  in the restricted execution sandbox but succeeded outside it after sourcing
  `~/qnx800/qnxsdp-env.sh`. The normal and development-only GOVERNOR QEMU
  images then built with `qcc`; `tools/verify_governor_qemu.py` passed against
  the fresh normal image. This observation does not identify which sandbox
  restriction causes the hang and does not prove writer-session behavior.

- **QNX Hypervisor 8.0 `cpu` takes an indented options block**, whose only
  two options are `cluster` and `sched`. The Hypervisor 7.1 one-line form
  `cpu _cpu-2 sched 8r` is **rejected** by the 8.0 qvm with
  `Unknown option '_cpu-2'`, and a bare `cpu` / `sched 8r` block leaves the
  vCPU **floating** on every core — including the one `latchd` runs on.
  `cluster` takes exactly **one** name; a comma-separated list is parsed as
  a single token and rejected.
- **The `qvm` process must be started with an unconstrained runmask.**
  `on -C <n>` and `on -R <mask>` both resolve to a *predefined single-CPU
  cluster*, and no predefined cluster covers CPUs 2+3 together, so `-R 0xc`
  and `-C 2 -C 3` both fail with
  `Invalid cluster runmask specified`. The isolation comes from the qvmconf
  pins, not from the process affinity.
- **PSCI must be asserted explicitly on QEMU.** `qvm` auto-detects host PSCI
  support by reading the *host device tree*, and QNX's startup cannot read
  QEMU's DTB on this platform. Without `set psci-supported on` the guest FDT
  gets no PSCI node and Linux hangs forever in secondary-CPU bring-up.
  `set pointer-authentication off` and `set linux-fdt-free on` are the
  companions.
- **`vdev virtio-console` guest→host forwarding is pulse-driven**, and the
  pulse priority defaults low. Under QEMU TCG — where the host QNX, the guest
  Linux and `latchd` (SCHED_FIFO 63) all contend for the same x86 cores —
  the starved forward showed up as 16- and 28-tick gaps in the frame
  delivery, during which the supervisor's 2-tick watchdog fired, failed
  closed into HA-HOLD → HA-HOME, retracted `theta`, and turned every later
  frame into a spurious RATE veto. `sched 60` on the vdev fixes it.
- **A starved transport does not look like a starved transport.** It looks
  like a *safety-logic* bug: 51 envelope vetoes where 7 are correct, with
  `theta` spuriously retracted. The chain is — a starved forward → a tick
  with no proposal → the watchdog fires → fail closed into HA-HOLD → retract
  `theta` by HA-HOME → `theta` no longer matches the value the next proposal
  carries → that proposal is vetoed as a RATE fault. **When a safety counter
  is wrong, suspect the data path before you suspect the safety logic.**
  The measurement that settles it is the *starvation stall*: a run of
  supervisor ticks during which the frame's sequence number does not
  advance. `tools/capture_evidence.py` reports them.
- **The PL011 console is slow, and it stalls the guest.** QNX's own
  hypervisor documentation says the PL011 "is slow and has slow output". A
  blocking write to the guest's `/dev/console` stalled the guest ~24 ms per
  line. Guest diagnostics belong in `/dev/kmsg` (the kernel log ring
  buffer), which returns immediately.
- **Do not add a second `vdev virtio-console`.** It was tried, to give the
  guest's markers a fast dedicated channel, and it **corrupted the frame
  channel**: the guest delivered 26 of 84 frames and the wire-fault count
  tripled. The single-virtio-console design is a decision with a measured
  cost, not an accident. See `docs/evidence/resolution/05-rejected-2nd-virtio-console.txt`.
- **A session reset must be a SESSION event, not an OPEN event.** Arming the
  supervisor's reset on every open of the proposal node let *any* second
  process flush the ring, re-base the sequence baseline (defeating replay
  detection) and teleport the plant angle. Reset only on the 0 → 1 writer
  transition; a second writer joins the live session.
- **A writer-session handoff must be OBSERVED, never timed.** The legacy
  QEMU verifier used to kill the guest's ingest and then wait a fixed 2 s
  before starting `latch_verify`; when the resource manager had not yet
  processed the ingest's disconnect, `latch_verify`'s own open of the
  proposal node was refused with `EBUSY` and the run failed for a reason
  unrelated to the invariants under test. The fix is an output-only devctl
  (`DCMD_LATCH_GET_SESSION_STATUS`, `0x47`) that reports whether the
  exclusive writer OCB is still held; the harness polls it and starts the
  verifier only after the supervisor says the writer is gone. Measured on
  2026-11-25: `slay -9 qvm` makes the ingest see EOF and exit by itself
  (`slay -9 latch-ingest` then reports "Unable to find process"), and the
  writer is released shortly afterwards — but "shortly afterwards" is
  exactly what a fixed sleep cannot guarantee.
- **`slay` matches by name OR PID, and does not prompt for a single
  match.** The installed SDP 8.0 `slay` manual says it "prompts for
  confirmation when more than one process bears the specified name or ID".
  With one `qvm` and one `latch-ingest` there is no prompt, so a handoff
  that "ate the next command" is not a `slay` behaviour — look for the
  real cause. `slay` also exits non-zero when it finds no match, which is
  normal after the target has already exited.
- **qvm reads its configuration as an ARGUMENT FILE.** The QNX `@file`
  sigil means "read the command-line arguments from this file", so the
  working form is `on -T qvm_host_t /proc/boot/qvm @/proc/boot/…qvmconf`.
  Passing the bare path is **not** equivalent: measured on the QEMU
  AArch64 target on 2026-11-25, qvm rejects it with
  `Unknown option '/proc/boot/latch_qemu_governor.qvmconf'` and exits
  immediately with status 65 (0x41). The symptom looks like "the guest
  never boots" and the cause is one character.
- **The operator shell can STOP the guest but cannot START it.**
  `slay -9 qvm` from the operator shell works, but
  `on -T qvm_host_t … qvm @qvmconf` is refused with
  `on: Operation not permitted`, because `operator_shell_t` holds no
  `settypeid` and no `spawn`. The fix is a **dedicated typed lifecycle
  process**, not a grant to the shell: granting the operator shell
  `settypeid:qvm_host_t` would collapse the "the operator shell is
  deliberately unprivileged" property that the `latchctl grant-check`
  EPERM demonstration depends on.
- **`secpol_posix_spawnattr_settypeid(NULL, &attr, "qvm_host_t",
  SECPOL_TYPE_NAME)` gives the child EXACTLY that type.** Verified on the
  target with `pidin -F "%a %b %_ %28n"`: the qvm child shows
  `qvm_host_t` and the lifecycle daemon shows `latch_guestd_t`. The
  `SECPOL_TYPE_NAME` flag is what selects the literal type name instead
  of deriving a child type from the caller's type — without it the call
  means "derive a type named `qvm_host_t` from my own type", which is a
  different request.
- **`pidin -F "%_"` prints the process's security type.** The `_` format
  character is the one to reach for; `pidin -F "%a %b %_ %28n"` is the
  single-picture privilege-boundary dump (it shows every process's type,
  so a misplaced type is visible at a glance). This is the cheapest way
  to check that a type transition actually took effect.
- **A type's ability set is what the policy grants it — a missing
  `settypeid` is a refusal, not a no-op.** Measured: `operator_shell_t`'s
  policy block grants `nonroot pathspace public_channel` only, and
  `on -T qvm_host_t …` from that shell fails with `Operation not
  permitted`. So a rule that omits an ability really withholds it.
- **A writer-session handoff is not the same thing as the frame counter
  moving.** The killed guest's ingest drains the frames it had already
  read from the pipe before it sees EOF and exits, so the supervisor's
  "Proposals Received" keeps ticking for a while after the guest is dead.
  A harness that treats "the counter moved" as "the guest came back"
  passes on the OLD session's tail. The observable fact that a NEW
  session exists is `writer_held == 1` **and** `session_generation`
  advanced (`DCMD_LATCH_GET_SESSION_STATUS`, `0x47`).
- **`secpolpush` IS the enforcement mechanism.** `secpollaunch` is an
  unrelated setuid-root launcher. Pushing the compiled policy at boot is
  what *triggers* enforcement, so a buildfile with `secpolpush` has an
  enforced policy on every boot — and the ability checks are then
  demonstrated under enforcement, not in theory.
- **A producer must outrun the consumer, and a burst is not a burst.**
  The supervisor consumes exactly one proposal per tick, so a *burst* is
  applied at precisely the same rate as a paced stream — but the ring
  holds the frames, so the watchdog cannot fire. A stream paced at exactly
  one frame per tick is a coin flip: one millisecond of jitter and the
  watchdog fires. This applies to the guest policy, to the bridge, and to
  the verification harness alike.
- **The supervisor returns to HP only after
  `recovery.hysteresis_clean_frames` CONSECUTIVE clean frames.** In HOLD
  the plant is frozen, so a ramp sent while the supervisor is in HOLD is
  *consumed but not applied*. Any test that ramps the plant must first
  drive the supervisor back to HP with clean frames.
- **Read the answer from the evidence tape, not from an instantaneous
  status read.** The tape records (tick, seq, u, theta, mode, faults) for
  every tick, so it is the authoritative record. An instantaneous read has
  to catch a window as short as two ticks.
- **THE GOVERNOR TAPE'S `rung` COLUMN IS A FALLBACK ON THE TICKS THAT
  RECORDED NO EVENT — SO IT IS NOT ALWAYS THE PER-TICK RUNG.** Measured
  2026-12-04 on the host-sim build. `latch_export_tape_csv()`
  (`qnx/latchd.c:3924-3930`) seeds the column with
  `g_simplex.gov_ladder.rung` **AT EXPORT TIME** and replaces it only when
  the governor **event ring** holds an entry matching that `(seq, tick)`;
  `latch_record_governor_event()` (`qnx/latchd.c:1186-1188`) **skips** the
  event when `!frame_present && fault_bits == LATCH_FAULT_NONE &&
  ladder_result.changed == 0`. A tick with no frame, no fault and no rung
  change therefore has **no event**, and the column reports the ladder's
  **final** rung for it. In the A9 guest-destruction tape, ticks **4, 5 and
  6** ran while the ladder was still at `HP` (rung 0) and the column
  reports **rung 5** (the run's final `LATCH`); tick 8 carried a frame,
  so it has an event, and reports its own rung **1** (`ADVISE`)
  correctly. `fault_bits`, `theta_applied`, `u_proposed` and `mode_name`
  in the same row are **per-tick truth** and are unaffected. **THE RULE
  FOR EVERY ASSERTION AGAINST THIS TAPE:** assert on the per-tick-truth
  columns, and on `rung` **only at ticks that carry a fault** — a tick
  with a fault always records an event, so its rung is per-tick truth.
  **The defect is recorded, not fixed**, in `docs/REMEDIATION_REGISTER.md`
  (`TAPE-01`): the fix changes `qnx/latchd.c`, which changes the
  supervisor binary and would invalidate every SHA-bound archived
  on-target capture. **A column filled by a fallback has two meanings,
  and the reader cannot tell which one they are looking at.**
- **There is no `vdev-gic.so` and no `libqvm.so.1` in QNX SDP 8.0.** The
  GIC vdev is linked into the `qvm` binary and `qvm` links `libqh.so.1`.
  `tools/consistency_check.py` verifies the buildfile payloads against the
  installed sysroot rather than a hardcoded list.
- **`mlockall()` is a no-op on SDP 8.0** ("These calls will silently
  succeed, but in this release all memory is **superlocked**" — the
  System Architecture guide's "Locking memory" section, which also says
  the locking APIs are supported "only for compatibility reasons" and that
  `MAP_LAZY` is silently ignored). Never present it as a determinism
  technique. **AND A SHARED-MEMORY OBJECT DOES NOT NEED IT.** The
  Programmer's Guide says "Shared memory objects that are populated with
  `shm_ctl()` are implicitly locked", and the 8.0 Abilities Reference says
  the `mem_phys` ability — the one that covers `SHMCTL_PHYS` — is "not
  needed" when `MAP_ANON` is specified. So a cross-process buffer on SDP
  8.0 needs **no** typed memory, **no** physical-memory pool and **no**
  privileged ability: `shm_open()` + `shm_ctl(fd, SHMCTL_ANON, 0, size)`
  + `mmap(MAP_SHARED)` is the whole mechanism. **TYPED MEMORY PROPER IS
  THE HEAVY TIER**, and it is not what a consumer needs: its pool is an
  **asinfo** segment added **only in startup** with `as_add()`, its name
  comes from that segment rather than from the shared-memory namespace,
  and `posix_typed_mem_open()` needs `PROCMGR_AID_MEM_PHYS` over the whole
  range (`EPERM` otherwise). `SHMCTL_PHYS` — direct physical mapping — is
  what the 8.0 reference calls "extremely dangerous, and you should avoid
  it", and `SHMCTL_GET_FLAGS` exists so a physical address can be detected
  before an object is handed to an unknown client. `SHMCTL_SEAL` is a
  **layout** lock, not a write lock: "A sealed object is not
  write-protected." **SDP 7.1's `mem_global` ability and `SHMCTL_GLOBAL`
  DO NOT EXIST IN 8.0** — never cite them for this platform. (Researched
  2026-12-05 against the QNX SDP 8.0 documentation; `docs/sprint_plan.md`
  §7 carries the URLs and the P4 decision record carries the reasoning.)
- **The minimal IFS has no `sleep`.** Driving the QNX shell from a script
  means the script must run on the **host** and its *stdout* must be piped
  into QEMU's stdin. Sending the script text into the guest instead makes
  the shell answer `sleep: cannot execute - No such file or directory` for
  every pause — and then every command runs at once, before the guest has
  booted. `tools/capture_evidence.py` shows the working form.
- **Capture to a FILE, not through a pipe.** `subprocess.run(..., stdout=PIPE)`
  followed by a timeout raises `TimeoutExpired` and **discards** the captured
  output — which throws away a ten-minute TCG boot. Redirect the child's
  stdout to a file: whatever was printed is on disk the instant it dies.
- **Adaptive partitioning (APS) was removed in SDP 8.0.** Use the static
  vCPU runmask and `ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT)`. Do
  not name APS anywhere in the README, the codelab or the video.
  Two official sources say so, and the exact wording is worth quoting:
  the **QNX QPLMS User's Guide** ("QPLMS usage differences between QOS 2.2.x
  and SDP 8.x environments") — the `aps` config keyword "only works on QOS
  2.2.x. The feature is not supported in SDP 8.x" — and the **QNX Momentics
  IDE User's Guide 8.0**, "APS View" — "QNX OS 8.0 does not support adaptive
  partitioning; if your target is based on 8.0, then the IDE won't receive any
  APS data and this pane isn't meaningful."
- **QNX SDP 8.0's supported development hosts are Windows 11/10, Ubuntu
  Desktop 22.04/20.04 LTS and Red Hat Enterprise Linux 9 — not Fedora.**
  The build workstation here is Fedora 45, so the host configuration works but
  is **not** a QNX-supported one; never describe it as supported. The list
  moves between point releases (8.0.2 swapped Ubuntu 20.04 for 24.04 and
  dropped Windows 10), so read the release notes for the version in hand.
- **QNX publishes a Raspberry Pi 5 BSP** (`com.qnx.qnx800.bsp.hw.raspberrypi_bcm2712_rpi5`,
  build 738) alongside the Pi 4 one (`com.qnx.qnx800.bsp.raspberrypi_bcm2711_rpi4`,
  build 837). **That does not make Pi 5 a LATCH target**: the repository has
  exactly one Pi buildfile, `qnx/latch_rpi4.build`, so Pi 4B is the only board
  this project claims. `tools/consistency_check.py` fails the build if a doc
  ever names a target the repository cannot build.
- **The QSC package manifest is the authority for "what is installed".**
  Every installed package has a directory
  `~/qnx800/.packages/metadata/<package-id>/<package-version>/`, so the
  exact build strings are readable without opening the GUI:
  `ls ~/qnx800/.packages/metadata/*/*/AssetDescriptor.json`.
  On this workstation that yields `com.qnx.qnx800
  8.0.0.00141T202311271501L` (SDP) and `com.qnx.qnx800.target.hypervisor.*
  3.6.0.00802T202608071638L` (Hypervisor).
- **The host-tools package is a METAPACKAGE, and it does not require
  `mkifs`.** `com.qnx.qnx800.host.linux.x86_64`'s `ResourceDescriptor.afd`
  requires `.qcc`, `.gcc`, `.secpol`, `.qlicense`, `.mkxfs`, `.mkqfs` and
  others — but **not** `mkifs`. The tool-providing packages are separate:
  `...host.linux.x86_64.qcc`, `...host.linux.x86_64.secpol`,
  `...host.linux.x86_64.qlicense`, `...host.linux.x86_64.mkifs`
  (`1.2.2.00014T202605190942L`). So "the host-tools package provides
  `qcc`, `mkifs`, `secpolcompile`, `qlicense`" is **false**; name the
  per-tool packages instead.
- **The host-sim's decision latency is HOST-LOAD dependent, so the
  hand-written docs must not quote it.** The archived captures show
  `max_latency=1413 ns` and `max_latency=2154 ns` on the same code — the
  number moves with the machine's load, and `make evidence` re-measures it
  on every capture. The docs therefore **point at**
  `docs/evidence/host-sim/` instead of copying its number; a quoted
  figure would be stale the moment the archive is refreshed, and the
  refresh is what archives the gate's own output. `tools/consistency_check.py`
  enforces this (§6j): a fragment that mentions the host-sim may not carry
  a measured latency figure.
- **In an on-target console there are SEVERAL status polls.** The first
  `Decision Latency` line in `*-console.txt` reads `last = 0 cyc (0 ns)` —
  it was polled before the guest booted. The quotable latency is the one
  in the family's **`*-status.txt`** (the pre-verification snapshot), and
  that is the file `tools/consistency_check.py` treats as the authority.
  The post-verification `*-verify.txt` shows a different `last` because
  the harness's own frames have run by then.
- **A Hypervisor package internal version identifies the product release.**
  `3.6.0.00802T202608071638L` is published by the **QNX Hypervisor 8.0.5
  Product Release Notes** ("Date of this edition: August 21, 2026"), so the
  installed hypervisor **is** 8.0.5 — the `00802` is the product build
  number, and the `3.x.y` prefix is the package's own version. The mapping is
  checkable against the official page:
  `https://www.qnx.com/developers/docs/relnotes8.0/com.qnx.doc.release_notes/topic/qh8.0_prod_release_notes/hypervisor8.0.5_rn.html`.
  The child pages live under `topic/qh8.0_prod_release_notes/`; the plain
  `qh8.0_updates.html` page only carries the older build 549.
- **No Raspberry Pi BSP is installed on this workstation.** The only BSP
  packages present are the hypervisor *guest* BSPs (`...bsp.hypervisor_guest_arm`
  / `_x86`). So `qnx/latch_rpi4.build` exists and is documented, but the Pi 4B
  image **cannot be built here**; the verified target is QEMU AArch64 `virt`.
  Say so rather than implying the physical board was exercised.
- **`_FORTIFY_SOURCE` is a DISTRO default, not a compiler default.** Ubuntu
  24.04's gcc (13.3, the CI compiler) enables `_FORTIFY_SOURCE=3` by itself;
  Fedora 45's gcc (16.2, this workstation) enables **nothing**. That single
  difference is what let a bounds defect compile cleanly here and fail in CI
  under `-Werror=stringop-overflow`. The host-sim target now requests
  `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` **explicitly**, so the bounds
  analysis is the same on every toolchain. `-U` comes first so a distro that
  already defines the macro at another level cannot trip `-Werror` with a
  redefinition warning.
- **A `read()` length computed as `len - offset` is not provably bounded for
  the compiler.** gcc 13's value-range analysis cannot see through
  `total += (size_t)n` (where `n` is an `ssize_t` it cannot bound) and
  concludes the count may be astronomically large, so
  `-Werror=stringop-overflow` fires even though the code is correct. The
  portable shape is a **monotonically decreasing `remaining` counter** plus
  `want = min(remaining, room-left-in-buffer)`: `remaining` never wraps, and
  the count can never exceed the destination's room. Verified: the old code
  fails on gcc 13.3 (exit 2) and the new code passes (exit 0), at every
  optimisation level from `-O0` to `-Os`.
- **Documented repository paths are RELATIVE TO THE REPOSITORY ROOT, and
  they must stay that way.** They used to be written as `latch/qnx/latchd.c`
  -- i.e. as if the repository root directory were itself named `latch/` --
  which is wrong for anyone who reads the repository rather than builds it:
  the repository root *is* the LATCH project, so `latch/qnx/latchd.c`
  resolves against a directory that does not exist. On 2026-11-30 this was
  found to break **15 judge-facing commands** across `README.md`,
  `docs/DEVPOST_SUBMISSION.md` and `docs/DEMO_VIDEO_SCRIPT.md`: a judge who
  copied the block got `No such file or directory` (exit 2) seven times in
  a row. The GitHub repository is `Latch`, and the local checkout directory
  is `latch`, so a *prefix* can never be right for both -- and it is wrong
  for the reader in both cases. Write `qnx/latchd.c`, `tools/...`,
  `docs/...`, `host/...`, `guest/...` and let the checkout directory name be
  whatever the reader cloned into.
  - **The `latch/` prefix is also a NAME, not a path, in several places.**
    `latch/actuator`, `latch/propose` and `latch/guestctl` are QNX custom
    **ability** names; `/dev/latch/proposal`, `/dev/latch/actuator` and
    `/dev/latch/guestctl` are **device paths**. Neither is a repository path
    and neither may be rewritten. `latch_guest_init.c`, `latchd`,
    `latch_ingest.c` and friends are **source identifiers**.
  - `tools/update_api_index.py` still resolves paths **case-insensitively
    against the repository directory name**, because that tolerance is
    free and it lets an older document keep resolving. That is a
    *resolver* behaviour, not a licence to write the prefix again.

- **A TCG MEASUREMENT'S QEMU HAS TO BE PINNED, AND THE PIN HAS TO BE
  DERIVED IN ONE PLACE.** Measured on 2026-12-05, while refreshing the
  in-guest inference capture. The capture failed twice, IDENTICALLY, with
  the guest policy's heartbeat interval ramping from 13 supervisor ticks to
  100 — the signed 100-tick lease — and `LATCH_FAULT_HEARTBEAT` during the
  25 s hold. The cause was not the guest: it was that the inference
  verifier booted its QEMU **unpinned** while the on-target capture pinned
  its own. An unpinned TCG emulator lands its threads wherever the host's
  scheduler likes, and the host's busiest cores are the ones the browser
  and the compositor are using. The guest's boot was **twice** as slow as
  the November capture's (16.0 s against 8.0 s) and the model took
  **~158–161 s** to its first proposal against **77 s** in the archive.

  **THE PIN IS NOT A LITERAL LIST, IT IS A DERIVATION.** A literal list is
  a list of ONE machine's cores, and a judge with a different core count
  must not be handed cores that do not exist. `tools/host_cpus.py` derives
  the set from `sched_getaffinity(0)`, **minus the LOWEST TWO** (CPU 0
  carries the kernel's interrupt handling and CPU 1 most of the rest), and
  `LATCH_CAPTURE_CPUS` overrides it for a machine whose housekeeping cores
  matter. The builder **fails closed** when `taskset` is not on `PATH`: a
  measurement whose QEMU silently ran unpinned is a measurement whose
  result depends on where the host's scheduler happened to put the
  emulator's threads, so the absence of the command is an ERROR rather
  than a reason to measure something else.

  **TWO READERS OF ONE PROPERTY ARE TWO OPINIONS, AND THE SECOND ONE IS
  THE ONE NOBODY CROSS-CHECKED.** The capture tool pinned its QEMU and the
  inference verifier did not; the two disagreed about the same property and
  nobody noticed, because each was internally consistent. The tree now has
  ONE derivation, ONE builder, and a gate that keeps it that way.

  **THE PIN DID NOT MAKE THE MODEL FASTER, AND THE RECORD MUST NOT SAY IT
  DID.** With the pin in place the model still took **~159 s** to its first
  proposal. The pin removed the host-contention jitter whose tail was
  crossing the lease — a different thing, and the only one the measurement
  supports. **THE LIMIT OF THE ATTRIBUTION:** the unpinned failures and the
  pinned success were not run under an identical ambient host state
  (`MemAvailable` moved 4.27 GiB → 4.30 GiB → 5.07 GiB, and the zram swap
  grew 2.3 GB → 5.1 GB), so "the pin is the cause" rests on the MECHANISM
  and not on a strictly paired A/B. The paired experiment is a
  same-session unpinned re-run on a quiet host.

  **A RECORD MAY STATE THE SET IT MEASURED.** `AGENTS.md` §4x's control
  matrix names the CPU sets its three runs used, and it has to: a
  measurement's conditions are part of what was measured. What may NOT
  happen is a shipped **TOOL** recommending a literal list to a reader.
  The gate scans the tools and the scripts for that and leaves the records
  alone.

### 4b. Facts about the `secpolgenerate` audit

These were measured on the QEMU AArch64 target on 2026-11-26. They cost
three boot cycles each; read them before changing the audit.

- **The observation files are STREAMS, not regular files.** The QNX System
  Security Guide says it plainly: *"Because secpolgenerate generates policy
  content as the file is being read, it does not provide a meaningful file
  size."* So there is no `stat`-able size and no seek; the only way out is
  to read until EOF.

- **NEVER detect the end of a QNX shell command with `buf.endswith(b"# ")`
  when the command's own output might contain a line ending in `# `.**
  Every line of `/dev/secpolgenerate/policy` does. The detector fires on
  the *file's own content*, after its second character, and the harness
  walks away and kills QEMU (and the reader) mid-write. **The reader never
  hung** — the harness mistook the file content for the shell prompt. The
  captured output's last bytes were exactly `# `, confirmed with `od -c`:
  `… r u l e s \r \r \n # <space> \n`. Use a **sentinel matched with its
  exit-code digit** instead: `cmd; echo TAG_$?` → match `TAG_(\d)`. The
  v12 harness was right for exactly this reason — it required the prompt
  **AND** a sentinel. The same `endswith(b"# ")` pattern exists in
  `tools/verify_infer_qemu.py`, `tools/verify_governor_qemu.py`,
  `tools/qemu_guest_kill.py`, `tools/verify_qemu_aarch64.py` and
  `tools/run_target_probe.py`; a grep of every archived transcript found
  **0** lines currently ending in `# `, so they are latent rather than
  active, and they should be hardened when touched.

- **The reader is NOT the problem, and neither is `-f`.** Measured on the
  same boot, on the same file, with the same image: a plain blocking read
  (`latch_target_probe dump`) completed in **0.1 s / 2004 bytes**, and the
  cancellable-worker reader completed in **0.2 s / 2004 bytes** — with and
  without `secpolgenerate -f 1`. The `-f 1` option ("flush the trace
  events every second") was measured to be a **red herring**: it does not
  stop the policy snapshot from reaching EOF. Do not "improve" the
  generator invocation without re-measuring the capture.

- **`secpolgenerate -s state_file` saves all observed ability data on
  SIGTERM to a REGULAR file.** From the QNX System Security Guide: whenever
  `secpolgenerate` receives a `SIGTERM`, before it exits it saves in the
  specified file all the data related to abilities that processes
  associated with a type used or failed to use. That is the **fallback**
  extraction route if the stream route ever stops working.

- **The audit image's `unused` file is NOT a removal list.** It lists
  `latch/actuator` as unused for `latchd_t` and `channel_connect:latchd_t`
  as unused for `latch_ingest_t` — and **both are contradicted by the run
  itself** (235 proposals were applied; the ingest demonstrably connected).
  The cause is that the audit image runs the generator **unrestricted**
  (`-u`), in which ability checks are bypassed and therefore cannot be
  observed as "uses". So the file is the audit's **partial coverage**, not
  a list of removable rules.

- **The audit's ONE observed error must NOT be "fixed".**
  `procnto-smp-instr (pid:1 type:default) failed to use ability
  latch/propose as root` → the generator suggests
  `allow default self:ability { latch/propose };`, which would grant the
  propose ability to **every untyped process on the system**. That is the
  least-privilege boundary working, visible as
  `Unable to access "/dev/latch/proposal" (1)`. Reject it.

- **The audit's ONE actionable finding is recorded, NOT applied.**
  `qnx/latch.secpol` grants `qvm_host_t` the **unrestricted** `settypeid`
  ability (line 128); the generator observed exactly one transition,
  `settypeid:latch_ingest_t`, matching all four profiles' identical
  `hostdev >"|on -T latch_ingest_t …"` form. Narrowing it is a **policy
  change** and must be validated on the **enforced** image in its own
  reviewed change — adopting a rule from a superset, on the strength of one
  run, is the mistake the audit exists to prevent. The written disposition
  is `docs/secpol-audit-review.md`.

- **The minimal IFS has no `cat`, no `ls` and no `dd`.** Any on-target file
  read needs a purpose-built reader binary. `latchctl` has no generic
  file-dump command either, and the QNX host's `/dev/shmem` is invisible to
  the Linux harness, so **all** target data must exit over the serial
  console.

### 4a. Facts about the EXPERIMENTAL in-guest inference path

These were all measured on the QEMU AArch64 target on 2026-11-26. They
cost a boot cycle each; read them before changing the path.

- **qvm cannot put a large blob in the guest's initramfs.** `load_blob()`
  (qvm aarch64le, `0x29bb0`) copies a small guest blob straight into guest
  memory, but transfers a blob above a size threshold in **64 KiB
  message-block chunks** (`qvm_msgblock_start` / `pread` /
  `qvm_msgblock_stop`, `0x29c74`) that **the guest has to service** — and
  that service code lives in the **QNX guest BSP**, not in upstream Linux.
  Measured symptom: an 8.9 MiB initramfs reached the guest kernel as a
  buffer that was **not** the gzip archive —
  `Initramfs unpacking failed: invalid magic at start of compressed archive`
  after 30 ms — while the scripted profile's 3.3 KiB initramfs works. The
  model and the inference binary therefore travel on the **virtio-blk
  asset disk**, which is served over the virtio protocol and never goes
  through the blob loader. Keep the inference initramfs under a few tens
  of KiB; `tools/consistency_check.py` fails the build above 256 KiB.

- **`vdev virtio-blk` supports `hostdev [<]<pathname>`, and the `<` makes
  the backing file READ-ONLY to the guest.** That is the vdev's own usage
  text, read out of the installed
  `target/qnx/aarch64le/lib/dll/vdev-virtio-blk.so`. It is the mechanism
  that makes the model an input the untrusted guest cannot rewrite, and it
  is enforced by the **hypervisor**, not by the guest behaving. The known
  good addresses are `loc 0x1c0d0000` / `intr gic:41` — they are the ones
  the SDP's own `qvmconf-aarch64le` example uses.

- **arm64 Linux has no `poll` and no `pipe` syscall.** The guest policy
  uses `ppoll` (syscall 73) and `pipe2` (59); there is no `poll` and no
  `pipe` to fall back on. `pipe2` with `O_CLOEXEC` is what keeps the
  pipe's descriptors out of the exec'd child.

- **`clone(SIGCHLD, stack = 0)` gives EXACT fork semantics on arm64.**
  `arch/arm64/kernel/process.c`'s `copy_thread()` sets the child's SP
  **only** `if (stack_start)`, so passing 0 leaves the child with the
  parent's SP — the only safe choice in a freestanding C binary, where
  the child cannot re-enter the parent's stack frame.

- **llama.cpp's default logger prints DEBUG, and on the PL011 that stalls
  the guest.** The graph dump is thousands of lines, and a blocking write
  to the guest console costs tens of milliseconds of guest time per line.
  Measured: the guest console reached **1.8 GB** and the model had still
  not produced a decision 90 s after the relay started. The inference
  program installs a log callback that keeps WARN/ERROR and drops
  DEBUG/CONT. After that, load + first decision takes ~35 s under
  `qemu-aarch64-static` on this host. **If the model seems slow, look at
  the console volume before you blame the model.**

- **A cross-compiled static AArch64 C++ binary needs `libgcc_eh.a`
  MERGED INTO `libgcc.a`.** On AArch64 the unwinder lives in a separate
  archive, and GCC's link line
  (`-lstdc++ -lm --start-group -lgcc -latomic_asneeded -lc --end-group`)
  has no `-lgcc_eh`; adding it on the command line does not work because
  it lands before `-lc`. The working recipe is in
  `tools/build_aarch64_sysroot.sh`.

- **A `-DCMAKE_C_FLAGS=...` cache entry SHADOWS `CMAKE_C_FLAGS_INIT`.** The
  flags have to live in the toolchain file
  (`guest/aarch64-toolchain.cmake`), where nothing can shadow them.

- **`grep -q` under `set -o pipefail` is a SIGPIPE trap.** `nm … | grep -q`
  reports failure even on a match, because `grep -q` closes the pipe
  early. Use `grep -c` or capture into a variable.

- **The event ring exposes at most 64 entries per devctl
  (`LATCH_GOV_EVENT_DUMP_MAX`), and the policy's 10 ms heartbeat fills it
  at ~83 entries/s.** A fixed 64-entry window therefore covers only
  ~0.8 s of history: polling it and hoping **will miss** the one command
  that matters. Page it with `latchctl events -n 64 -s <index>` and a
  monotonically advancing cursor. This is why
  `tools/verify_infer_qemu.py` pages instead of polling.

- **`clamp_max_step` is the CLAMP/SLOW rung's limit, NOT the HP rung's.**
  In `HP` and `ADVISE` the per-tick slew limit is `envelope.v_max`
  (25 mrad/tick in the signed contract), and a step beyond it raises
  `LATCH_FAULT_DOSE | LATCH_FAULT_RATE`. An earlier note in this project
  expected the supervisor to clamp a −20 mrad request to 5 mrad; the
  measurement says otherwise — in HP it applied −20 mrad, because
  −20 ≤ `v_max`. The keep-out check uses the **normalised target**, not
  the slew-clamped candidate, so a request for +400 mrad raises
  `KEEPOUT` (it crosses the signed PERSON box) **and** `RATE`/`DOSE`
  (it is beyond `v_max`) **and** the plant does not move.

- **The applied angle is the plant's NEW ANGLE, not the step.** The
  event ring prints `u=raw->normalised->theta`, and the gate computes
  `step = clamp(candidate - theta, lo_step, hi_step)` and then
  `candidate = theta + step`. So the third number is an absolute angle.
  A harness must not compare it with the model's raw request: from
  rest, the signed `a_max` (10 mrad/tick²) scaled by the command's own
  confidence (210/256 → 8 mrad) bounds the FIRST step, so a request for
  −20 mrad is applied as −8 mrad on the first tick and the plant
  converges on the target over the following ticks.

- **A phase marker costs ~30 ms of GUEST TIME on this PL011.** A
  `/dev/kmsg` write becomes a printk, and printk has to take the console
  lock — so a marker blocks until the console is free. Measured
  between two consecutive markers on the QEMU AArch64 target
  (2026-11-26): 59 ms for two markers. Markers are therefore placed
  where they cost nothing: before the session is open, or once.

- **THE PRODUCER MUST SIGNAL READY BEFORE IT OPENS ITS SESSION.** The
  supervisor's deadman starts counting when the first frame arrives, so
  the moment the session opens is the moment the producer has to be
  ready to produce. The in-guest inference profile broke this and the
  measurement is the reason it is written down here:
  - mounting the 209 MiB ext4 asset disk takes **337 ms inside ONE
    syscall** (guest-t 8.049 → 8.386) — the policy cannot heartbeat
    during it;
  - a write to `/dev/hvc0` **BLOCKED for 73 ms** (guest-t 8.579 →
    8.653) while the host was serving the child's 168 MB of block I/O
    — the host's virtio-console forwarding stalls under that load;
  - together: a **594-tick hole** in the frame stream, five deadman
    expiries, and the supervisor demoting itself
    HP → ADVISE → CLAMP → SLOW → SAFE_STOP → LATCH before the model had
    said a word.

  The fix is the handshake: the inference child writes one byte
  (`0xA5`) once it has a **proposal** ready, and only then does the
  policy send the warm-up heartbeats and open the session. **The
  deadman must measure a producer's LIVENESS, not its STARTUP.**

- **A CONSOLE LINE COSTS 1.3–1.8 ms PER CHARACTER ON THIS GUEST.**
  This is the second half of the lease story, and it is the reason the
  profile's console discipline exists. A `/dev/kmsg` write becomes a
  printk, and the guest's PL011 console is slow. Measured on the
  QEMU AArch64 target (2026-11-26), from the guest's own kernel
  timestamps between consecutive markers:

  | marker | chars | gap to the next marker |
  |---|---:|---:|
  | `[INFER] the model is ready: opening the session` | 47 | 86 ms |
  | `[INFER] warm-up heartbeats...` | 27 | 57 ms |
  | `[INFER] relaying: the policy is the sole writer on the wire` | 57 | 88 ms |
  | `[INFER] relay: first heartbeat write starting` | 41 | 70 ms |

  So a line costs **57–88 ms of guest time**, and the signed lease is
  100 ticks ≈ 100 ms. **A single marker is most of the lease.** The
  model's own decision line is 119 characters, so announcing it inside
  the supervised window cost about **153 ticks** — the deadman fired,
  and the supervisor demoted itself out of HP, not because the model
  had gone silent but because the model's own announcement had eaten
  the lease.

  The rules that follow, and they are rules, not preferences:
  - **the relay path writes NOTHING to the console** — not a marker, not
    a status line, not a "still alive";
  - markers go where they cost nothing: **before the session is open**,
    or on a fault path bracketed by heartbeats;
  - the inference child announces its **first** proposal *before* the
    session opens and relays every later proposal **silently**;
  - a line's cost is roughly **linear in its length**, so a short line
    is proportionally cheaper.

- **THE SCRIPTED GOVERNOR PROFILE HAD THE SAME DEFECT, AND THE
  `/dev/kmsg` RATE-LIMIT FIX IS WHAT EXPOSED IT.** This is the most
  instructive defect in the file, because the thing that *fixed* a
  silent-drop bug *created* a lease bug.

  The `/dev/kmsg` userspace writes are rate limited by default
  (`printk_devkmsg` = "ratelimit", `DEFAULT_RATELIMIT_BURST` = 10 per
  `DEFAULT_RATELIMIT_INTERVAL` = 5·HZ). The scripted GOVERNOR profile
  used to write each marker as **three** separate `/dev/kmsg` writes
  (`"<6>"`, the text, `"\n"`), so it burned the burst budget quickly —
  and the kernel **silently dropped** the later records. The archived
  November console transcript proves it: only the two lifecycle markers
  (`=== LATCH Linux 6.12 Guest Userspace (/init) Alive ===` and
  `[guest] /dev/hvc0 opened! ...`) ever reached the console; the
  `[GOVERNOR]` and `[A4]` scenario annotations are **absent**.

  That was a bug (a marker that vanishes without anyone noticing is a
  lie), and the fix was right: one `/dev/kmsg` record per marker, and
  `printk_devkmsg` set to "on" so no marker can be dropped. **But the
  fix made every annotation VISIBLE — and a visible annotation costs
  ~70 ms of guest time.** Two of them sat inside the A4 silent window:

  ```
  guest-t 7.857  [GOVERNOR] v2 demo: four liveness heartbeats
  guest-t 7.940  [A4] guest CPU spinner, then 110 ms delay   (+83 ms)
  guest-t 8.128  [A4] one command renews lease              (+188 ms)
  ```

  so the "scripted 110 ms silence" became ~250 ms. The signed lease is
  100 ticks, so the deadman expired **twice** instead of once, and the
  ladder ratcheted HP → ADVISE → CLAMP → SLOW → LATCH instead of
  demoting exactly one rung. The on-target verifier failed with
  `Latched Fault Bits: 0x8000 (DOSE)`.

  The fix is **not** to drop the annotations again. It is to print
  them where they cost nothing: **before the session opens**, while
  the supervisor's deadman is not yet running. The scripted profile now
  prints its whole scenario *plan* before the warm-up heartbeats and
  writes **nothing** to the console afterwards, so the A4 window
  contains the scripted sleep and nothing else.
  `tools/consistency_check.py` fails the build if a marker appears
  after the warm-up flush in `run_governor_demo()` — the same gate
  shape as the inference profile's relay-path gate.

  **The general lesson: on this platform a diagnostic that can change
  the measured quantity is a defect, and a fix that makes a silent
  drop visible can change the timing it did not touch.**

- **PRINTING BEFORE THE SESSION OPENS IS NECESSARY BUT NOT SUFFICIENT
  — THE CONSOLE MUST BE *QUIET* BEFORE THE SUPERVISED WINDOW OPENS.**
  This is the second half of the defect above, and it was found by
  instrumenting the guest with its own clock (`clock_gettime`,
  `CLOCK_MONOTONIC`) and comparing it against the supervisor's tick
  index. The guest's clock said the scenario was fast and accurate:

  | measurement (the guest's own `CLOCK_MONOTONIC`) | value |
  |---|---:|
  | `nanosleep(110)` — the scripted A4 delay | **111.66 ms** |
  | the write syscall that sent the A4 command | **0.97 ms** |
  | 4 frames + 4 × `sleep(1 ms)` | 10.81 ms |
  | A4 start → the command was written | **112.63 ms** |

  …while the supervisor's tick index advanced **268 ticks** for that
  same event — a **2.4× skew**. The guest's clock and the supervisor's
  tick index agreed 1:1 during the busy phases on *either* side of the
  window, so the skew was confined to the window in which the console
  burst was still draining. The cause is that a `/dev/kmsg` write
  returns as soon as the record is in the kernel's ring buffer, but the
  kernel's console thread then pushes it out through the PL011 at the
  measured **1.3–1.8 ms per character** — so the guest has finished
  "printing" the plan while the **host** is still busy serving it. The
  deadman counted that host-side drain as guest silence and demoted the
  ladder **twice** for a silence that was meant to expire the lease
  once; the A4 command arrived at the CLAMP rung and was REJECTED with
  DOSE (0x8000).

  The fix is `LATCH_GOVERNOR_CONSOLE_DRAIN_MS` (1500 ms) between the
  last annotation and the warm-up heartbeats: the console goes quiet
  **while the deadman is not yet running**. Measured after the fix: the
  A4 silence is **112 ticks**, **exactly one expiry** (HP → ADVISE), the
  A4 command is **ACCEPTED with no faults**, all 151 hold frames sit at
  rung ADVISE, and 25 clean commands recover HP.

  The wait is tied to the plan's own console cost by
  `tools/consistency_check.py`: the gate counts every character the plan
  prints (including markers written as *concatenated* string literals),
  adds the kernel's ~15-character timestamp prefix per line, multiplies
  by the measured **1.8 ms/char upper bound**, and fails the build if
  `LATCH_GOVERNOR_CONSOLE_DRAIN_MS` is shorter than that. **Grow the
  plan and the wait has to grow with it.** The gate also requires the
  wait to sit after the last annotation and before the warm-up flush.

  **The rule, in one line: the console must be quiet BEFORE the
  supervised window opens — not merely quiet of new writes.**

- **The supervised window must contain NOTHING that can stall it.**
  The relay path's console writes, the model's load-time I/O, and the
  host's forwarding stalls are all the same class of problem: each one
  is a hole in the frame stream, and the deadman sees every hole. The
  measured steady-state heartbeat jitter under TCG — with no console
  traffic at all — is a median of **13 ticks**, p90 **23**, p99 **41**
  and a maximum of **66** against the 100-tick lease. That jitter is an
  emulation artefact; the scripted profile shows the same class of
  stall. **Keep the guest's console and the host's I/O load out of the
  supervised window.**

- **A host stall longer than the lease breaks it, and no guest-side
  trick can hide that.** The supervisor consumes exactly one proposal
  per tick, so the supervisor's view of the frame stream is capped at
  1000 frames/s — and a burst cannot absorb a stall longer than the
  lease, because the backlog drains at one frame per tick. Any host
  stall over `lease_ticks` (100 ms) is visible to the deadman, full
  stop. The only remedies are to keep the host's load off the
  forwarding path (which is what the READY handshake does) or to make
  the stall shorter; **never** to lengthen the lease, which the
  manifest loader caps at 100 on purpose.

### 4c. Facts about the FEEDBACK (LFBK) TRANSPORT

These were measured on the QEMU AArch64 target on 2026-11-26. Each one
cost a boot cycle; read them before changing the transport.

- **A QNX `devc-pty` pair delivers in the OPPOSITE direction to the
  documentation.** The QNX System Architecture chapter `char_PTY.html`
  says: *"anything written on the master device is given to the worker
  device as input; anything written on the worker device is presented as
  input to the master device"*, and `devc-pty` names the master the
  CONTROLLER (`/dev/ptyp0`) and the worker the WORKER (`/dev/ttyp0`).
  Measured on the target, with a distinct marker written on each end:

  | what was written | what was read | bytes |
  |---|---|---:|
  | `/dev/ptyp0` `"CTRLMARK01"` | `/dev/ttyp0` | **0** |
  | `/dev/ttyp0` `"PEERMARK02"` | `/dev/ptyp0` | 20 (`"CTRLMARK01"` then `"PEERMARK02"`) |

  So the direction that DELIVERS is **write the WORKER, read the
  CONTROLLER** — and what is written to the controller comes back on the
  controller's OWN read side. The publisher writes `/dev/ttyp0`; the
  hypervisor reads `/dev/ptyp0`. The publisher runs this same
  measurement at every boot (`latch_fb_pump --peer`), so the platform's
  behaviour is checked rather than assumed.

- **`delayed forever` NEVER OPENS THE HOST ENDPOINT.** The
  `vdev-pl011.so` usage says `delayed <num>|forever` means *"Delay
  opening host device until first guest reference"*. Measured on the
  target, the guest DID open the feedback device (the probe's census
  showed the port opened) and the host endpoint was still never opened:
  every publisher write was refused with `EAGAIN` from the very first
  frame (`sent=0 dropped=64 seq=64`) and the guest read **0** bytes.
  The "first guest reference" that `delayed` waits for is therefore NOT
  the guest driver's `open()` of the device node. The endpoint is opened
  unconditionally at qvm start instead, and the ordering that `delayed`
  was there to guarantee — the pty pair exists before the hypervisor
  opens it — is guaranteed by the **buildfile** (`devc-pty` →
  `waitfor /dev/ptyp0` → publisher → `latch_guestd`).

- **THE LINUX GUEST DOES NOT CONTROL THE PL011 DEVICE NAMES.** The
  driver takes each port's index from the guest device tree's `serial`
  alias when there is one and from the driver's PROBE ORDER when there
  is not (`drivers/tty/serial/amba-pl011.c`, `pl011_probe_dt_alias()`),
  and neither is in the guest's hands. Measured on the target, with the
  console PL011 declared FIRST in the qvmconf:

  ```
  1c0b0000.uart: ttyAMA0 at MMIO 0x1c0b0000   (the FEEDBACK port)
  1c090000.uart: ttyAMA1 at MMIO 0x1c090000   (the CONSOLE port)
  ```

  — the **REVERSE** of the declaration order. A guest that trusts
  `/dev/ttyAMA<n>` therefore opens the WRONG port and reports a false
  negative. The guest-side probe opens EVERY candidate and lets the
  DATA decide which one carries the channel. The guest console log
  still works, because the kernel's `earlycon=pl011,0x1c090000` plus
  `keep_bootcon` sends every message to the console PL011 as well as to
  the real console.

- **`devc-pty` NEEDS THE `rsrcdbmgr` ABILITY, AND ITS USAGE TEXT
  DISAGREES WITH THE OLDER NOTES.** `devc-pty` is built on QNX's
  io-char library, and io-char calls `rsrcdbmgr_devno_attach()` to
  reserve a device number; the QNX C Library Reference says that
  function requires `PROCMGR_AID_RSRCDBMGR`. Without the ability it
  fails with `devc-pty: Unable to create device (No space left on
  device)` — ENOSPC, which points at the device table and is really a
  security-policy refusal. And the installed `devc-pty` usage text
  says `-E` ("raw") is the **DEFAULT** and `-e` selects edited mode,
  which is the opposite of what the older notes in this file said.

- **`on` RESOLVES A TYPE NAME BY READING `/proc/boot/secpol.bin`.** Its
  `-S path` option overrides it, but the default is the conventional
  path — so a profile that installs the policy anywhere else makes
  every `on -T <type>` fail with `Unable to open policy file
  /proc/boot/secpol.bin: No such file or directory`. The fbprobe image
  installs the generated experiment policy at that path.

- **THE CHOSEN HOST→GUEST TRANSPORT IS A POLLED VERDICT FILE ON
  `vdev virtio-blk`, AND THREE CANDIDATES WERE REJECTED BY MEASUREMENT.**
  The `vdev virtio-blk` usage text is `hostdev [<]<pathname>`, and the
  `<` makes the backing file **READ-ONLY to the guest** — enforced by
  the hypervisor, not by the guest behaving. The known-good addresses
  are `loc 0x1c0d0000` / `intr gic:41` (the SDP's own
  `qvmconf-aarch64le` example). The file is `/dev/shmem/latch_feedback.img`,
  exactly 1 MiB, mode 0600 root; the hypervisor opens it `O_RDONLY`, so the
  guest cannot write it, and only `latch_fb_sink`'s one-sided WRITE node
  accepts frames. The guest polls it with `pread64` (AArch64 syscall 67)
  and correlates by sequence number + session epoch.

  | candidate | why it was rejected |
  |---|---|
  | QNX `devc-pty` pair | the OPEN order decides usability and **any** process could write the channel — the verdict would not be the supervisor's |
  | PL011 vdev host→guest injection | the bytes DO reach the vdev (`delivered=11`), but the guest's UART never receives one, because the vdev waits for a receiver-enable state the guest never reaches |
  | `virtio-console` input | the `vdconsole_pulse` path is unreachable from this guest |

  `CONFIG_STRICT_DEVMEM` blocks `/dev/mem`, so there is no fifth option.

- **THE `waitfor` SELF-TEST PROVES THE FILE EXISTS, NOT THE NODE.** The
  buildfile's `waitfor /dev/latch/feedback 4` is a self-test with a
  measured contract: it opens the node with the hypervisor's
  `_IO_XTYPE_READCOND`, DATA ONLY at offset 0, `_IO_SET_READ_NBYTES`, and
  there is **no `ENOSYS` fallback** — so the probe that passes is the
  probe that exercises the real read path. The rule it encodes is
  **"node exists ⇒ file exists at its final size"**, which is exactly the
  property the VM start depends on: `latch_fb_sink` CREATES the file
  BEFORE it registers its nodes, and the nodes are registered BEFORE the
  lifecycle daemon starts the hypervisor.

- **THE CONSOLE CAN BE THE FEEDBACK PORT, AND THE GUEST CANNOT TELL.**
  The guest's PL011 names follow the **driver's probe order**, not the
  qvmconf's declaration order (see the `ttyAMA0`/`ttyAMA1` reversal
  above). A feedback channel delivered on a console therefore arrives
  mixed with the guest's own diagnostics, and the host cannot separate
  them. That is one more reason the transport is a file.

- **THE GUEST'S PAGE CACHE HID EVERY UPDATE, AND `O_DIRECT` IS REFUSED
  WITH `ENOTDIR`.** With a plain `O_RDONLY`, the guest's own page cache
  answered every poll from the FIRST read: 600 buffered `pread64`s over
  12 s returned the identical CRC-valid frame (seq 74 → 74) while the
  host wrote dozens of verdicts into the very same sector. The device
  was right, the address was right and the frame was valid — only the
  **FRESHNESS** was missing, and a channel that cannot show a change is
  not a channel. Two fixes, both required:
  - an `O_DIRECT` open is attempted first — and the guest's `O_DIRECT`
    open of `/dev/vda` is **REFUSED WITH `ENOTDIR` (20)**, so the
    buffered path is what actually runs;
  - `sys_fadvise64(fd, 0, 0, POSIX_FADV_DONTNEED)` (AArch64 syscall 223)
    before **every** buffered read. Measured: `ferr=0` and the updates
    become visible.

  The report carries `dir=`, `derr=`, `ferr=` and `rerr=` so a freshness
  failure is attributable rather than mysterious. **Note that the
  freshness rule is a MACRO and not a `static inline` function:** a
  `static inline` helper changed the W4 guest's compiled binary, and the
  W4 initrd's SHA-256 is the zero-regression witness for the transport
  work.

- **THE MAILBOX RING MUST BE A WHOLE NUMBER OF FRAMES.** `FB_RING_BYTES`
  was 4096 with a 28-byte frame, and 4096 = 146 × 28 **+ 8** — so the
  147th enqueue's `memcpy(&ring[4088], frame, 28)` ran **20 bytes past
  the end of `ring[]`**. Proven byte-for-byte on the target:
  `published=0xC61A88B2` was the frame's own CRC32, `queued=9599862` was
  frame bytes 16..19, the ring's `tail` had been overwritten with the
  epoch `0xa5a5a5a5`, and `file_writes` froze at exactly **147**. The
  fix is `FB_RING_BYTES (146u * FB_FRAME_SIZE)` plus
  `_Static_assert((FB_RING_BYTES % FB_FRAME_SIZE) == 0u)`. **The rule is
  general: a byte-sized ring whose length is not a multiple of the
  record size overruns on the first full cycle, and the symptom is a
  corrupt counter that looks like a protocol bug.**

- **THE VERDICT FILE IS WRITTEN *BEFORE* THE FRAME IS MIRRORED INTO THE
  MAILBOX.** The sink published to the file only *after* `fb_enqueue()`
  succeeded, so a full mailbox starved the transport — the one channel
  the supervisor needs to answer the guest. The order is now
  `fb_publish_to_block(frame)` → `g_fb.published++` → `fb_enqueue(frame)`,
  and the mirror's `EAGAIN` is counted as a drop but **never** returned
  as a failed publish. The status line reports `dropped=`, not
  `refused=`.

- **THE QNX CONSOLE ENDS ITS LINES WITH THREE `\r` AND A `\n`.** A
  line-anchored regex over console output — `[FBPROBE][^\r\n]*\r?$` —
  **never matches**, and the harness then reports "the guest never sent
  the marker" for a guest that sent it perfectly. The marker parser must
  tolerate the extra carriage returns, and completeness must be judged by
  the CENSUS (a contiguous `p0..pN` / `e0..eN` run that finishes on the
  highest index), not by the end of the line.

- **THE CONSOLE DRAIN BEFORE THE SESSION OPENS IS 1700 ms, AND IT IS
  TIED TO THE PLAN'S OWN COST BY A GATE.** The rule from §4a — "the
  console must be quiet BEFORE the supervised window opens" — applies
  here too, and `tools/consistency_check.py` fails the build when
  `LATCH_GOVERNOR_CONSOLE_DRAIN_MS` is shorter than the measured cost of
  the plan it is protecting. Grow the plan and the wait has to grow with
  it.

- **A `CLONE_THREAD` CHILD'S STACK POINTER MUST LEAVE A MARGIN *ABOVE*
  ITSELF.** The kernel sets the child's stack pointer to `newsp`
  **EXACTLY** (`kernel/fork.c`: `childregs->sp = stack_start`), and the
  compiler gives that entry point a FRAME it **SHARES with the parent** —
  so the callee-saved spill slots sit at **POSITIVE offsets from SP**,
  not below it. Measured on the QEMU AArch64 target with the Linux 6.12
  guest (2026-11-27): with the child's stack pointer at the TOP of its
  static array, and the array's top at the end of the ELF's RW segment
  (`__bss_end__` = 0x432000), the child's **FIRST store** —
  `stp x19, x20, [sp, #16]`, i.e. 0x432010 — was in the first unmapped
  page above the image. The child died with SIGSEGV and, because it is a
  thread of PID 1, the whole init group went down with it: *"Kernel
  panic - not syncing: Attempted to kill init! exitcode=0x0000000b"*.
  The symptom is a kernel panic with **no fault address and no oops**,
  because a user-space fault in a thread of PID 1 is delivered as a
  signal and the group's death takes the panic path. **Put the child's
  stack pointer BELOW the top of the mapping, with a margin of at least
  four times the frame size, and keep the margin INSIDE the mapped
  array.** (`LATCH_FB_STACK_SLACK`, 4 KiB.)

  While measuring this: **arm64 DOES select `CONFIG_CLONE_BACKWARDS`**
  (`arch/arm64/Kconfig:126`), so the kernel's signature is
  `clone(clone_flags, newsp, parent_tidptr, tls, child_tidptr)`. An
  earlier note in the guest source claimed the opposite and was wrong.

- **THE SUPERVISOR PUBLISHES ITS OWN VERDICTS, AND THE VERDICT
  VOCABULARY IS CLOSED.** The W5 profile has **no `latch_fb_pump`** — the
  only thing that writes the verdict file is the TRUSTED SUPERVISOR, via
  `latchd -f /dev/latch/feedback_pub`. The publisher is **OFF by
  default**, its failure is **NOT fatal** (the supervisor's own dead-man
  is the fail-closed path; the feedback channel is advisory), and its
  writer thread runs at **SCHED_FIFO 40** — below the safety core (63),
  above the actuator worker (20) — on a node opened
  `O_WRONLY|O_NOCTTY|O_NONBLOCK`, with a bounded 50 × 20 ms EAGAIN
  retry. The tick's publish is a **memcpy and a signal**, nothing else.

  A verdict is published **only** for a `GOVERNOR_WIRE_CMD_V2` motion
  proposal **from the session owner with a valid bound epoch**. A
  heartbeat, a shrink request, a foreign session or a spent epoch gets
  **silence** — a verdict that answers nothing is a lie. The verdict is
  **ACCEPT** iff `gov_frame_accepted && st->mode == LATCH_MODE_HP`: a
  supervisor that has failed closed into HOLD or HOME is not following
  anybody, and saying "accepted" to a proposal that was silently not
  applied would be a lie the guest would act on.

  The vocabulary is `ACCEPT 0x01`, `REJECT 0x02`, `TIMEOUT 0xFF`, and an
  **unknown verdict is `-EBADMSG`** on the host and `LATCH_FB_EVERDICT`
  in the guest — "I did not understand" is **never** read as "yes". The
  host and the guest are two implementations of one protocol and the
  numbers are gated to be identical.

- **A ZERO-REGRESSION WITNESS IS THE `init` BINARY, NOT THE INITRD.** The
  W4 and W5 witnesses are the SHA-256 of the **`init` binary inside** the
  initramfs (`f0c51a86…` and `80a96b2e…`), because that is the artefact
  whose behaviour the transport work could change; the **container** is a
  gzip of a cpio of that binary plus four empty directories, and its
  digest is a different number. Comparing the container's digest against
  the binary's witness says "the tree changed" when the tree did not —
  and the panic that follows ("the transport regressed!") sends you
  hunting a defect that is not there.

  The way to tell them apart is to look at what the digest covers:

  ```bash
  # the CONTAINER (this is what git tracks for the legacy guest):
  sha256sum guest/linux-guest.initrd
  # the BINARY inside a profile's initramfs:
  mkdir -p /tmp/x && (cd /tmp/x && zcat qnx/build/governor-linux-guest-feedback.initrd \
      | cpio -idm --quiet) && sha256sum /tmp/x/init
  ```

  The legacy container is `1db472e7…` and the plain GOVERNOR container is
  `224eaf01…`; the W4 and W5 **binaries** are `f0c51a86…` and
  `80a96b2e…`. All four are unchanged by the U-4 work.

- **A COMPILER BARRIER IS NOT A MEMORY BARRIER, AND THE GUEST HAS TWO
  CORES.** The GOVERNOR qvmconf gives the guest **two** vCPUs —
  `_cpu-2` and `_cpu-3`, each bound to its own single-CPU cluster
  (`qnx/latch_qemu_governor.qvmconf`) — so the verdict watcher and the
  main thread really can be running on DIFFERENT cores at the same
  time. AArch64 is **weakly ordered**: a store can become visible to
  another core before an EARLIER store of the same program has become
  visible, and two loads can be reordered with respect to each other.

  The W5 code used to order the watcher's words against the main
  thread's with

  ```c
  static inline void fb_barrier(void) {
      __asm__ volatile("" ::: "memory");
  }
  ```

  That stops the COMPILER from reordering the accesses and does
  **nothing for the CPU**. Two consequences, both real: the watcher's
  summary stores (PLAIN memory, not even `volatile`) could become
  visible *after* the `volatile` flag store that announces them, so the
  main thread could read a **half-updated** summary; and the two
  sequence-number stores could become visible in the OPPOSITE order, so
  the watcher could read `cmd_seq = N` together with `seq_sent = N-1`.
  The guest's own comment claimed the opposite — *"a fold that saw
  `cmd_seq = N` is guaranteed to see `seq_sent >= N`"* — and a compiler
  barrier did not deliver that guarantee on weakly ordered hardware. A
  verdict discarded as stale by that read is a verdict the guest never
  acts on.

  **A `volatile` ACCESS IS NOT AN ATOMIC OPERATION.** In the C11 model
  `volatile` constrains the *compiler*; it does not create a
  synchronises-with edge, so a fence-based handshake built on
  `volatile` alone orders nothing. The protocol's accesses go through
  `__atomic_store_n` / `__atomic_load_n` (with `__ATOMIC_RELAXED`, so
  each is still ONE `str`/`ldr` on AArch64) and the fences carry the
  ORDERING.

  **MEASURED, on this tree, with the SHIPPED header compiled for
  AArch64** (`-ffreestanding -O2 -S`):

  | compiler | a RELEASE accessor | an ACQUIRE accessor |
  |---|---|---|
  | `aarch64-linux-gnu-gcc` | `dmb ishld` + `dmb ishst` | `dmb ishld` |
  | `clang --target=aarch64-linux-gnu` | `dmb ish` | `dmb ishld` |

  Both are CORRECT, and the difference is worth knowing: gcc emits the
  **narrowest** domain that does the job (`ishst` orders stores, `ishld`
  orders loads), while clang emits the full `ish` for a release. The
  gate accepts either shape — `ishst` or `ish` for a publishing
  accessor, `ishld` or `ish` for a consuming one — and REJECTS the
  wrong direction, because `ishld` does not order a store and `ishst`
  does not order a load.

  **AN INSTRUCTION-LEVEL PROOF NEEDS AN INSTRUCTION-LEVEL TOOL, AND
  ONE OF THE TWO ROUTES NEEDS NO SYSROOT.** `clang
  --target=aarch64-linux-gnu -ffreestanding -S` works with **nothing
  installed**: clang carries its own freestanding headers, so no
  sysroot and no cross-toolchain package are required. That is why the
  gate can run on the CI runner image (which carries clang 16/17/18)
  without an `apt-get install` step. The other route,
  `aarch64-linux-gnu-gcc`, is the cross compiler this repository
  already needs for `make guest-initrd`. **If neither is present the
  gate FAILS** — "the instruction-level proof was skipped" is a hole in
  the proof, and this repository's rule is that a skipped check is a
  failure, not a warning.

  The general shape, and it is the same rule the evidence index
  follows: **a source-level "there is a fence" is a CLAIM; the
  generated assembly is the EVIDENCE.** A compiler barrier produces no
  instruction at all, so the source can read "fence" while the CPU is
  told nothing — and on a two-core guest, that is the whole defect.

- **TWO COMPILERS SPELL THE SAME ASSEMBLY DIFFERENTLY, AND A GATE THAT
  HAS ONLY EVER SEEN ONE SPELLING HAS ONLY EVER BEEN TESTED AGAINST
  ONE SPELLING.** Measured on 2026-11-28, while chasing a CI failure
  for the NEW-6 gate: the gate compiled the shipped header for AArch64
  and read the `dmb` out of the generated assembly, and it was **green
  on the workstation and RED on the runner**. The runner image carries
  clang and NOT `gcc-aarch64-linux-gnu`, so the workstation had
  exercised the **gcc** route and the runner exercised the **clang**
  one — and the parser that attributed the assembly to a function
  recognised only gcc's spelling.

  The two conventions, measured on this tree with the SHIPPED header:

  | | gcc (`aarch64-linux-gnu-gcc`) | clang (`--target=aarch64-linux-gnu`) |
  |---|---|---|
  | the function's TYPE directive | `.type NAME, %function` | `.type NAME, @function` |
  | the function's LABEL | `NAME:` | `NAME: // @NAME` |
  | the function's SIZE directive | `.size NAME, .-NAME` | `.size NAME, .Lfunc_endN-NAME` |

  Two details are worth writing down because both would bite again:

  - **ON AArch64, GAS's COMMENT CHARACTER IS `%`, NOT `@`** — so gcc
    writes `%function` there, while clang writes `@function`. A parser
    that looks for `@function` finds gcc's functions to be untyped.
  - **CLANG PUTS A COMMENT AFTER THE LABEL.** `NAME: // @NAME` is a
    label with a trailing comment, not a malformed label, and the
    comment is part of clang's convention rather than noise.

  The fix is not "accept more spellings until the gate goes green"; it
  is to make the gate **run EVERY compiler route that is available**
  rather than the first one that answers, and to parse the function
  boundaries out of the `.type`/`.size` **directives** — which the two
  compilers agree on — with the label convention as the fallback. Now
  every machine that has BOTH compilers proves BOTH conventions on
  every run, and the runner's single-compiler route is no longer the
  only spelling anybody ever sees.

  **THE GENERAL RULE: A GATE THAT CONSUMES A TOOL'S OUTPUT IS TESTED
  AGAINST EVERY SPELLING OF THAT OUTPUT THE TOOL CAN PRODUCE — OR IT IS
  TESTED AGAINST THE ONE SPELLING THE TESTER HAPPENED TO OWN.** The
  symptom is always the same: green here, red there, and the diff is
  one line of formatting. The CI failure was worth a commit of its own
  precisely because the class is not "one regex was wrong" but "the
  proof had only ever been run against one of its two inputs".

  **AND THE INSTRUCTION-LEVEL HALF NEEDS A MUTATION OF ITS OWN.** Every
  other NEW-6 mutation removes or misplaces the fence in the SOURCE, so
  the source-level half catches them all and the "this accessor compiles
  to NO `dmb`" branch had no mutation of its own — which would have
  left it free to be dead code. The mutation that closes the hole puts
  the fence in a branch the compiler proves unreachable: the source
  still says "fence", the source-level half still sees a release fence
  before the store, and the generated assembly has **no `dmb` at all**.
  Only reading the assembly can catch it.

### 4d. Facts about the DECISION-LATENCY MEASUREMENT (U-4)

These were measured on the QEMU AArch64 target on 2026-11-27. Each one
cost a boot cycle or a failed calibration run; read them before changing
the measurement.

- **AN EMPTY PROPOSAL QUEUE IS A JERK, NOT A PAUSE.** The supervisor's
  kinematic model carries three quantities: the position, the velocity (the
  last applied step) and the acceleration (the change of the velocity). Its
  **jerk** limit (`envelope.j_max` = 20 mrad/tick³) is checked against the
  **difference of two consecutive accelerations**. Now consider a tick that
  finds the proposal queue **EMPTY** while the plant is moving: the
  supervisor applies no motion that tick, so the applied velocity is 0 and
  the acceleration becomes `-v`. The **next** command then has to satisfy

  ```
  jerk = a_step - a_cur = a_step + v  <=  j_max
  ```

  and with `v` at the envelope's `v_max` (25 mrad/tick) and `a_step` up to
  10, that is ~35 — **above `j_max`**. Measured on the target: the
  supervisor **refused** the command, latched `LATCH_FAULT_RATE` (0x0080),
  dropped to HOLD, and the ladder ratcheted all the way to LATCH. **The
  supervisor's behaviour here is fail-closed and CORRECT.** The fix belongs
  in the **WORKLOAD**, not in the safety logic — this is the same lesson as
  §4a's "when a safety counter is wrong, suspect the data path first", one
  level up.

- **THE SETTLING STAIRCASE, AND WHY IT HAS NO GAP.** The soak's measured
  phase is a HOLD at 100 mrad, and to get there the plant has to MOVE. So
  it is walked up on a **staircase**: each command advances the target by
  `LATCH_GOVERNOR_SOAK_SETTLE_STEP_MRAD` (5 mrad), and the commands are
  sent **back-to-back at the same rate as the measured window**. The
  targets are **absolute**, so the plant is never more than one step behind
  and its velocity never exceeds the step; the acceleration is the change
  of that velocity, so it stays inside the step; and the worst-case jerk
  **after an empty tick** is `2 × step = 10 ≤ j_max = 20`. Then 200 HOLD
  commands let the plant come to rest.

  The obvious alternative — a settling **gap** of heartbeats between the
  steps — was **rejected by reasoning and measurement**: the gap is a
  **SILENCE**, the signed lease is **100 ticks (~100 ms)**, and a guest's
  sleep is only as accurate as the host's scheduler, which under TCG is not
  a promise. Sending the steps back-to-back removes the question: there is
  no gap for the dead-man to count.

- **A HARNESS MUST DECIDE "IS THE GUEST ALIVE?" FROM THE LEASE AGE, NOT
  FROM A COUNTER.** The naive observable — "the proposal counter advanced
  since the last poll" — is **wrong**, and it is wrong in the direction
  that turns the supervisor's **CORRECT** fail-closed behaviour into a
  false failure: the counter advances for the frames that arrive *between*
  two polls, so a poll that lands after the guest has already stopped
  still shows a counter that moved. The supervisor had, by then, done
  exactly what it is supposed to do (the lease expired, the ladder demoted
  one rung, and after five expiries it latched) — and the harness called
  that a workload defect. The honest observable is the **lease age**: the
  number of supervisor ticks since the session owner last sent a frame.
  It is 0–4 while the guest is streaming and it grows without bound once
  the guest stops, so it says whether the producer was alive **at the
  instant of the poll**. The predicate is

  ```python
  live = lease_age is not None and lease_age <= LIVE_LEASE_AGE_TICKS  # 50 = half the lease
  ```

- **THE SOAK MUST ALSO ASSERT ITS OWN WORKLOAD.** The harness checks that
  the plant stood at **100 mrad with velocity 0** on every live sample,
  and that the rung was **HP** throughout the streaming window. Without
  that, the phrase "decision latency under load" would mean something the
  report does not say.

  The harness's first sample lands **~12 s after the guest's plan marker**
  (measured: tick 21,780 at the first poll), and the guest's settling
  staircase plus its rest window is **~250 ms** after a **1,700 ms** drain
  — so the first poll is **~10× past** the settling window. A poll that
  landed inside the staircase would fail the assertion loudly and name the
  angles it saw, which is a diagnosable failure rather than a silent one;
  but the margin is the reason the workload check can be a strict
  equality and not a tolerance.

- **THE GUEST ABORTS BEFORE THE SESSION OPENS IF IT CANNOT BE PACED.** The
  pacer is deadline-based on the guest's own `clock_gettime(CLOCK_MONOTONIC)`
  (AArch64 syscall 113). If that clock reads 0, the soak prints
  `[LATENCY] ABORT: the guest monotonic clock is unavailable, so the soak
  cannot be paced` and stops **before** the session opens — the abort is
  visible on the console and costs the dead-man nothing. The harness
  recognises the marker and fails fast instead of burning the whole budget.
  A soak that cannot be paced is not a measurement; it is a random-length
  run.

- **THE HISTOGRAM SAMPLES EVERY TICK, INCLUDING THE PRE-SESSION IDLE
  PATH.** The legacy `Decision Latency` telemetry is deliberately **not**
  updated from the idle path — changing it would break the `last`/`max`
  pair the README and the archived status files are bound to. The
  histogram is **additive**: two of them, `hist_decision` (ticks that
  dequeued a proposal) and `hist_idle` (ticks whose queue was empty), plus
  `samples_motion`. A supervisor that only ever measured its idle path
  would have produced a much smaller number, which is exactly why the idle
  path is counted separately rather than folded in.

- **A PERCENTILE FROM A HISTOGRAM IS A BUCKET RANGE.** The histogram has
  112 buckets: the **exact** cycles 0..63, and above that three sub-buckets
  per octave — a **25 % resolution**. The `min`/`max` figures are **exact**,
  because they are tracked separately from the histogram. Say which one you
  are quoting.

- **A MEASUREMENT IMAGE MUST NOT CARRY A LOGGER.** The measurement image
  (`qnx/latch_qemu_latency.build`) is the GOVERNOR profile **minus**
  `latchlog`: `latchlog` polls the supervisor every 100 ms, dumps the
  event ring and the tape, and writes every tick to a CSV — over a
  35-minute soak at 1 kHz that is ~2 million CSV rows and a continuous
  background reader of the very state the measurement is about. The
  measurement image also starts `latchd` with **no `-f`**: the advisory
  feedback publisher would be another concurrent writer of the supervisor's
  own state. Everything else — the signed contract and its sidecar, the
  compiled security policy, the qvmconf with its static vCPU pins — is the
  GOVERNOR profile's, **verbatim**.

- **`mkifs` DOES NOT SUBSTITUTE ENVIRONMENT VARIABLES INSIDE `[+script]`
  BLOCKS.** Variables work only in **file entries** like `${GUEST_IMAGE}`
  and `${GOVERNOR_GUEST_INITRD}`. A `${...}` inside a `+script` block is
  copied literally into the image.

- **THE PLAN MARKER IS STRINGIFIED FROM THE MACROS, SO IT STATES THE
  ACTUAL BUILD VALUES.** `LATCH_STR(LATCH_GOVERNOR_SOAK_TARGET_HZ)` is
  what the harness reads back, and the harness checks it against
  `LATENCY_QEMU_EXPECT_HZ` / `_EXPECT_DURATION_MS`. The macros therefore
  carry **no `u` suffix** (the suffix would show up in the printed text as
  "900u Hz"), and the Makefile's `SOAK_TARGET_HZ` / `SOAK_DURATION_MS`
  defaults are gated to agree with the source's — otherwise the marker
  would state a rate the build does not use.

- **A GENERATED EVIDENCE FILE NEEDS A GATE THAT PROVES IT IS STILL WHAT
  ITS GENERATOR PRODUCES — AND A MEASUREMENT FILE CANNOT BE RE-RUN TO
  PROVE IT.** `docs/evidence/governor/LATENCY.md` cannot be reproduced by
  re-running its capture: that is a **40-minute** measurement, so a CI job
  will never regenerate it, and a gate that re-runs it is a gate nobody
  runs. The file therefore carries the **target's own report VERBATIM**,
  and the generator's body is a **pure function of that report**, so the
  archived file can be re-derived from it in a second and **DIFFed**.

  The defect this catches was **real, and it happened here**: the
  generator's percentile regex stopped before the figure's closing
  parenthesis, so the archive's summary lines read
  `[160, 192) cyc ([2560, 3072) ns` — an **unbalanced** figure — while the
  raw report underneath them read
  `[160, 192) cyc ([2560, 3072) ns)`. The truncated figure also flowed
  into the evidence **index**, which derives its U-4 row out of the
  summary, so one regex error reached two files and neither looked wrong.
  **The summary of a measurement is a claim about the measurement, and it
  has to be machine-checked against it.**

  The rule generalises: **a generated artefact that cannot be re-run must
  carry its own input**, so that the generator's output can be re-derived
  and diffed. That is the same trick the evidence index uses (it is
  regenerated into a scratch copy and diffed), applied to a file that is
  too expensive to regenerate from scratch.

  The gate normalises the two lines that are not in the report — the
  **date** and the **host** — because the archive is generated on one
  machine and checked on another. Everything else must match **byte for
  byte**.

- **A TCG MEASUREMENT MUST NOT SHARE THE HOST WITH A CPU-HEAVY JOB.**
  The first full soak **passed** (2,129,049 ticks, **0** ring drops). The
  re-run, with the *same* code and the *same* image, **failed** with
  **972 dropped frames** — because the 67-mutation battery was running
  **at the same time**. The battery runs the whole consistency checker
  **67 times** and copies the entire tree each round, and under TCG the
  guest Linux, the QNX host and `latchd` all share the host's cores.

  The failure mode is the interesting part: it is **not** a latency
  figure that got worse, it is the **producer outrunning the consumer**.
  The guest's 900 Hz stream fills the 256-frame proposal ring faster than
  the supervisor's 1 kHz tick drains it, and a full ring **drops** frames.
  So host load does not merely add noise to a TCG latency measurement —
  it can break the **workload** the measurement is about.

  **The rule: run a measurement on an otherwise idle host, and do not
  start a build, a test battery or a capture while it is in flight.**
  The calibration runs and the first full soak were both done with
  nothing else running, and both were clean.

- **A RATE LIMITER MUST KEEP THE RATE *AND* BOUND THE CATCH-UP.**
  Measured on the QEMU AArch64 `virt` target (2026-11-27): a soak with
  the **same** code and the **same** image failed with **186 dropped
  frames**, and the drop was **one abrupt event** — 0 drops, then 186 in
  a single poll, then frozen for the rest of the run. The cause was not
  host load (there was none): it was the soak's own **pacer**.

  The pacer advanced its deadline by one period and then, if the guest
  had been starved past that deadline, sent the next frame
  **immediately** and left the deadline **behind** `now`. That is a rate
  limiter that **accumulates credit**: every missed period became a frame
  owed, and the producer paid the whole debt back in **one burst**. A
  ~0.5 s host stall left the producer ~450 frames behind, and the
  catch-up burst put **255 frames into the supervisor's 256-frame
  proposal ring** and dropped **186** of them.

  The stall was the **host's** — the supervisor's own WCET-overrun
  counter jumped by **99** in the same window, against a background of
  about **6** — but the **burst** was the **producer's own**, and it
  broke the very workload the measurement is about. A host stall is the
  host's problem; the producer must not convert it into a burst.

  **The first fix was wrong in the other direction, and the measurement
  caught it.** Dropping the credit on *any* lateness removes the burst
  (2 frames) but **costs the rate**: the guest's own scheduling jitter
  puts it late about half the time, every late frame then costs a full
  period, and the measured rate fell from **901/s to 610/s** — a flat
  32% loss, visible in the archive as a stream at 610 proposals/s under
  a "900 Hz" workload line. The measurement still *passed* its own
  criteria (0 drops, a peak backlog of 4), which is exactly why the
  rate has to be read out of the report and not assumed from the
  build's constants.

  **WHY THE GUEST IS LATE ALL THE TIME.** The guest's per-frame cost is
  ~550 µs, but its `nanosleep` **wake overshoots by more than a whole
  period** under TCG (~1.7 ms), so the guest is ~1.02 periods behind its
  own schedule *by construction*. It can only hold the target rate by
  sending **two or three frames back-to-back** and then sleeping to the
  grid — which is the OLD pacer's regular pattern, and the reason its
  peak backlog was 72. A pacer that forbids back-to-back frames
  therefore caps the rate at ~1/(550 µs + 1.1 ms) ≈ **600/s**, whatever
  the target says.

  **The rule, in one sentence: the producer may fall at most the LAG
  ALLOWANCE behind its own schedule, and it keeps its grid.** Inside the
  allowance (ordinary jitter) → **keep the grid**, and the frame that is
  due goes out immediately. Outside it (a host stall) → **drop the
  missed deadlines** and resume from *now*. The checkable form is
  `now - latch_soak_next_deadline(...) <= LATCH_SOAK_MAX_LAG_PERIODS *
  period` for every input.

  The allowance is **4 periods**, and that is not a guess: the guest's
  measured normal lateness is ~1.02 periods, so 4 is ~3× the ordinary
  jitter, and the catch-up it permits is a handful of frames against a
  **256-frame** ring. An allowance of **1** period is the first fix's
  value and collapses the rate to 646/s.

  All four pacers, measured on the same target with the same guest:

  | pacer | rate during the stream | peak backlog | catch-up after a 0.5 s stall |
  |---|---:|---:|---:|
  | keep the grid, catch up without limit | 901/s | 72 | **~450 frames → 186 DROPPED** |
  | drop the credit on any lateness | 610/s | 4 | 1 frame |
  | allowance of 1 period | 646/s | 4 | 1 frame |
  | **allowance of 4 periods** | **899/s** | **7** | **~8 frames** |

  The pacing decision therefore lives in a shared, host-testable header
  (`guest/latch_soak_pace.h`), the behavioural proof is
  `qnx/latch_soak_pace_test.c` (15 checks, in `make check-governor` and
  in CI), and it is proved **non-vacuous in EVERY direction**: the same
  test fails 5 checks against the original pacer, 4 against the
  rate-killing one, and 2 against a one-period allowance.

  Three measurement rules fall out of this. A burst check has to count
  the frames in a **sub-window** after the stall — the **total** frame
  count does not discriminate, because a pacer that accumulates credit
  catches up and delivers the same total, just in a burst. **The
  achieved rate is a result, not an input**: the archive must carry it,
  because a rate limiter that is "correct" on paper and 32% slow on the
  target has changed the workload the measurement is about. And **the
  rate has to be read over the STREAMING WINDOW**: a short calibration
  averages the guest's rate over the whole harness window, including the
  tail after the guest stops, and reports a number (749/s) that the
  per-poll rates (898–899/s) contradict.

- **A MEASUREMENT MUST CHECK THE RATE IT CLAIMED, OR IT MEASURED
  SOMETHING ELSE.**
  The third rule above was a *measurement* rule, and the lesson from it
  is general enough to be its own: **the achieved rate is a RESULT, and a
  result has to be CHECKED against the claim it is compared to.**

  The soak's workload is "a 900 Hz producer". The harness checked that
  the producer kept the supervisor fed (0 ring drops), that the backlog
  stayed small, that the rung was HP throughout, that the plant stood
  at 100 mrad with velocity 0, and that the sample floor was met. It
  did **not** check the rate — and so a run that produced at **610/s**
  under a "900 Hz" workload line passed **every** one of those criteria.
  The archive would have carried a measurement of a 610 Hz workload
  under a heading that said 900 Hz, and nothing in it would have looked
  wrong.

  The fix is the same shape as the rest of this repository's rules: the
  decision is a **pure function** (`rate_verdict()` in
  `tools/verify_latency_qemu.py`), the consistency checker **imports and
  exercises it** against the rates that were measured on the target — the
  two that must be accepted (897.6/s, 901/s) and the two regressions
  that must be rejected (646/s, 610/s) — and the harness calls it on the
  measured rate before it declares the run good. The band is **±5%**:
  the measured rate is within 1% of the target, and the two
  regressions are 28% and 32% out, so the band separates them
  decisively while leaving the TCG host's jitter room. A gate that
  cannot fail is a gate that proves nothing, so the band is capped at
  **10%** by the consistency checker — a wider band would let a run at
  two thirds of the declared rate pass, which is exactly what happened.

  The rate is read over the **STREAMING WINDOW** — the samples whose
  lease age says the producer was alive — and the report carries **two**
  rates, because they are not the same number and confusing them is
  how the bug hides:

  | | a 60-second calibration | the 35-minute soak |
  |---|---:|---:|
  | `guest proposals/s` (the whole harness window) | 749/s | 887/s |
  | `producer rate` (the streaming window) | 897/s | 895/s |

  The whole-window rate is diluted by the tail after the guest stops, so
  it is a figure about the HARNESS, not about the workload. The
  streaming-window rate is the figure about the workload, and it is the
  one the band is checked against.

  The general shape: **when a measurement's own criterion is a NUMBER,
  the number has to be measured and checked — not inferred from the
  build's constants.** "The guest was built for 900 Hz" is a fact about
  a macro; "the guest produced 898 proposals/s" is a fact about the
  target. The first is what the plan says; the second is what happened.

- **A FAILING CAPTURE MUST KEEP ITS OWN TRANSCRIPT.** The failed re-run
  printed *"the failing run's own transcript is at …"* — and the cleanup
  had **already deleted it**, because the scratch directory was removed
  in a `finally` that ran on the failure path too. The message was a
  dead link, and the price of the next diagnosis would have been another
  forty-minute measurement. The five capture scenarios now remove the
  scratch directory **only on success** (`scratch_cleanup(tmp, ok)`), and
  a failing run says where its evidence was kept.

### 4e. Facts about the CI JOB ITSELF

These were measured on 2026-11-27, while diagnosing the red CI run
`45980130747` (sha `9f0d7b9`). They cost a push-and-a-cycle each; read them
before diagnosing a red job.

- **THE JOB'S DURATION IS A DIAGNOSTIC, AND "EXIT CODE 2" IS NOT A
  COMMAND.** Measured on this workstation: the consistency check takes
  **0.74 s** and the mutation battery **12.2 s**. The failed job took
  **26 s in total** — which, against those two numbers, leaves about
  **two seconds** for the step that failed. The failing step ("Run
  200-Tick End-to-End Pipeline & Second Plant Tests") indeed took **1.0 s**,
  and **GNU make exits with status 2 whenever ANY recipe fails** — so
  "exit code 2" says only "a recipe failed"; it does NOT mean the second
  command failed, nor that the failing recipe's own exit code was 2. The
  per-step timestamps are readable from the public API
  (`…/actions/jobs/<id>` → `steps[].started_at` / `completed_at`), and they
  are the cheapest way to tell an early failure from a late one.

- **THE COMMITTED TREE PASSES THE JOB IN A CI-FAITHFUL CONTAINER.** Built
  and measured: `ubuntu:24.04` + **gcc 13.3.0** + **GNU make 4.3** +
  **Python 3.11.18** (the CI's exact toolchain), the workflow's `run:`
  blocks extracted from the YAML with the same parser the local runner
  uses and executed **in order** with `bash -e` from the workspace root,
  with `CI=true` and `GITHUB_ACTIONS=true` set. Result: **18/18 green**.
  So a red job on the runner is **not** proof that the tree is broken — and
  the local runner's green result is **not** proof that the runner is happy
  either. Both are evidence; neither is a verdict.

- **A gcc-13 CONTAINER REPRODUCTION IS ONLY A REPRODUCTION IF IT REBUILDS
  FROM SCRATCH.** The first attempt copied a tree whose `qnx/build/`
  already held objects compiled by Fedora's gcc 16.2, so **gcc 13 never
  recompiled the new code at all** and the "PASS" proved nothing about the
  compiler the CI uses. The reproduction has to start from a pristine
  `git clone` (which carries no `build/` directory, because it is
  gitignored) and copy THAT into the image. **A reproduction that reuses
  somebody else's artefacts reproduces nothing.**

- **"THE CI WAS GREEN" IS A STATEMENT ABOUT A SHA, NOT ABOUT THE BRANCH.**
  The last **green** CI run was sha `4627040`. The commit after it
  (`2eba17b1`, the W4/W5/W6 work) failed at **step 3**, so **the tree that
  followed it never reached step 9 in CI at all** — and every later claim
  about "CI is broken" was really about a step that had not run yet. Check
  which sha the last green run belongs to before blaming a commit for a
  red job.

- **THE PUBLIC API IS BLIND TO THE JOB'S LOG BUT NOT TO ITS VERDICT.** The
  run's and job's `conclusion` and every **step's** conclusion are public,
  and so are the job page's **annotations** (the web page carries "Process
  completed with exit code 2" for a non-admin, even though the log itself
  403s). The **artifacts** API answers 200 unauthenticated, and the
  **step summary** is rendered on the job's public page. Those three
  channels are why the workflow now wraps every step in
  `tools/ci_step.sh` (§3): a red job has to be diagnosable by somebody who
  is not the repository's administrator.

- **GITHUB KEEPS ONLY THE FIRST TEN ANNOTATIONS OF A STEP — AND THE
  INTERESTING ONES ARE AT THE *END*.** Measured on run `45988680440`
  (2026-11-27): the wrapper raised one `::error::` annotation per
  transcript line (41 of them) and the job page showed **"10 errors and 1
  warning"** — the FIRST ten of the tail, so the `make: ***` error at the
  BOTTOM of the transcript was **silently dropped**. The page's annotations
  are rendered newest-first, which is what makes this so easy to misread:
  the reader sees a plausible-looking block of command lines and concludes
  that the step died at the command in the middle of it. It did not.
  **The tail has to go out as ONE multi-line annotation** (newlines
  escaped as `%0A`, `%` as `%25`), and it has to go out FIRST, because the
  budget is the first ten. One annotation for the whole tail, plus one
  short fallback, is the shape that cannot be truncated.

- **THE JOB'S ARTIFACT IS PUBLIC — BUT NOT THROUGH GITHUB'S OWN URL.**
  `GET …/actions/runs/<id>/artifacts` answers **200** unauthenticated and
  lists the artifact with its size and digest, while the
  `archive_download_url` it hands out answers **401** for a non-admin, and
  the web UI's download paths 404. The third-party proxy **`nightly.link`**
  serves the same ZIP unauthenticated
  (`https://nightly.link/<owner>/<repo>/actions/runs/<run>/<artifact>.zip`).
  Use it to READ a red job's transcript from outside the repository; do
  not make the project depend on it.

- **A FLAKY TEST CAN FAIL ONLY ON A FASTER MACHINE, AND A FIXED-SIZE
  READ WINDOW IS THE CLASSIC WAY TO GET ONE.** The red CI run
  `45988680440` failed in `latch_feedback_pub_test` with *"the node does
  not hold the LATEST verdict"*, and the **publisher was right**: the node
  did hold the latest verdict. The TEST read the node into a fixed
  **4096-byte** buffer and compared the last frame *inside that window*
  with the last frame published — and a frame is 28 bytes, so the window
  holds at most **146** frames, while the number of frames the writer
  thread lands during the burst is a **race**. Measured on this
  workstation the writer lands 18-34 of the 500 burst frames with the node
  on the repository's disk, and 104-132 with the node on tmpfs (the window
  holds the whole file, the test passes); on the runner it landed more
  than 146 (the window held the first 146, the test compared frame 145
  with the last published frame, and failed). The same file had a second
  instance of the same class of defect: `written` is a **cumulative**
  counter, and it was compared against the burst's own size — so on a
  machine where the writer keeps up with every publish, `written` reaches
  501 and the test fails with *"the publisher wrote more frames than it
  was given"*. **A test that addresses data by a fixed-size window, or
  compares a cumulative counter against a partial count, is a test whose
  verdict depends on the machine.** Address the data by **index** (read
  the node's size, then `pread` the frame you mean) and compare
  cumulative counters against cumulative counters.

- **A FLAKY TEST CAN BE REPRODUCED WITHOUT TOUCHING IT, AND THE WAY IS A
  `LD_PRELOAD` SHIM.** The defect above was reproduced with the **shipped
  binary** by making the publisher's hot loop slower: an
  `LD_PRELOAD` library that wraps `pthread_cond_signal` (called only by
  the publisher) to mark the thread and `pthread_mutex_unlock` to sleep
  **after** the real unlock. The delay has to be **outside** the critical
  section: a delay inside it starves the writer thread and makes the
  writer land FEWER frames — the opposite of the runner. With a 0-2 us
  delay the shipped test fails with the runner's exact message; with
  3 us and up it fails with the second message. The fixed test passes at
  every setting, with the node holding 125, 478, 499, 500 and 501 frames.
  **A defect that only appears on a faster machine can be brought back
  to a slow one on purpose.**

- **A REPRODUCTION'S CONTEXT MUST BE A REAL CHECKOUT.** Building the
  faithful container's context with `tar --exclude=…/build` dropped
  **`docs/evidence/build/`**, which is **TRACKED** (two files), and the
  consistency checker correctly failed with *"docs/evidence/README.md is
  NOT what the generator produces"*. The context is now a real
  `git clone` plus the changed files, which is also what the runner
  gets. **Do not filter a checkout by directory name: `build` is
  gitignored in one place and tracked in another.**

### 4f. Facts about the iofunc NOTIFICATION LIST

These were measured by disassembling the installed SDP 8.0 library
(`target/qnx/aarch64le/lib/libc.so.6`) on 2026-11-28. Read them before
touching any `iofunc_notify*` call.

- **THE NOTIFICATION LIST IS SHARED MUTABLE STATE, AND THE LIBRARY
  TAKES NO MUTEX OF ITS OWN.** `iofunc_notify_t` is
  `{ int cnt; struct _iofunc_notify_event *list; }` — a 16-byte element,
  and a resource manager owns an ARRAY of three of them (INPUT, OUTPUT,
  OUT-OF-BAND). The `list` is a singly-linked list of armed events, and
  three library entry points change it:

  - `iofunc_notify()` ALLOCATES an event and LINKS it into
    `nop[index].list`, and writes `nop[index].cnt`;
  - `iofunc_notify_trigger()` / `iofunc_notify_trigger_strict()` walk the
    list, deliver a pulse with `MsgDeliverEvent()`, and UNLINK the
    events they fire;
  - `iofunc_notify_remove()` / `iofunc_notify_remove_strict()` walk the
    SAME list and `free()` the events.

  **MEASURED: none of the five notify entry points calls
  `pthread_mutex_lock`, `pthread_mutex_unlock` or `SyncMutexLock_r`.**
  The library provides NO lock here, so the resource manager has to.

- **THE RACE IS A USE-AFTER-FREE, NOT A LOST COUNT.**
  `iofunc_notify_trigger_strict()` loads the list head with
  `ldr x19, [x23, #8]` (the `list` member at offset 8), follows it with
  `ldr x19, [x19]` (the event's `next` at offset 0), calls
  `MsgDeliverEvent()` and unlinks the event; `iofunc_notify_remove_strict()`
  follows the same chain and calls `free()`. So a trigger that runs
  while a remove is running walks into an event the remove just freed,
  and the two unlinks both write the predecessor's `next` — a node can
  be lost, duplicated, or made to point at itself.

- **NO NOTIFY ENTRY POINT REACHES `iofunc_attr_lock`,** so there is no
  lock-ordering cycle between the attribute lock and the notification
  lock inside the library. **That is not a licence to nest them in the
  resource manager**, though: two locks taken in two different orders
  are a deadlock, and the order is per-resource-manager. LATCH keeps
  them apart by construction (the notify header never mentions the
  attribute lock, and the attribute header never mentions the notify
  lock), and `tools/consistency_check.py` proves it structurally.

- **THE RACE IS LIVE IN `latch_fb_sink.c` AND ONLY THERE.** The sink
  creates its dispatch channel with `DISPATCH_FLAG_NOLOCK` and runs TWO
  dispatch threads on it, so two messages really can be in flight at the
  same time. The WRITE handler's trigger and the READ/close handlers'
  arm and remove run on DIFFERENT threads, and they all touch the same
  node's list. `latchd.c` and `latch_guestd.c` do not use notifications
  at all today.

- **THE ARMED-COUNT CHECK AND THE TRIGGER HAVE TO BE ONE CRITICAL
  SECTION.** `IOFUNC_NOTIFY_INPUT_CHECK(nop, cnt, tran)` reads
  `nop[IOFUNC_NOTIFY_INPUT].cnt` and `iofunc_notify_trigger()` walks
  `nop[IOFUNC_NOTIFY_INPUT].list`. If they were two critical sections,
  a notification could be armed between them and the count the trigger
  used would not be the count the check compared against.

- **`IOFUNC_NOTIFY_INIT(nop)` SETS ALL THREE COUNTS TO `INT_MAX` AND
  ALL THREE LISTS TO NULL,** and that initial armed count is part of the
  node's observable state — `latch_rm_notify_init()` preserves it
  exactly, because changing it changes when the first notification
  fires.

### 4g. Facts about the DOCUMENTATION-CLAIMS gate

These were measured by hand on 2026-11-28, while remediating the v14
P0 documentation drift. Read them before editing a judge-facing
document.

- **A DOCUMENT IS A CLAIM ABOUT THE CODE, AND THE CHEAPEST WAY TO KEEP
  THE CLAIM TRUE IS TO DERIVE IT.** The `verify_documentation_claims()`
  gate in `tools/consistency_check.py` derives every property it
  checks: the LFBK frame size comes out of `qnx/latch_feedback.h`'s
  `LATCH_FEEDBACK_SIZE`; HOMEOSTAT's default-off property comes out of
  `qnx/latchd.c`'s `latch_homeostat_vmax()`; the canonical video plan
  comes out of the documents themselves; the `latchctl` verbs come out
  of `qnx/latchctl.c`'s `strcmp(cmd, ...)` dispatch table. **A gate
  that hard-codes the file list has to be edited every time a file is
  added, and the day it is not edited is the day it stops covering
  anything.** The frame size is the clearest case: the README used to
  call the LFBK frame 24 bytes, which is the CRC's COVERAGE (bytes
  [0..23]), not the frame (28 bytes) — and a reader told the frame is
  24 bytes rejects a valid 28-byte frame.

- **A QUARANTINED ARTEFACT MUST SAY SO IN ITS OWN FIRST LINES.** The
  withdrawal notice used to live in a README *beside* the artefact, so
  the artefact itself — opened on its own, copied into a slide, pasted
  into a review — read like a live measurement. The marker is the
  literal string `WITHDRAWN -- NOT EVIDENCE`, and
  `tools/quarantine_secpol_audit.py` writes it into the archived copy
  **idempotently**: re-running the tool on an archive that already
  carries the banner changes nothing, and re-running it on one that
  lost the banner restores it.

- **A GATE ON A DOCUMENT HAS TO HAVE A MUTATION, AND A DOCUMENT-WIDE
  MUTATION HAS TO SURVIVE A REWORDING.** The D-3 mutation that removes
  HOMEOSTAT from the Devpost submission has to replace EVERY
  occurrence — the heading, the running text and every file name — or
  the document still mentions the module and the gate stays green. But
  pinning the occurrence COUNT turns every harmless rewording into a
  stale mutation, and a stale mutation is a hole in the proof. So the
  mutation tool accepts the count `"all"`: the anchor still has to
  EXIST (otherwise the mutation is stale and the battery fails), but
  its count is not frozen. **A count is a proxy for "this anchor is
  still the one I meant"; where the anchor is a word the document may
  use any number of times, "the anchor is still there" is the real
  property.**

- **THE NARRATION WORD COUNT IS A MEASURED NUMBER, NOT A ROUNDED
  ONE.** The storyboard's ten segments total 155 s and carry **357**
  narration words (the gate counts the `*"..."*` spans in the `| **`
  rows). The script used to say "~365", which the gate's ±15 tolerance
  accepted — and a tolerance is a tolerance, not a derivation. The
  document now states the measured number, and the gate checks the
  first `~N narration words` against the count it measures. **The
  number moves when the narration moves**, so this note carried a
  stale **359** for a while: the approved tagline's rewrite removed
  two words from the script and this file was not updated with it.
  A fact written down in a file nobody measures is a fact that rots
  — the gate measures the script, not this note, so the note needs
  its own re-read.

### 4h. Facts about the PUBLISHER'S PRIMITIVE LIFETIME

These were measured on this tree on 2026-11-28, while remediating the
v14 P0 finding C-3. Read them before touching
`qnx/latch_feedback_pub.c`.

- **ON GLIBC, `pthread_mutex_destroy()` OF A NORMAL MUTEX IS VERY NEARLY
  A NO-OP — SO A USE-AFTER-DESTROY IS INVISIBLE WHEN THE CODE IS RUN.**
  The publisher's `stop()` destroyed its mutex and its condvar, and
  every public entry point used them again afterwards: a `publish()`
  after a stop (to refuse the frame), a `get_status()` after a stop (to
  hand the operator a final snapshot), and a `start()` after a stop (to
  run a new writer thread on the SAME primitives). POSIX leaves the
  behaviour **undefined** after a destroy, but the host test passes
  either way, because glibc's destroy of a normal (non-robust,
  non-error-checking) mutex leaves the object usable by accident.
  **"It happens to work on the library we test with" is not a safety
  argument.** So the rule is enforced **STATICALLY** — in the SOURCE,
  by `verify_feedback_pub_lifetime()` in `tools/consistency_check.py` —
  and the host test is the *behavioural* proof of what the rule
  delivers (a refused publish, a status snapshot and a RESTART all work
  after a stop). A defect that cannot be seen by running the code has to
  be caught by a gate that reads the code.

- **THE SAME IS TRUE OF RE-INITIALISATION.** `start()` used to call
  `pthread_mutex_init()` on **every** start, which is undefined
  behaviour on an already-initialised mutex, and it meant that a
  `publish()` arriving before the first `start()` locked a mutex that
  had **never been initialised at all**. The primitives are now
  **process-lifetime objects**: initialised EXACTLY ONCE by
  `pthread_once` (`g_pub_prim_once = PTHREAD_ONCE_INIT`) and **never
  destroyed**. `start()`, `publish()`, `stop()` and `get_status()` all
  call the `fb_pub_primitives_ready()` guard.

- **`pthread_once` IS IN THE INSTALLED QNX SDP 8.0.** Confirmed in
  `~/qnx800/target/qnx/usr/include/pthread.h` (the sysroot
  has no per-architecture `usr/include`; the include lives one level up,
  under `target/qnx/usr/include`): `PTHREAD_ONCE_INIT` is defined as
  `{ .__once=0, .__mutex=PTHREAD_MUTEX_INITIALIZER }`, and
  `pthread_once` is a MACRO that does an `__atomic_load_n(...,
  __ATOMIC_ACQUIRE)` and only calls `__pthread_once()` when the flag is
  still zero. So the fast path on QNX is one atomic load, and the
  initialiser runs exactly once.

- **A HOST TEST THAT RESTARTS A PUBLISHER NEEDS A SECOND NODE FILE.**
  The publisher's stand-in node on a POSIX host is an ordinary FILE, and
  a file that is opened again starts writing at **offset 0** — so a
  restarted publisher pointed at the SAME file **overwrites** its first
  frame instead of appending, and the frame count does not move. The
  real publisher node is a resource manager's one-sided WRITE node, which
  is a **stream**: every write appends. The test therefore gives the
  restarted publisher a node of its own
  (`g_node_path_2`), so the assertion is about the publisher (it wrote
  a frame) and not about the stand-in's file semantics.

- **THE GATE THAT COMPILES A SHIPPED MODULE AGAINST ITS OWN HOST TEST
  NEEDS `-DLATCH_HOST_SIM` AND A SCRATCH WORKING DIRECTORY.**
  `qnx/latch_protocol.h` refuses to compile without either the QNX
  compiler flags or `-DLATCH_HOST_SIM`, and the host test writes its
  stand-in node under `build/host-sim/` **relative to its working
  directory** — so the gate runs the binary with `cwd` set to a scratch
  directory (with `build/host-sim/` created inside it), never in the
  repository. A gate that compiles a module it does not own has to
  reproduce the module's own build flags exactly, or it is testing
  something the module does not ship.

### 4i. Facts about the GUEST-CONTROL GATE (C-7)

These were measured on this tree on 2026-11-28, while remediating the v13
audit finding C-7 (`/dev/latch/guestctl` had no access control of its
own). Read them before touching `qnx/latch_guestd.c` or the policy's
`guest_ctl_t` rules.

- **"MAY CONNECT" AND "MAY MUTATE" ARE TWO DIFFERENT GRANTS, AND THE
  CHANNEL TYPE ONLY EXPRESSES THE FIRST.** `/dev/latch/guestctl` is the one
  channel that can STOP and START the guest VM — the VM the whole safety
  envelope is built around — and before the fix it had NO access control
  of its own: the node was `S_IFCHR | 0666` (world read/write), `latchctl`
  opened it `O_RDONLY`, and the `STOP`/`START` devctls checked **NOTHING**.
  The policy limited *which types may connect* (`guest_ctl_t`), and that
  was silently read as "may kill the guest": every type that could open
  the node could also respawn it. **A channel type is an ACCESS rule, and
  a mutating device needs a GRANT as well.**

- **THE TWO GATES ANSWER TWO DIFFERENT QUESTIONS, AND NEITHER IMPLIES THE
  OTHER.** There are four (open-flag, ability) combinations, of which
  exactly ONE allows the mutation:

  | open carries `_IO_FLAG_WR` | client holds `latch/guestctl` | result |
  |---|---|---|
  | no | no | REFUSED (no write flag) |
  | no | yes | REFUSED (no write flag) |
  | yes | no | REFUSED (no ability) |
  | yes | yes | ALLOWED |

  The **write flag** separates MUTATE from OBSERVE: a read-only open can
  read the guest's status and can do nothing else. The **ability**
  separates a NAMED, REVOCABLE GRANT from an IMPLICIT CONNECT. One gate
  alone would allow three of the four rows, which is why the host test
  asserts the **COUNT** and not merely the individual verdicts.

- **THE OPERATOR SHELL KEEPS THE ABILITY, AND THAT IS DELIBERATE — THE
  PLAN'S FIRST DRAFT GOT IT WRONG.** The v15 plan's §5.2 originally said
  "the operator shell does not hold it, so the guest-restart verb from the
  operator shell is refused". That would have broken the product:
  `latchctl guest-restart` is U-1's **recovery path**, and
  `tools/qemu_guest_kill.py` PHASE 9 depends on it. The operator shell
  therefore holds `latch/guestctl`, and what the gate removes is the
  "connect implies mutate" implication — not the operator's ability to
  recover the guest. **A security change that silently removes an
  operator's recovery path is a functional regression wearing a
  security hat.** If a future change does refuse the operator shell, the
  recovery path has to be re-designed in the SAME change, not left
  broken.

- **`iofunc_client_info_able()` RETURNS `EOK` AND *SETS* `_NTO_CI_UNABLE`
  WHEN THE CLIENT LACKS THE ABILITY.** The QNX 8.0 reference says the
  function returns `EOK` if the client information was obtained, and the
  `info->flags` field carries `_NTO_CI_UNABLE` (`0x00000100U`) when the
  client lacks **any** of the listed abilities. It returns an error only
  when the client information **itself** cannot be obtained (`EINVAL` /
  `ENOMEM`). So the verdict has to be READ OUT of `info->flags`, and a
  daemon that asserts `has_ability = true` is not checking anything. The
  client information is released with `iofunc_client_info_ext_free()`.

- **`procmgr_ability_create(name, 0)` IS IDEMPOTENT, AND CREATING AN
  ABILITY NEEDS `able_create`.** The QNX 8.0 reference says a subsequent
  call whose flags do not omit a privilege domain included at creation
  returns the ability id without changing the permissions; flags `0`
  includes no domain, so a daemon restart finds the same ability.
  Creating an ability requires the `able_create` (`PROCMGR_AID_ABLE_CREATE`)
  ability, so `latch_guestd_t` has to hold it — which is why the policy
  grant grew by exactly one line.

- **FLAGS `0` IS WHAT MAKES AN ABILITY A GRANT RATHER THAN A DEFAULT.**
  `procmgr_ability_create(name, 0)` means NEITHER root nor non-root
  receives the ability unless the policy names a type, so the only way to
  hold `latch/guestctl` is to be granted it by name.

- **THE GRANT SET AND THE CONNECT SET MUST BE THE SAME SET, IN BOTH
  DIRECTIONS.** `tools/consistency_check.py` derives both from
  `qnx/latch.secpol` — the connect set from the `allow <type>
  guest_ctl_t:channel connect;` rules, the holder set from the
  `allow <type> self:ability { … }` blocks that name the ability — and
  fails if they differ in either direction. The invariant is what makes
  the gate worth having: a type can be added to the connect list without
  silently acquiring the power to stop the guest, and a type that cannot
  reach the channel cannot carry a grant to change the guest through it.
  The ability's NAME is defined **once**, in the shipped header
  `qnx/latch_guestctl_guard.h`, and the checker reads it from there — so
  the daemon, the policy and the gate cannot drift onto three different
  spellings.

- **THE DECISION HAS TO LIVE IN A SHIPPED HEADER, BECAUSE THE QNX PATH
  CANNOT BE EXERCISED OFF-TARGET.** `qnx/latch_guestctl_guard.h` holds
  `latch_guestctl_decide()`; the resource manager and the host test both
  run it. The decision **fails closed**: `ALLOW` is the zero value, every
  other value is a refusal, and an out-of-range value is refused too. The
  success errno is spelled `LATCH_GUESTCTL_OK 0` rather than `EOK`,
  because `EOK` is a QNX-only name and the header is host-compiled.

- **THE NODE'S MODE IS `0660`, AND THAT IS NOT THE WHOLE FIX.** The mode
  stops the world from opening the node; the write-flag check stops a
  read-only descriptor from mutating; the ability check stops a connecting
  type from mutating without a named grant. Three gates, and the mode is
  the weakest of them — but it is also the one a reader can see with
  `ls`, so it is worth having.

- **THE MUTATING VERBS MUST CHECK BEFORE THEY TOUCH ANYTHING.** The
  authority check is the FIRST thing both the `STOP` and the `START`
  cases do, and the read-only `GET_GUEST_STATUS` case deliberately does
  **not** call it — observing the guest's state is not a mutation, and
  the whole point of the gate is that OBSERVE and MUTATE are different
  operations. The client's access mode is therefore part of the
  protocol: `guest_open_ctl(true)` opens `O_WRONLY` for the mutating
  verbs and `guest_open_ctl(false)` opens `O_RDONLY` for the status one.

- **THE ON-TARGET NEGATIVE CASE IS NOT REACHABLE WITH THE SHIPPED
  CLIENTS, AND THAT MUST BE STATED HONESTLY.** Because the grant set
  equals the connect set, every type that can open the node can also
  mutate it, so the "no ability" refusal cannot be demonstrated on the
  target with the shipped clients. What the target CAN show is the mode
  (`0660`), the status verb working through a read-only open, and the
  restart working through a write open with the grant held. The
  ability's negative case is proved **off-target**, by the host test's
  truth table.

### 4j. Facts about the INGEST'S START-UP CONTRACT (NEW-8)

These were measured on this tree on 2026-11-28, while remediating the v13
audit finding NEW-8 (the ingest's start-up decisions failed open). Read them
before touching `qnx/latch_ingest.c`.

- **`-c` WAS NEVER AN OVERRIDE, AND IT MUST NOT BECOME ONE.** The option
  was parsed at `latch_ingest.c` and then **overwritten** by
  `manifest.ingest.cpu` a few lines later, so it was a lie: a caller could
  ask for a CPU and get a different one, with no diagnostic. It is now an
  **ASSERTION** against the signed contract — a `-c` that disagrees with
  `ingest.cpu` **refuses to start** — and the reason it cannot be an
  override is specific to this target: the qvmconf already pins the bridge
  with `on -T latch_ingest_t -C 1 …`, so an override would try to move the
  bridge off the CPU the hypervisor configuration gave it, and it would
  replace **signed** data with the command line of whoever happened to be
  able to start the process. The signed contract is the authority.

- **THE PIN SILENTLY MOVED THE BRIDGE, AND THE FALLBACK WAS THE
  SUPERVISOR'S OWN CPU.** `latch_ingest_pin_cpu()` used to answer "that CPU
  does not exist on this platform" by **substituting** CPU 1 — or CPU 0 on
  a single-CPU platform — and reporting **success**. That is a compiled-in
  default substituted for a signed datum, and CPU 0 is where the safety
  supervisor runs. The range rule is now the shipped header's
  (`latch_cpu_in_range()`, in **`qnx/latch_cpu.h`**), so it is a host-tested
  property rather than a branch nobody can reach off-target, and an
  out-of-range CPU is a refusal (`-EINVAL`).

- **THE CPU RULE IS IN ONE HEADER BECAUSE THE SUPERVISOR HAD THE SAME
  DEFECT, WITH A WORSE FALLBACK.** The supervisor's `latch_pin_to_cpu()`
  used to answer "that CPU does not exist here" by assigning **CPU 0** —
  the CPU the safety supervisor runs on — and reporting success. So the
  rule lives in `qnx/latch_cpu.h` and **both** callers use it
  (`qnx/latchd.c` and `qnx/latch_ingest.c`); `qnx/latch_ingest_start.h`
  includes that header rather than carrying its own copy. **Two copies of
  one rule are two sources of truth**, and the supervisor's copy had the
  worse fallback. The rule's own host test is `qnx/latch_cpu_test.c`, and
  it is in `make -C qnx check-governor` under the target
  `latch-cpu-check`.

- **A PLATFORM FACT IS NOT SUBSTITUTED, AND THE CLOCK RATE IS THE HARD
  CASE.** `latch_time_init()` asks the platform for its cycle rate. When
  the platform's answer is not usable, the branch **leaves the rate at
  ZERO** and returns a **non-zero** errno — it does not assume 1 GHz. The
  error is in the direction that HIDES the miss: a 1 GHz assumption on a
  100 MHz part reports a latency **10× smaller** than the real one. The
  decision is a shipped header (`qnx/latch_clock.h`:
  `latch_clock_rate_decide()`), its zero value is the **REFUSAL**, and
  both call sites (`latchd.c`) fail closed with `EXIT_FAILURE`. The
  **host** branch's 1 GHz is the *definition* of the host simulation's
  nanosecond-based "cycle", not a substituted default — the two are
  different things and the gate knows the difference.

- **A FAILED `procmgr_ability_lookup()` WAS AN ESCALATION, NOT A CRASH.**
  The manifest names the custom ability the bridge must surrender
  (`paths.ability` is `latch/actuator` in **every** shipped contract), and
  the old code did `if (custom_aid > 0) { … }` with **no else** — so a
  failed lookup left the bridge **holding `latch/actuator`**, the ability
  to move the plant. The least-privilege step silently became a no-op. The
  lookup's outcome is now decided, and a failure stops the bridge.

- **THERE IS NO START-UP RACE, AND IT IS A PROPERTY OF THE TREE, NOT A
  HOPE.** The ability lookup is fatal, so an ability that did not exist
  *yet* would stop the bridge for the wrong reason. The ordering that
  prevents it: `latchd` calls `procmgr_ability_create()` at
  `latchd.c:3262`, **before** it attaches the actuator node at
  `latchd.c:3365`, and every shipped buildfile does
  `waitfor /dev/latch/actuator 4` **before** it starts the guest — so the
  node that proves the ability exists cannot appear before the ability
  does. `tools/consistency_check.py` checks that order in `latchd.c`, so a
  future edit that moves the creation below the attachment fails the build.

- **"ALLOW IS THE ZERO VALUE" IS THE WRONG CONVENTION FOR A START-UP
  GATE.** The guest-control gate (`qnx/latch_guestctl_guard.h`) uses
  `ALLOW = 0`, because there the decision is always produced by a function
  and the refusal is a distinct value. A start-up gate is different: a
  decision variable that was **never assigned** must not start the bridge,
  so `qnx/latch_ingest_start.h` gives the **zero** value to
  `LATCH_INGEST_START_REFUSE_UNKNOWN` and gives `ALLOW` the value 1. The
  header's own test asserts that `ALLOW != 0`, so the convention cannot be
  flipped back by accident.

- **THE GATE HAS TWO HALVES, AND ONLY ONE OF THEM IS ENOUGH ON ITS OWN.**
  The **structural** half reads the bridge's source: it requires the
  decisions to be made on the platform's **own results** (the variable the
  pin's value is stored in, the variable the lookup's value is stored in),
  it requires each refusal to be an `if` whose **condition tests the
  decision** and whose **body returns a failure**, and it rejects a
  refusal conditioned on the ALLOW **constant** — a tautology that can
  never fire. The **compiled** half compiles the shipped header against
  its own host test and RUNS it, so a header that has stopped refusing is
  caught even though the call site is unchanged. The mutation battery
  attacks both families separately.

### 4k. Facts about the GUEST CHILD'S LIFECYCLE (NEW-3)

These were measured on this tree on 2026-11-28, while remediating the v13
audit finding NEW-3 (`qnx/latch_guestd.c` reaped and killed the guest
child unsafely, and left it running when the daemon was terminated). Read
them before touching `qnx/latch_guestd.c`.

- **`SA_RESTART` DOES NOT EXIST IN SDP 8.0, SO EVERY BLOCKING CALL IS
  INTERRUPTIBLE.** The installed
  `~/qnx800/target/qnx/usr/include/signal.h` carries the line
  `#define SA_RESTART      0x0040 (not supported yet)` **commented out**,
  and the other `SA_*` flags it does define are `SA_SIGINFO`,
  `SA_RESETHAND`, `SA_ONSTACK` and `SA_NODEFER`. There is therefore **no
  way to ask for a restart**, and none is ever granted. The QNX 8.0 C
  Library Reference confirms the consequence for the call the daemon's
  dispatch loop makes: `MsgReceive()` — which is what `dispatch_block()`
  waits on — lists `EINTR` with the text *"The call was interrupted by a
  signal."* And `signal()`'s own entry says *"After returning from the
  signal-catching function, the receiving process resumes execution at the
  point at which it was interrupted."* **So a `SIGTERM` really does bring
  the dispatch loop back**, and a termination flag read at the top of the
  loop is enough to end it. (The same reference points new applications at
  `sigaction()` over `signal()`; `sigaction()` also makes the handler's
  lifetime explicit, because the handler stays installed instead of
  reverting to the default action after the first delivery.)

- **`kill()` IS ASYNCHRONOUS, SO THE REAP IMMEDIATELY AFTER IT CAN
  LEGITIMATELY SAY "STILL RUNNING".** Measured on the host by the shipped
  test: `kill(pid, SIGKILL)` followed immediately by `waitpid(pid, …,
  WNOHANG)` returned **0** (still running) on the first attempt, and
  `REAPED` only after a few milliseconds. A stop path that treats the
  first poll's answer as final is therefore wrong about a *live* system,
  and the shipped sequence POLLS (`LATCH_GUEST_REAP_TRIES` = 200 polls of
  `LATCH_GUEST_REAP_SLEEP_NS` = 10 ms, a two-second bound). The bound
  exists because an unbounded wait is a hang, and a daemon that hangs in
  its stop path cannot report the failure the hang represents.

- **`waitpid()` RETURNING -1 DOES NOT SAY WHETHER THERE WAS NO SUCH
  CHILD.** `ECHILD` (no such child) and `EINTR` (the call was interrupted)
  are BOTH -1, and only the `errno` tells them apart. The old daemon had
  one branch for "everything else", so an interrupted call was read as
  "the child is gone" — and a stop that reports success without stopping
  the guest lets the caller start a **SECOND** guest, which then fights
  over the same virtio-console endpoint. The shipped decisions take the
  return value and the `errno` **together**, and the zero value of each
  outcome enum is the UNKNOWN one, so an unassigned decision establishes
  nothing.

- **A CHILD'S PID CANNOT BE REUSED WHILE IT IS AN UNREAPED ZOMBIE — SO
  REAPING IT IS EXACTLY WHAT MAKES THE PID REUSABLE.** This is the
  reason the order is **kill, then reap**, and the reason the whole
  sequence runs with `SIGCHLD` blocked: the old handler reaped ANY child
  with `waitpid(-1, …)`, so the PID that `guest_stop()` sends `SIGKILL`
  through could be released between the daemon's read of it and its
  `kill()` — and the kill could then land on an unrelated process. The
  mask removes the window at the source; the handler now reaps the guest
  child and nothing else, and the "pending" side-channel that used to
  paper over the spawn race is gone entirely.

- **BLOCKING A SIGNAL DOES NOT LOSE IT — IT STAYS PENDING.** Measured on
  the host: with `SIGCHLD` blocked and a child exiting, `sigpending()`
  reported `SIGCHLD` as pending, the handler had NOT run, and the handler
  ran as soon as the mask was restored. That is what makes the mask safe
  to use across the spawn window: the signal is deferred, not discarded.

- **A HOST TEST THAT EXERCISES A COPY OF THE DAEMON'S LOGIC PROVES
  NOTHING ABOUT THE DAEMON.** So the decisions AND the masked
  kill-then-reap sequence live in the shipped header
  `qnx/latch_guest_child.h`, and `qnx/latch_guestd.c` **calls** them
  (`latch_guest_stop_sequence()`, `latch_guest_reap_once()`). The host
  test therefore runs the daemon's own code, against **REAL** child
  processes. The gate's structural half REJECTS a daemon that calls
  `latch_guest_reap_decide()` or `latch_guest_kill_decide()` directly,
  because a second call site is a second implementation of the decision.

- **THE ORDERING PROPERTY IS OBSERVABLE, NOT JUST ASSERTED.** The test
  installs a SIGCHLD handler that reaps ANY child — deliberately, because
  that is exactly what the daemon's OLD handler did — and then proves
  that the shipped sequence's reap **wins**: the handler finds nothing to
  reap, because the sequence reaped the child while its PID was still
  reserved. With the mask removed from the shipped sequence, the handler
  wins the race and the test says so by name. The mutation battery
  attacks the mask in the header for the same reason.

- **A SIGNAL HANDLER THAT CALLS A FUNCTION WHICH CAN SET `errno` MUST
  SAVE AND RESTORE IT.** `waitpid()` sets `errno`, so the SIGCHLD handler
  saves it on entry and restores it on exit — otherwise the code the
  handler interrupted may read an `errno` that belongs to the handler.

- **THE PID THE HANDLER AND THE CONTROL PATH SHARE MUST BE A
  `volatile sig_atomic_t`.** POSIX says the only objects a signal handler
  may touch are `sig_atomic_t` ones, and `volatile` keeps the compiler
  from caching the value in a register across the read. On QNX
  `sig_atomic_t` is `int` and `pid_t` is an `int`-sized type, so the pid
  fits. The status report reads the pid **once**, so its `running` flag
  and its `pid` field cannot disagree with each other.

- **THE SAME RULE APPLIES TO EVERY SHARED OBJECT THE HANDLER WRITES —
  NOT JUST THE PID.** POSIX says a signal handler may refer to **no
  object other than a `volatile sig_atomic_t` one** (and `errno`, and
  only if it restores it). The old code wrote the last exit status from
  the handler into a plain `uint32_t`, which is undefined behaviour by
  the letter of the standard — even on AArch64, where a 32-bit aligned
  store happens to be atomic. The exit status is a `waitpid()` status
  word, 16 bits wide on both QNX and Linux, so it fits in an
  `int`-sized `sig_atomic_t` without loss and the bit pattern is
  preserved on the way back out to the protocol's `uint32_t` field. The
  gate's check is **generic**: it finds every file-scope object the
  handler assigns to and requires each to be declared
  `volatile sig_atomic_t` — so a new shared object cannot quietly
  reintroduce the defect.

- **THE DAEMON MUST NEVER EXIT WHILE ITS GUEST IS RUNNING.** `SIGTERM`
  and `SIGINT` used to clear the run flag and nothing else, so the daemon
  detached and exited — and the guest hypervisor, its own CHILD, kept
  running as an **ORPHAN**. The handler cannot do the stop work itself
  (`guest_stop()` prints, sleeps and calls `waitpid()`, none of which is
  async-signal-safe), so it sets a flag and the ordinary code performs
  the stop after the dispatch loop has ended. The stop must **complete**
  before the daemon exits, and if it fails the daemon says so loudly and
  exits **non-zero**: it must not exit successfully while reporting that
  it left the guest running.

- **A GUEST THAT DIES DURING THE SPAWN MUST BE A FAILED START, AND THE
  MASK IS WHAT MAKES THAT DETECTION RACE-FREE.** The old code detected it
  through the "pending" side-channel — if the SIGCHLD handler had already
  reaped that pid, the daemon reported the failure and left the guest
  DOWN. Deleting the side-channel without replacing the detection would
  have turned a guest that exits immediately (a hypervisor that could not
  be exec'd, a configuration that was refused) into a **successful**
  start, and the client would believe it started a guest that does not
  exist. The replacement asks the question **after the mask is
  restored**, with the shipped reap: a signal generated while `SIGCHLD`
  was blocked stays pending, so the moment the mask is restored the
  child is either already accounted for by the handler (`g_guest_pid` is
  already -1) or is about to be — and the shipped reap finds the corpse
  itself. Either way the daemon returns `ECHILD`, so the client's start
  **fails**. The question may only be asked after the restore: before it,
  the handler cannot have run and the answer would be a guess.

### 4l. Facts about the GUEST CONSOLE'S FOLLOW LOOP (C-15)

`latchctl console -f` mirrors the guest kernel console to the operator's
terminal. It is the **only** way to read what the guest printed: the
minimal IFS ships no `cat`, no `tail` and no `grep`. The old
implementation was an endless `for (;;)` with **four** defects, and all
of them had the same shape — the loop could not tell the difference
between "nothing right now", "something went wrong" and "stop".

- **`SA_RESTART` DOES NOT EXIST IN SDP 8.0** (already recorded above), so
  **every** blocking call in a follow loop must handle `EINTR`
  explicitly. The QNX 8.0 C Library Reference for `nanosleep()`:
  "The `nanosleep()` function was interrupted by a signal (errno is
  set)", and `EINTR` is "The `nanosleep()` function was interrupted by a
  signal". The old code wrote `(void)nanosleep(&ts, NULL)` — it threw
  away the fact that a signal had just arrived, slept again, and the loop
  could not be woken by a signal **at all**. A discarded sleep result is
  the defect in its purest form, and no amount of "the handler runs"
  fixes it.

- **`read()` RETURNS -1 WITH `errno == EINTR` WHEN IT IS INTERRUPTED
  BEFORE IT READS ANY DATA.** The QNX 8.0 `read()` reference says so
  explicitly. `fgets()` therefore returns `NULL` for **three** different
  reasons — end of file, a read error, and an interrupted read — and
  only `feof()` / `ferror()` **plus** the `errno` tell them apart. The
  old code read a `NULL` as "end of file", which silently ends a follow
  that still had data to deliver.

- **THE END OF FILE IS FINAL ONLY FOR A PIPE OR A FIFO.** The QNX 8.0
  `read()` reference: "When attempting to read from an empty pipe or
  FIFO: If no process has the pipe open for writing, `read()` returns 0
  to indicate the end of file" — and for a device special file "the end
  of file is **transitory**", because subsequent reads "will work, based
  on the then-current state of the device". A regular file behaves the
  same way: it may be appended to at any moment. **The shipped console is
  a regular file** under `/dev/shmem`, written by the hypervisor's
  `hostdev >` redirect — so its end of file is TRANSIENT, and a follow
  that ends there takes the console away from the operator. A socket is
  treated like a FIFO: the peer closed. The rule is a property of the
  **source's type**, so the CLI derives it with `fstat()` and the
  shipped `latch_console_source_eof_is_final()` rather than assuming it.

- **MEASURED: `sigaction(SIGINT, handler)` REPLACES AN INHERITED
  `SIG_IGN` DISPOSITION** on both SDP 8.0 and glibc — it does **not**
  fail with `EINVAL`. The strict-POSIX "EINVAL when SIGINT is ignored"
  rule is not enforced by either implementation. So a `latchctl console
  -f` started from a script that traps `INT` gets its Ctrl-C back.
  **Measured consequence, old code vs new code:** with `SIGINT`
  inherited as ignored, the old command had to be **KILLED** (it never
  exited); the new one ends itself with status 0 and says "console
  follow interrupted". `SIGTERM` is installed **first** and is the one
  that matters: nothing inherits `SIGTERM` as ignored, so it is the
  signal that *guarantees* the follow is interruptible, and a failure
  to install it means the follow must refuse to start.

- **THE HANDLER CANNOT DO THE WORK ITSELF.** It cannot print (the stdio
  functions are not async-signal-safe) and it cannot close the stream.
  So it sets a **flag**, and the ordinary code reads the flag. The flag
  is a `volatile sig_atomic_t` because POSIX says that is the only kind
  of object a signal handler may refer to.

- **THE INSTALL BELONGS TO THE CODE THAT NEEDS IT.** The install lives
  in the shipped follow loop, **not** in the CLI. A CLI-owned install
  can be skipped — by a forgotten call, or by a condition that is false
  — and the follow then loses its only interrupt path while the source
  still shows an install call. One install path, in the code that needs
  it, is the arrangement that cannot drift.

- **THE BACKLOG DRAIN AND THE FOLLOW DRAIN HAVE DIFFERENT JOBS.** The
  backlog drain answers "is there anything left to mirror **right
  now**?" — for a following command the answer is "no, not right now",
  which is a CONTINUE. The follow drain answers "has this source
  reached its **final** end?", and that is the question the source's
  type answers. Conflating the two makes the in-loop final end
  **unreachable**: if the backlog drain consumes the final end, the
  follow ends before it ever starts following, and the decision the
  source's type makes is never exercised. (This was found by the
  mutation battery, not by reading — the mutation that removed the
  in-loop final-end check was **not caught** until the test grew a FIFO
  whose writer closes *after* the follow has started.)

- **A SOURCE THAT CANNOT BE READ IS AN ERROR, NOT A HANG.** A directory
  is a real such source: POSIX allows it to be *opened* for reading, and
  the failure comes at the read (`EISDIR`). A follow that swallowed the
  error would keep polling a source that can never produce a byte —
  a hang with a polite-looking face, and the operator would never learn
  that the console died.

- **THE EXIT STATUS IS A SHIPPED DECISION.** The two outcomes that mean
  "the follow ended as it should" — the operator's signal, and the
  source's final end — are zero; **everything else** is non-zero,
  including the `UNKNOWN` outcome, which was never established and
  therefore establishes nothing. Deciding "success" at the call site is
  how an unestablished outcome becomes a zero exit status, and a script
  would then believe the follow completed normally.

- **A GATE THAT READS A FUNCTION BODY MATCHES ITS DEFINITION'S HEAD —
  THE RETURN TYPE, THE NAME AND THE OPEN PARENTHESIS.** So the return
  type and the function name are on **one line** in the shipped headers
  (the convention every shipped header here already follows), and only
  the parameter list wraps. A definition whose name starts on the next
  line is simply not found, and the failure looks like a missing
  implementation rather than a reformat.

---

### 4n. Facts about the INFERENCE PROGRAM'S TRACKED ANGLE (NEW-7)

- **`u_mrad` IS A POSITION, AND THREE PARTS OF THIS TREE SAY SO.** The
  protocol calls the field "Proposed position in manifest units" and
  "Proposed joint angle in milliradians" (`qnx/latch_protocol.h`); the
  supervisor computes the step as the **DIFFERENCE**, and in 64 bits
  because the difference overflows in 32:

  ```c
  int64_t v_step = (int64_t)u_mrad - (int64_t)theta_cur;
  ```

  and the applied angle is the plant's **NEW ANGLE**, not the step — so
  the third number on the wire is an absolute angle. Read those three
  together before touching anything that consumes the field: the guest
  and the supervisor must agree about what it **means**, and they sit on
  opposite sides of the trust boundary.

- **THE DEFECT WAS INVISIBLE IN THE FIRST FRAME AND WRONG IN EVERY FRAME
  AFTER IT.** The inference program kept a running angle for the PROMPT
  and updated it with

  ```c
  theta += d.action.u_mrad;
  ```

  — a **position added to a position**. After *k* proposals
  p₁..p_k from a start angle s, the guest believed the arm was at
  s + p₁ + … + p_k while the arm was at p_k. The error grew by p_k at
  every step and never came back, and the **PROMPT** — the only thing
  the model ever saw about the plant — carried that lie back to the
  model, which then planned from it. The first proposal agrees under
  both rules, which is exactly why it survived review: the bug is only
  visible from the **second** proposal on.

- **THE DECISION IS SHIPPED, NOT INLINED.** It lives in
  `guest/latch_infer_angle.h` as `latch_infer_next_angle(current,
  proposed)`, and `guest/latch_infer.cpp` **CALLS** it. The guest policy
  is freestanding and the inference program is C++, so the rule is
  written where both can reach it — the same arrangement
  `guest/latch_fb_decode.h` and `guest/latch_soak_pace.h` already use.
  A host test runs the **shipped** function; it is not a copy.

- **THE NaN SENTINEL LEAVES THE ANGLE ALONE, AND THAT IS A SEPARATE
  RULE.** `LATCH_NAN_MRAD` is `INT32_MIN`; the supervisor flags it
  (`LATCH_FAULT_NAN`) and the **PLANT DOES NOT MOVE**. So the tracked
  angle must not become "not a number" either: the arm did not move to
  an impossible angle, it stayed where it was. This is the second case,
  and it is why the decision is a function rather than a one-liner.

- **THE TRACKED ANGLE IS THE LAST PROPOSED POSITION — NOT THE PLANT'S
  MEASURED ANGLE.** This profile has **no feedback channel** from the
  supervisor back to the guest, so the guest cannot know what was
  applied, and the supervisor owns the envelope and the slew limit: it
  may clamp or veto a proposal the guest has already recorded. The
  honest statement is "the last target the model asked for", and the
  header says so. The guest deliberately does **not** clamp the tracked
  angle to the envelope: the envelope lives in the **signed contract**,
  in the QNX tree, and a clamp here would be a **second source of truth**
  for a limit the supervisor already enforces — the same rule the
  real-time requirement follows (derive it from the one source that
  already carries it).

- **THE NaN SENTINEL IS THE ONE PROTOCOL CONSTANT THAT APPEARS ON BOTH
  SIDES OF THE TRUST BOUNDARY.** The guest is freestanding and cannot
  include `qnx/latch_protocol.h`, so it carries its own copy. Two copies
  of one constant are two sources of truth, so
  `qnx/latch_infer_angle_test.c` includes **both** headers and asserts
  them **EQUAL AT COMPILE TIME** — and the gate checks that the
  assertion is there. A drift between the copies would mean the guest
  treated a legal angle as a fault while the supervisor treated a fault
  as a legal angle, and the guest is the untrusted side.

- **THE HOST TEST IS PROVED NON-VACUOUS AGAINST THE DEFECTIVE
  ACCUMULATOR.** The test implements `current + proposed` and asserts
  that it **agrees** with the shipped decision on the **first**
  proposal and **disagrees** from the second on — the shape of the bug.
  A test that only exercised the shipped function would pass with the
  shipped function replaced by anything at all.

- **THE ARCHIVED INFER EVIDENCE IS REGENERATED, NOT HAND-EDITED.** The
  inference program is the only thing that exercises this path, so a
  change to it means the `governor/infer-qemu.txt` and
  `governor/infer-qemu-console.txt` archive has to be recaptured —
  `make -C qnx evidence-governor-infer` (~15 min, two boots). The
  archive is **not** part of `make -C qnx evidence` (it needs QEMU, the
  language model and the guest asset disk), so it has to be asked for
  by name.

---

### 4o. Facts about PATHS (NEW-DOC-6)

- **A REPOSITORY MUST NOT NAME ONE PERSON'S HOME DIRECTORY.** Nine
  shipped files used to carry a path under one user's home directory:
  the three **build inputs** (the llama.cpp checkout, the language
  model, and the Linux guest kernel `Image` the capture tool boots)
  and six **documents**. A build input that names one home directory is
  a build that only works on that one machine — a judge who clones the
  repository gets a "file not found" and has no way to tell whether the
  repository is broken or the path is stale. A document that names one
  is worse, because a document is an **instruction**: the reader is
  told to look in a directory that does not exist for them.

- **THE THREE BUILD INPUTS DERIVE THEIR DEFAULTS; THE DOCUMENTS USE THE
  `~/...` CONVENTION.** The build inputs are machine-specific by
  nature, so their defaults come from the **user's own** home
  directory:

  ```make
  LLAMA_CPP_DIR ?= $(HOME)/tools/llama.cpp          # guest/Makefile
  MODEL          ?= $(HOME)/models/SmolLM2-135M-Instruct-Q8_0.gguf
  ```

  and the capture tool follows the convention **the line above it
  already used** for the SDP:

  ```python
  DEFAULT_GUEST_IMAGE = os.path.expanduser(
      "~/Downloads/linux-6.12/arch/arm64/boot/Image")
  ```

  The documents use `~/qnx800/...`, the convention the tree already
  uses for the SDP in `README.md`, `AGENTS.md` and `docs/SBOM.md`.

- **`?=` IS LOAD-BEARING, NOT COSMETIC.** A plain `=` does **not** let
  the environment override the value (only `make -e` does that), so
  `?=` is what makes the input **configurable without editing the
  repository**:

  ```sh
  LLAMA_CPP_DIR=/opt/llama.cpp make -C guest infer
  MODEL=/srv/models/SmolLM2-135M-Instruct-Q8_0.gguf make -C qnx ...
  ```

  A `?=` that is quietly changed to `=` takes that property away, and
  the gate checks for it.

- **`docs/evidence/` IS DELIBERATELY EXEMPT, AND THE REASON MATTERS.**
  The archive is the **record** of what was measured, including
  **where** it was measured: its transcripts quote the build machine's
  absolute paths, and rewriting them would **falsify the record**. The
  rest of the tree is **instructions**; the archive is **evidence**.
  The build outputs (`build/`, `qnx/build/`) are excluded because they
  are not tracked at all.

- **THE MUTATION BATTERY ASSEMBLES THE DEFECTIVE PATH AT RUN TIME; IT
  DOES NOT WRITE IT DOWN.** The gate scans the **whole** tree, and the
  battery is part of that tree — so if the defective prefix were written
  down in `tools/mutation_check.py`, the gate would (correctly) fail on
  the **battery** and the baseline would be red. The prefix is
  therefore built at run time:

  ```python
  _BAD_HOME = "/home/" + "skanda"
  ```

  A test harness is **not** an exception to the rule. It is the one
  place where the defective string has to exist, and it exists there
  only as a **value**, never as shipped text. (This was found by the
  gate itself, on the first run of the NEW-DOC-6 family: the battery
  was carrying the very path it was testing for.)

- **THE GATE IS `verify_no_baked_home_paths()`, AND IT HAS THREE
  RULES.** The **scan** (no shipped file may name a home directory at
  all), the **derive** rule (the three build inputs' defaults must come
  from the user's own home directory), and the **override** rule (they
  must use `?=`, so the environment can move them). The scan alone
  would pass a machine-specific root like `/opt/llama.cpp`; the derive
  rule alone would miss a document. Both are needed, and each has its
  own mutations.

---

### 4m. Facts about the REAL-TIME SETUP's HEALTH (C-3 / RT-DEGRADE)

- **THE REQUIREMENT IS DERIVED FROM THE SIGNED CONTRACT, AND THAT IS A
  DECISION WITH CONSEQUENCES.** Every shipped contract already names the
  decision loop's CPU (`decision.cpu: 0`) and its priority
  (`decision.priority: 63`), so the contract already says "SCHED_FIFO 63
  on CPU 0". A contract that names a priority and does not get one is
  being **violated**, so the requirement is derived:

  > `decision.priority > 0` ⇒ real-time scheduling is REQUIRED.

  The alternative — a `timing.require_rt_sched` key — would be a **second
  source of truth** that can disagree with the first (a contract could
  name priority 63 and `require_rt_sched: false`, and which one the
  supervisor obeyed would be a matter of implementation order). So the key
  **does not exist**, and a gate keeps it from being added. The
  consequences are deliberate: the five manifests, their five sidecars
  and every quoted digest stay exactly as they are, so **the contract
  that ships is the contract the archived evidence measured**; the
  requirement cannot drift, because it *is* the priority; and opting out
  is still possible — `decision.priority: 0` means "do not ask for
  real-time scheduling", and changing it changes the digest, which is
  correct, because opting out of real-time scheduling **is** a change to
  the plant's safety contract.

- **MEASURED ON THE TARGET: the priority readback returns the priority
  the contract names.** On the QNX 8.0 AArch64 QEMU take, `latchctl
  status` prints

  ```
  RT Scheduling        : OK | contract=SCHED_FIFO 63 | obtained=63 | flags=0x00000000
  ```

  `obtained=63` is the value `pthread_getschedparam()` READ BACK from
  the decision thread, not the value that was asked for. That matters:
  `pthread_setschedparam()` returning 0 is the platform's word that the
  priority was set, and reading it back is the check that the contract is
  actually **satisfied**. A thread that was set to 63 and is running at
  40 has not got what the contract names, whatever the set reported — and
  the readback is what makes that visible. The capture with this check in
  place **passed with exit 0 and no FATAL**: the daemon armed.

- **THE READBACK'S FAILURE IS AN UNKNOWN, AND AN UNKNOWN IS NOT A
  FAILURE.** The readback is an `int`, and an unreadable priority is
  `-1`. The set's own success is the authority, so an unknown is **not**
  claimed as a shortfall — and, because the comparison is done in
  `int64_t` and guarded by `obtained_priority >= 0`, the unknown cannot
  slip through as one either. (The guard is load-bearing: without it,
  `-1 < 63` and the unknown would be read as a failure. With the
  comparison left unsigned, `-1` would wrap to a huge value and the
  unknown would be invisible. Both spellings are wrong; the guard and
  the signed comparison are what make the two cases distinguishable.)

- **THE DECISION LOOP'S SETUP IS CONTRACT-GOVERNED; THE ACTUATOR THREAD'S
  IS NOT.** The contract says nothing about the actuator thread, so its
  priority (20) is **compiled in**, and a refusal there is **reported**
  and never **required**. That is why the health is a bitmask rather
  than one boolean: "the contract was violated" and "a compiled-in
  preference was not met" are different facts and must not be summed.

- **THE TWO THREADS START IN EITHER ORDER, SO THE TWO FACTS LIVE IN
  SEPARATE WORDS.** `latchd` creates the **actuator** thread *before* the
  **decision** thread, so the actuator's finding can be recorded first.
  A shared flag word would mean that whichever thread finished **last**
  erased the other's finding — a real race, not a theoretical one. So
  the contract's flags and the actuator's flags are stored separately and
  are **combined when they are read**, which makes "one failure can
  never erase another" a property of the code rather than a hope about
  the order in which two threads happen to run.

- **THE POSIX HOST SIMULATION HAS NO REAL-TIME SETUP, AND SAYS SO.** The
  decision thread and the actuator thread live inside `#ifdef
  __QNXNTO__`; the host-simulation build of the same `latchd.c` cannot
  pin a CPU and does not claim to. So the health word stays zeroed and
  the reply reports `rt_applicable == 0` — "**not applicable**", not a
  health the build never established. A fresh state says "this build
  has not attempted the contract's setup"; it does **not** say "the setup
  is healthy".

- **THE RT-SETUP FAILURE WAS THE ONLY FAILURE IN
  `latch_decision_thread()` THAT DID NOT STOP THE THREAD.**
  `ChannelCreate`, `ConnectAttach`, `timer_create` and `timer_settime`
  all set `g_running = 0` and return `NULL`; the CPU pin and the
  `SCHED_FIFO` set printed a diagnostic and **carried on**. So the fix is
  **consistency** with the convention the function already follows — no
  new safety policy is invented — and the degraded case now behaves
  exactly like the `timer_create` failure that was already there.

---

### 4p. Facts about WHAT CI REACHES (CI-EXPANSION)

- **A GREEN CI RUN IS EVIDENCE THAT THE CHECKS THAT RAN PASSED, AND
  SAYS NOTHING ABOUT THE CHECKS THAT DID NOT RUN.** That is the shape
  of every blind spot the v13 audit found: CI is green, every step
  passes, and a whole class of code is never compiled, never checked
  and never measured. So the gate asks the question the blind spots are
  actually about — **IS THERE A CHECK IN THIS TREE THAT CI COULD RUN
  AND DOES NOT?** — and not "did CI pass?".

- **THE GATE DERIVES THE OBLIGATION SET; THERE IS NO HAND-WRITTEN
  LIST.** It reads three things and computes the answer:

  1. `qnx/Makefile` — the rules, the recipes, and the transitive
     closure of each target's dependencies;
  2. `.github/workflows/ci.yml` — every make invocation;
  3. **the documentation** — every `make -C qnx <target>` a reader is
     told to run, because a target the documentation tells a reader to
     run is a target the reader WILL try to run.

  The obligation set is therefore the **check-shaped** targets
  (`check*`, `*-check`, `verify-*`) **unioned with** the documented
  ones. `stack-usage` is in the set for the second reason alone: it is
  not check-shaped, but
  `docs/architecture/QNX_SCHEDULING_AND_STACK_USAGE.md` tells a reader
  to run it, and until now **nothing** ran it.

- **A PROSE HINT IS NOT A DEPENDENCY, AND THE GATE KNOWS THE
  DIFFERENCE.** A check's recipe may say "Run 'make guest-initrd'
  first" — that is a sentence to a human, and make does not build it.
  The gate follows those hints for **classification** only (so a check
  that merely tests for an artefact learns which tools produced it) and
  follows **real** dependencies (the prerequisite list and the
  `$(MAKE) ...` sub-makes) for **reachability**. Crediting CI with a
  build it only talks about hides a blind spot behind a sentence — and
  the same rule applies inside the workflow, where an error message
  that says "Re-run `make -C qnx evidence-on-target`" is prose, not an
  invocation.

- **A CHECK THAT VERIFIES A BUILD OUTPUT MUST BUILD IT.** When a
  check's own recipe names the producer ("Run 'make X' first") and X
  is reproducible from this tree's tracked sources, X must be a **real
  prerequisite** of the check. Otherwise the check inspects whatever
  happens to be lying around — which is exactly how the guest's
  initramfs survived years of its source never being compiled. The
  three guest-initramfs checks now depend on their producers, and
  their build is **reproducible for a given toolchain**: the tracked
  `guest/linux-guest.initrd` rebuilds **byte-identical**
  (`1db472e7978eadd9e0a0b5d4043bfd760d0f56c86ca52d987b96249575039dc8`,
  3446 bytes) under the compiler that produced it.

  **CI DOES NOT REBUILD THE TRACKED ARTEFACT.** The build writes to
  `qnx/build/`, and the check **compares** the rebuild with the
  shipped file, toolchain-aware. See §4u for the measured reason: a
  cross-compiled binary identifies its compiler in the ELF's
  `.comment` section, so the hosted runner's rebuild differs from the
  author's **even from identical sources**, and a build that wrote the
  tracked path would replace the repository's binary with the
  runner's.

  Artefacts that are **not** build outputs are exempt from this rule:
  the language model, the Linux guest kernel `Image` and the committed
  evidence archive are **delivered**, and a check verifies a delivered
  artefact rather than rebuilding it.

- **THE EXEMPTION REGISTER IS DATA, IN ITS OWN FILE.**
  `tools/ci_exemptions.tsv` lists every check the hosted runner
  **cannot** run, with the blocking class and a **prose reason**. A
  class name is a *classification*; a reason is an *excuse*; and the
  difference between a recorded limitation and a gap is exactly the
  reason. The register is a file rather than a list inside the checker
  so that a judge can read the whole policy in one place, and so the
  mutation battery can take the policy apart without taking the gate
  apart. The gate fails if an entry carries no reason, names a class
  the target does not need, names a target that no longer exists, or
  names a class the runner **has** since acquired — a stale exemption
  is a hole in the proof.

- **THE CROSS COMPILER IS GCC AND NOT CLANG, AND THAT IS MEASURED.**
  `guest/latch_guest_init.c` compiles cleanly under
  `aarch64-linux-gnu-gcc` 16.2.1 and **fails** under
  `clang --target=aarch64-linux-gnu` with six `-Wunused-function`
  errors: the syscall wrappers are `static inline` and clang still
  warns about the unused ones. So the CI image installs
  `gcc-aarch64-linux-gnu`, and the gate's cross-compiler fallback to
  clang (fine for the `latch_fb_publish.h` probe, which has no unused
  functions) would **not** be fine for the guest init.

- **THE INSTALLATION IS ALLOWED TO FAIL; THE ASSERTION IS NOT.** The
  CI step runs `sudo -n apt-get install -y gcc-aarch64-linux-gnu || true`
  and then asserts `aarch64-linux-gnu-gcc --version`. What the step
  requires is that the compiler is **present**: on the hosted runner
  the install does run, and if it fails the version check fails with
  it; on a machine that already has the compiler (the local CI mirror,
  the author's workstation) there is nothing to install, and a failing
  `apt-get` must not fail a step whose real requirement is already
  satisfied.

- **THE MUTATIONS ARE TEN, ONE PER RULE.** They take the gate apart:
  the toolchain disappears from the image; a check is only *mentioned*
  in a comment; a check invocation is deleted; a documented
  measurement is deleted; an exemption is deleted; an exemption loses
  its reason; an exemption names a target that no longer exists; an
  exemption names a class the target does not need; an exemption is
  stale because the runner acquired the class; the tree gains a new
  host-safe check that CI does not reach; and a check stops building
  the artefact it checks.

- **"A CHECK MUST BUILD WHAT IT CHECKS" IS NOW DERIVED FROM THE FILES,
  NOT FROM THE PROSE — BECAUSE THE PROSE VERSION WAS WRONG, AND THIS
  TREE PROVED IT.** The first version of that rule read the relation
  out of the recipe's *sentence*: "Run 'make X' first" was taken to mean
  that `X` produced the artefact the check verified. Then a second
  check was added, and its recipe carried a **comment** — "the SAME
  pipeline \`make check\` runs" — and the rule fired: it demanded that
  `check-asan` depend on `check`. The rule was reading a **back
  reference** as an **instruction to build**. A sentence is not a fact
  about the build graph; a file is. So the relation is now derived from
  the files:

  - the artefacts a target **writes** — the destinations of its
    recipe's redirections, of its compiler's `-o`, of its `--out`, and
    of its own rule target when the recipe writes `$@`; and
  - the artefacts a target **touches** — every file expression that
    appears in its recipe.

  A check that touches an artefact another target writes is consuming
  that target's output, so the producer must be a **real** dependency.
  The tree names its artefacts through ONE variable each
  (`$(GUEST_INITRD)`, `$(GOVERNOR_GUEST_INITRD)`, `$(LATENCY_INITRD)`),
  so the producer and the consumer name the same file and the relation
  falls out of the text. The mutation that proves this removes the
  dependency **and** the sentence that named the producer: a prose-only
  rule would find nothing to complain about.

- **ONE MAKEFILE PARSER, NOT TWO.** The CI blind-spot gate and the
  sanitizer-coverage gate both read `qnx/Makefile`, and they must AGREE
  about what it says. There is now ONE parser,
  `parse_makefile()` at the top of `tools/consistency_check.py`, and
  both gates call it: a second parser is a second opinion nobody
  cross-checked.

---

### 4q. Facts about WHAT THE SANITIZERS COVER (CI-EXPANSION-B)

- **"IT EXITED ZERO" PROVES THE SANITIZERS FOUND NOTHING. IT DOES NOT
  PROVE THE INSTRUMENTED BINARIES DID THE SAME WORK.** Those are
  different claims, and the v13 audit's blind spot 4 is the gap
  between them: the unit suites under ASan/UBSan never ran `latchd.c`,
  `latch_ingest.c` or `latchctl.c` — the files that parse untrusted
  frames, apply the envelope and drive the plant. A memory error in
  the ingest's frame parser is invisible to a suite that never runs
  it.

- **SO THE CHAIN RUNS THE PIPELINE TWICE AND COMPARES THE TAPES.** The
  SAME pipeline `make check` runs — the guest's 200-frame suite through
  the ingest into the supervisor — is run with every binary built by
  the sanitizer compiler, and then AGAIN with the plain binaries, and
  the two tapes are compared with `tools/compare_tape_semantics.py`.
  That tool compares **every column whose name does not mention a
  cycle**: the cycle columns are wall-clock *readings* and differ from
  run to run by construction; every other column is the system's
  *behaviour*, and two runs of the same code must agree on it exactly.
  The column rule is derived from the tape's own header rather than
  from a list somebody has to remember to update.

  **MEASURED: the two tapes agree on 0 of 200 rows differing across
  all seven behaviour columns** (`tick`, `seq`, `u_proposed`,
  `theta_applied`, `mode`, `mode_name`, `fault_bits`), while the
  sanitizer run's wall-clock columns differ by construction (max
  latency 3156 ns sanitized against 1934 ns plain — the instrumented
  build is slower, which is exactly why the cycle columns are
  excluded and the behaviour columns are not).

- **THE COVERAGE GATE IS DERIVED FROM THE MAKEFILE'S OWN WORDS.** It
  finds the binaries the `check` recipe runs, the rules that build
  them, the **sources those rules are made of**, and the sources the
  `check-asan` recipe compiles with the sanitizer compiler. So:

  - a NEW source file that joins the supervisor and the sanitizer
    chain does not follow **fails the build**;
  - the derivation **follows the OBJECT RULES** the binaries link. The
    supervisor's rule names `latchd.c` and links `$(MANIFEST_OBJ)` and
    `$(IPC_OBJ)`, so the supervisor is ALSO made of `latch_manifest.c`
    and `latch_ipc.c` — and a chain that sanitized `latchd.c` but not
    `latch_ipc.c` would have missed the IPC layer entirely. The
    derivation finds **11** sources, not the 9 a naive reading gives;
  - the chain must run the pipeline with the **instrumented** binaries,
    in the **mode flags the canonical pipeline uses** (derived from the
    `check` recipe, not written down);
  - the comparison must be between **TWO DIFFERENT BUILDS**. If the
    plain run used the instrumented binaries as well, the two tapes
    would be the same tape and the comparison would prove nothing at
    all — the classic "I optimised the stage" defect. So the recipe
    must contain a pipeline run that does **not** use the instrumented
    binaries; and
  - the coverage is checked **PER BINARY**, not as a union over the
    whole chain, and the union was too weak: `latch_ipc.c` is compiled
    by the IPC unit suite as well as by the supervisor, so deleting it
    from the supervisor's instrumented build still leaves it in the
    union — and the instrumented `latchd` would then link an
    **unsanitized** object. The question is not "is this source
    sanitized somewhere?" but "is this source sanitized **in the binary
    that runs the pipeline**?", so the compile line is matched to the
    binary it **produces**; and
  - `check-asan` must depend on what **BUILDS** the canonical binaries
    (`host-sim`), so the plain tape cannot be a stale one left over
    from an earlier build.

- **THE SANITIZER COMPILER IS CHOSEN BY A PROBE, NOT ASSUMED.** The
  chain compiles a one-line probe with `-fsanitize=address,undefined`,
  links it, and takes the first compiler that can actually **LINK** the
  runtime — `clang` first, `gcc` second, because a compiler whose
  `libasan` is missing compiles fine and fails at the link. The
  chosen compiler is written to `build/asan/.compiler` and the
  pipeline stage reads it back, so the two stages cannot disagree
  about which compiler they are using.

- **TWO MUTATIONS THAT WERE NOT CAUGHT, AND WHAT EACH ONE TAUGHT.**
  A mutation that is not caught is usually a mutation that was wrong,
  not a gate that was weak — and both of these were wrong in
  instructive ways:

  1. *"the IPC layer leaves the sanitizer chain"*: the mutation
     deleted `latch_ipc.c` from the supervisor's instrumented compile
     line, and the gate did not notice. **The gate was right and the
     mutation was wrong about what it modelled**: `latch_ipc.c` is
     compiled by the IPC unit suite as well, so the source was still
     sanitized *somewhere*. But that is not what the rule is about —
     the instrumented `latchd` would have linked an **unsanitized**
     object, and the pipeline would have exercised unsanitized code.
     So the rule was **strengthened** to be per-binary, and the
     mutation was rewritten to delete the source from the supervisor's
     compile line *and* from the union that hid it.
  2. *"the plain run no longer uses the canonical binaries"*: the
     mutation renamed the plain run's **output tape**, which does not
     change which binaries it runs, so the rule had nothing to
     complain about. The rule it was reaching for is the one that
     matters: the comparison must be between **two different builds**.
     A "plain run" that quietly started using the instrumented
     binaries would compare a tape with itself and prove nothing — so
     that is the rule, and that is the mutation.

---

### 4r. Facts about WHAT DID NOT RUN (CI-EXPANSION-C)

- **A SKIP IS NOT A PASS.** This is the third outcome, and it has to
  be a **third outcome** — not a pass with a caveat in its text, and
  not a pass that is simply absent. Before this, five checks printed
  `[CONSISTENCY PASS] ... skipping the payload-existence check` on a
  machine without the QNX SDP: a **PASS** that was really a **SKIP**,
  and a reader counting PASS lines could not tell the difference. Now
  they print `[CONSISTENCY SKIP] <label> did not run: <reason>`, they
  are **counted**, and the run ends with a summary that lists every
  one:

  ```
  [CONSISTENCY SUMMARY] 5 check(s) SKIPPED. A SKIP IS NOT A PASS: ...
      - qnx/latch_qemu.build: ...
      - qnx/latch_qemu_governor.build: ...
      ...
  ```

- **THE REASONS LIVE IN A DATA FILE: `tools/consistency_skips.tsv`.**
  Not in the gate. A policy list belongs in one reviewable place, and
  the mutation battery has to be able to take the policy apart without
  taking the gate apart — so the register is DATA (`label<TAB>reason`),
  exactly like `tools/ci_exemptions.tsv`, its sibling for the CI
  blind-spot gate. The gate reads it at the **START** of the run,
  because a check may skip *while* the gates are running: the reason
  has to be on the record **before** the check declines to run.

- **A REASON HAS TO NAME THE BLOCKER.** The register's loader rejects
  a reason that does not mention `QNX_TARGET` or `SDP`. "Not available
  here" is an **assertion**; "$QNX_TARGET is unset" is an **excuse**.
  The difference between a recorded limitation and a gap is exactly
  the reason, so a reason that names nothing is not a reason.

- **THE REGISTER IS CHECKED FOR COMPLETENESS, AGAINST A DERIVED SET.**
  The set of checks that *can* skip is not written down — it is
  collected as the gate runs: every build file whose payload-existence
  check is conditional on the SDP records itself, whether or not this
  machine has an SDP. So a check that can skip cannot be **undeclared**,
  and an entry for a check that does not exist is a **stale name** that
  keeps a hole open.

- **THE CODELAB A JUDGE FOLLOWS IS NOW GATED — AND ITS NUMBERS ARE
  DERIVED, NOT TRANSCRIBED.** `codelab/dead-mans-handle.md` was the
  one judge-facing document no gate read. The gate derives **17
  claims** out of the signed manifest, the governor contract, the
  shipped headers, the code and the evidence archive, and requires the
  codelab to state each one: the two CPUs, the lookahead horizon, the
  PCA9685 address, the tape capacity, the recovery hysteresis, the
  hold-to-home delay, the watchdog, the dead-man lease in
  milliseconds, the coherence window, the flight recorder's ring and
  page size, the v1 and v2 frame sizes, the v2 CRC's coverage, the
  coherence modulus, and the archived bring-up story's envelope-veto
  counts.

  **DERIVED, NOT TRANSCRIBED, IS THE WHOLE POINT.** If the manifest's
  lookahead changes from 10 to 12, the codelab's "10-tick" stops
  matching and the build fails — and nobody has to remember to update
  a document. A codelab whose numbers have drifted away from the code
  is worse than no codelab: a judge follows it, sees something
  different from what it promises, and concludes the system does not
  do what it says.

- **THE v1 AND THE v2 FRAME-SIZE CLAIMS ARE CONTEXT-SCOPED, BECAUSE
  BOTH FRAMES ARE 32 BYTES.** The first version of the gate matched a
  bare "32-byte" for each of them — so the two claims were the same
  claim wearing two hats, and a codelab that quoted the v2 size in the
  wrong place would still have satisfied the v1 claim. The v1 claim is
  now anchored on the line that names the `LATH` frame and the v2 claim
  on the line that names protocol v2. A claim that cannot fail on its
  own is not a claim.

- **THE MUTATIONS ARE THIRTEEN, ONE PER RULE.** Five on the register:
  a check that can skip is not declared; an entry carries no reason;
  the register names a check that does not exist; the reason does not
  name the blocker; one check is declared twice. Five that drift the
  **codelab** away from the system: the wrong CPU, the wrong lookahead
  horizon, the wrong bring-up story, the wrong lease, the wrong page
  size. Three that drift the **source** away from the codelab: the
  shipped header's dump page size changes, the supervisor's coherence
  mask changes, and the guest's own wire-v2 frame grows. The last
  three are the direction that matters — a codelab that quotes a
  number the system no longer has is a judge following instructions
  that do not describe the machine in front of them.

### 4s. Facts about the PLAIN PROFILE'S CONSOLE DISCIPLINE

- **A CONSOLE WRITE INSIDE THE SUPERVISOR'S DEAD-MAN WINDOW IS A
  SAFETY EVENT, NOT A DIAGNOSTIC.** The supervisor's dead-man is ARMED BY
  THE FIRST FRAME: it counts ticks in which no proposal arrived, and
  `timing.watchdog_ticks` is 2 — two milliseconds. A console write inside
  that window stops the guest from producing frames while the kernel's
  console thread pushes the marker out through the emulated PL011 at the
  measured **1.3–1.8 ms per character**. The supervisor sees an empty
  ring for two ticks, fails closed into HA-HOLD → HA-HOME, retracts
  `theta` to 0, and turns every later frame into a spurious RATE veto.
  A diagnostic that can change the measured quantity is a defect.

- **THE PLAIN v1 PROFILE SHIPPED WITH THAT DEFECT, AND THE ARCHIVE
  ALREADY CONTAINED THE PROOF.** The plain profile printed its nine
  phase markers BETWEEN the phases. Measured on the QEMU AArch64 target
  on 2026-11-29, the shipping tree reproduced the archived bring-up's
  run 1 **EXACTLY** — 84 proposals, 8 wire faults, 51 envelope vetoes,
  last proposal at seq 25 — against an archive whose canonical session
  says 84 / 12 / 7 with the last proposal at seq 80
  (`docs/evidence/on-target/02-run1-51-envelope-vetoes.txt`). With the
  plan moved in front of the first frame the same tree reported 84 / 12 /
  7 with a proposal-backlog peak of 28 frames — the canonical
  signature, exactly.

- **THE REGRESSION WAS INVISIBLE, AND THAT IS THE PART WORTH
  RECORDING.** The kernel's `printk_devkmsg` rate limit defaults to
  `"ratelimit"` (10 messages per 5 seconds per process), so the plain
  profile's fourteen markers were **MOSTLY SILENTLY DROPPED** — and a
  dropped marker costs no console time. Commit `2eba17b` lifted that
  limit, because "a marker that vanishes without anyone noticing is a
  lie", and that fix made the markers VISIBLE — and the visibility moved
  the timing it was not supposed to touch. The scripted GOVERNOR
  profile, the W4 probe, the W5 watcher and the U-4 soak were all
  rebuilt around the rule "print the plan BEFORE the session opens, then
  be quiet"; the plain v1 profile was the one profile with **no
  console-discipline gate**, so it was the one profile the rule never
  reached. **A fix that makes a silent drop visible can change the
  timing it did not touch.**

- **THE FIX MIRRORS THE GOVERNOR PROFILE'S PATTERN, AND ITS WAIT IS
  DERIVED.** The plain profile now prints its whole nine-phase plan
  before the first frame, waits `LATCH_PLAIN_CONSOLE_DRAIN_MS`
  (2100 ms) for the host to drain, and writes **nothing** to the console
  between its frames. The end-of-suite marker is kept: it follows the
  400 ms silence, after the session is over. The wait is not guessed —
  `tools/consistency_check.py` counts every character the plain build
  can print before its first frame (the start-up markers **and** the
  plan), adds the kernel's ~15-character timestamp prefix per line,
  multiplies by the measured 1.8 ms/char upper bound, and fails the
  build if the constant is shorter than that. **Grow the plan and the
  wait has to grow with it.** A `/dev/kmsg` write returns as soon as the
  record is in the kernel's ring buffer; the HOST keeps serving it
  afterwards, so the wait is for the HOST, not for the write.

- **THE GATE HAS SIX RULES, AND EVERY ONE OF THEM CAN FAIL.** (1) no
  marker between the first and the last frame; (2) a post-suite marker
  must follow a silence ≥ the **signed** watchdog, derived from
  `timing.watchdog_ticks` × `timing.period_us` in the manifest rather
  than typed into the gate; (3) the drain sits after the last pre-frame
  marker and before the first frame — and there must be **exactly one**
  drain, because a gate that reads only the first occurrence can be
  satisfied by a drain in the right place while a second one sits in
  the wrong one; (4) the wait covers the plan's measured cost; (5) no
  pre-frame marker may be **loop-carried**, because the cost model counts
  a marker once per call site and a loop-carried marker prints once per
  iteration; (6) the plan has a line for every fault class, whose count
  is derived from the source's own `Fault class N` comments.

- **THE MUTATIONS ARE EIGHT, ONE PER RULE.** A marker moves back inside
  the window; the drain is removed; the drain is shorter than the
  measured plan cost; the drain moves **before** the plan; the drain
  moves **after** the first frame; the final silence is shorter than the
  signed watchdog; a marker is printed after the last frame but before
  the silence; and a start-up marker is moved back into the retry loop.
  The fifth one is the interesting one: it was first written to move the
  drain to just before the suite's first `for` loop — which is *still
  before* the first frame, because the `send_frame()` is inside the
  loop — so the gate correctly passed it. **The mutation was wrong, not
  the gate**, and it was rewritten to put the drain after the first
  `send_frame()` inside the loop, where it really is inside the
  supervised window.

### 4t. Facts about the TRANSPORT (the transport-cover rule)

- **THE TRANSPORT DOES NOT DELIVER FRAMES AT A STEADY RATE, AND ITS GAP
  IS LONGER THAN THE SUPERVISOR'S DEAD-MAN.** The supervisor's dead-man is
  `timing.watchdog_ticks` × `timing.period_us` = 2 × 1000 µs = **2 ms**.
  The guest→host path is the hypervisor's virtio-console vdev, and it hands
  the host what the guest wrote **in bursts**, with gaps between the
  bursts. MEASURED on the QEMU AArch64 `virt` target on 2026-11-29, with
  the **host** side instrumented: the worst inter-arrival gap at the
  ingest was **6296 µs** for the shipped burst producer — **three**
  dead-man windows.

- **THE INSTRUMENT, AND WHY IT SETTLES THE QUESTION.** `qnx/latch_ingest.c`
  recorded, for every frame it read, the wall time at which the frame
  arrived and **how long the `read()` itself took**, and printed the whole
  timeline as ONE write once the suite had been forwarded. The `read_us`
  column is what makes the measurement a measurement and not a guess:
  at every burst boundary the read took **as long as the gap** (the ingest
  was **blocked waiting for the data**), while the frames *inside* a burst
  came back in ~130 µs (they were **already buffered**). So the data was
  not there. The transport delivered in bursts. A single copy of the frames
  at the guest would have shown the same thing and proved nothing.

- **THE GAP IS THE TRANSPORT'S, NOT THE PRODUCER'S.** The same instrument
  on the same transport measured **4198 µs** for a producer that wrote one
  frame per call at 900 Hz, **4606 µs** for that same producer with the
  vdev's forwarding-pulse priority raised from `sched 60` to `sched 70`
  (**so the forwarding priority is NOT the cause**), and **5843 µs** for a
  producer that wrote four frames per call at ~800 Hz. The supervisor's
  tick rate is ≈ 1000/s in wall time (9 status blocks, tick deltas
  1488–1505 per ~1.5 s poll interval), so the dead-man really is 2 ms.

- **A PACED PRODUCER CANNOT SURVIVE THIS TRANSPORT, AND THE MEASUREMENT
  SAYS SO.** A producer at 900 Hz with one frame per write has **no
  backlog** — it offers frames at 900/s while the supervisor consumes
  1000/s, so the ring never builds a cover. MEASURED: 84 proposals, **8**
  wire faults, **74** envelope vetoes where the design calls for 7, a
  proposal-backlog peak of **0–1** frames, and the last accepted proposal
  at seq 2. Four-frame batches were starved too (74 vetoes). The shipped
  **burst** producer — 4 frames every 200 µs, i.e. 20 000 frames/s against
  a 1000 frames/s consumption, a 20× overrun — produced the healthy
  **84 / 12 / 7** with a backlog peak of 24–44. **A paced producer was
  tried, measured, and REVERTED.** The burst is not laziness: it is the
  cover.

- **THE COVER IS A REQUIREMENT, SO IT IS ON THE RECORD.** The
  transport's worst-case gap is DATA, in
  **`tools/transport_requirements.tsv`** — transport, gap in µs, class, and
  a prose reason with the date and the instrument — because a requirement
  with no provenance is an assertion. The transport's KEY is derived by the
  gate from `qnx/latch_qemu_virt.qvmconf` (the vdev type and the host-side
  program its `hostdev` option spawns), so a transport that is renamed or
  replaced stops matching instead of silently inheriting another
  transport's requirement.

- **THE GATE DERIVES EVERYTHING IT CHECKS.**
  `verify_transport_cover_meets_the_deadman()` derives the dead-man window
  from the signed manifest; the required cover from the gap and the tick
  period (`ceil(gap_us / period_us)` frames); the producer's **offer rate**
  from the guest source's own constants (`LATCH_GUEST_FLUSH_FRAMES`,
  `LATCH_GUEST_PACE_US`) and requires it to **overrun** the consumption rate
  — because a producer that does not overrun can never build a cover; and
  the cover itself from the **archived session's** measured proposal
  backlog. It also requires the archived session to show the guest
  policy's **designed** envelope-veto count, because a backlog that is big
  enough on paper is not the same as a session that was not starved: the
  starvation signature is a burst of spurious RATE vetoes.

- **THE CAPTURE TOOL PROVED THE RULE ON ITS FIRST RUN.** The rewritten
  on-target capture booted the typed-launcher image, handed the exclusive
  writer over under observation, triggered the verifier as
  `latch_verify_t`, and then compared the session's signature with the
  guest policy's **derived** signature — **before** it pruned anything.
  On a host that was under memory pressure the session came back
  **84 / 8 / 74** instead of 84 / 12 / 7, and the capture **QUARANTINED**
  it under `docs/evidence/on-target/FAILED/` and left the good archive
  untouched. **A capture that publishes a starved session is worse than no
  capture**, because the archive is what a judge quotes.

- **THE COVER WAS NEVER THE THING THAT BROKE.** This is the measured
  finding, and it corrects the earlier reading of the same data. The
  starved runs **did** build a cover — the proposal-backlog peak was
  **25–27 frames** in some starved sessions and **3** in others, against
  the **7** frames the 6296 µs gap requires and the **24–44** a healthy
  session holds — so the transport's gap was *absorbed* exactly as the
  rule says it should be, and the transport's gap was **not** the cause.

- **WHAT ACTUALLY FAILED, AND IT IS TWO THINGS THAT COMPOUND.** Both were
  measured, on the host side and in the guest's own telemetry:
  - **THE TRANSPORT'S SUSTAINED RATE FELL BELOW THE SUPERVISOR'S
    CONSUMPTION RATE.** The supervisor consumes **one** proposal per
    **1 ms** tick. The transport delivered the burst at a mean
    inter-arrival gap of **1254 µs** (≈ **798 frames/s**) on the starved
    runs — **below** the 1000/s the supervisor consumes, so the backlog
    could never build — against **571–635 µs** (≈ **1575–1751 frames/s**)
    on the healthy ones, which is **above** it, so the backlog built to
    24–44 and the dead-man never saw an empty ring.
  - **THE SUPERVISOR'S OWN DECISION THREAD WAS DELAYED PAST THE DEAD-MAN.**
    Its worst decision latency was **2 410 544 ns (150 659 cyc)** against
    the signed **2 000 000 ns** window on a saturated host, and
    **882 240–1 313 904 ns** on an idle one. A 2.4 ms decision latency is
    the supervisor missing two ticks, which empties the ring by itself.

  Either one alone empties the ring for two ticks. Together they make the
  session unrecoverable.

- **THE SYSTEM DID EXACTLY WHAT IT IS SUPPOSED TO DO.** A 2 ms dead-man
  cannot tolerate a 6.3 ms transport gap; the **cover** is the only thing
  that makes the signed contract and the shipped transport compatible at
  all. When the cover could not be built, the supervisor failed closed,
  retracted the plant to home, and turned the guest's later frames into
  spurious **RATE** vetoes (74 instead of the designed 7). That is the
  safety property working, not a defect — and the archive must not
  present such a session as evidence about the plant.

- **EVERY TREE-SIDE EXPLANATION WAS MEASURED AND RULED OUT.** The starved
  signature survived: a **paced** producer (900 Hz, one frame per write);
  a **larger** producer flush (**16** frames per call instead of **4**);
  a **longer** console drain (**6000** ms instead of **2100** ms); the
  vdev's forwarding-pulse priority (`sched 60` → `sched 70`); a
  **`CPUWeight=10000`** systemd scope for the capture (verified: the
  scope's `cpu.weight` was 10000 against the browser's 100); a **cgroup
  CPU quota** (there was none: `cpu.max` was `max 100000` at every level
  and `nr_throttled` was 0); **steal time** (`/proc/stat`'s steal column
  was 0 throughout); and **major page faults** (QEMU's `majflt` counter
  stayed at **0**, so it was never waiting on a swap-in). The host gave
  the guest ~**69 %** of one core. None of these changed the outcome, so
  none of them is the cause.

- **THE HOST'S LOAD IS PART OF THE MEASUREMENT, AND THE RECORD SAYS SO.**
  The healthy session was measured on a host with ~7–8 GiB available and
  no swap pressure; the starved ones with ~1.2–4.5 GiB available and
  zram swap in use. **MemAvailable** is the cheap, honest predictor: the
  capture is only a measurement of the code when the host can run it.
  The archive's session is therefore a measurement of the code **on a
  host that can support the measurement**, and the capture says so
  when it cannot.

### 4u. Facts about the SHIPPED guest initramfs (the shipped-artefact rule)

- **A CROSS-COMPILED BINARY IS TOOLCHAIN-DEPENDENT, AND THE TOOLCHAIN IS
  IN THE BINARY.** The plain guest's `/init` carries the compiler's own
  identification in the ELF's `.comment` section:

      $ readelf -p .comment init
        String dump of section '.comment':
          [     0]  GCC: (GNU) 16.2.1 20260819 (Red Hat Cross 16.2.1-1)

  So the tracked `guest/linux-guest.initrd` is a function of the SOURCE
  **and** of the COMPILER. The hosted runner's GCC is not the author's
  GCC, so the two builds differ **even from identical sources**. The
  old Makefile comment — "the build is REPRODUCIBLE ... so rebuilding it
  leaves the tree byte-identical" — was true for a given toolchain and
  false across toolchains, and it was false in a way that MATTERED.

- **THE BUILD USED TO OVERWRITE THE TRACKED ARTEFACT, AND THAT WAS A
  DEFECT WITH TWO FACES.** `guest-initrd` wrote `$(GUEST_INITRD)` — the
  tracked path — directly:
  1. a CI job that compiled the guest left the checkout holding a
     **different binary than the repository ships**, so every later check
     verified a tree that was not the tree being shipped;
  2. the on-target capture's provenance (the guest binary's SHA-256) is
     compared with the tree's initramfs, so the hosted runner's rebuild
     made the consistency gate report **"the archive is STALE"** when the
     archive was not. **The gate was right and the build was wrong.**
     That is the whole lesson: a gate that says "this evidence is not
     the current code's own evidence" must be believed even when it
     names the gate's own tree.

- **THE SHIPPED ARTEFACT AND THE BUILD OUTPUT ARE NOW TWO FILES.**
  `$(GUEST_INITRD_BUILD)` is where the compiler's output goes;
  `$(GUEST_INITRD)` is the tracked artefact the repository ships, the
  build files package into the IFS, and the archive's provenance names
  by digest. **Exactly one target may write the tracked path** —
  `guest-initrd-ship` — because refreshing a shipped artefact is an
  **ACT**, not a side effect of a build. The gate
  `verify_a_build_never_overwrites_a_shipped_artefact()` derives that
  from the Makefile's own recipes.

- **THE FRESHNESS COMPARISON IS TOOLCHAIN-AWARE, ON PURPOSE.** "Same
  compiler, different bytes" means the SOURCE changed and the shipped
  artefact was never refreshed — a real defect, and it **fails**. "Different
  compiler, different bytes" means the TOOLCHAIN changed, which says
  nothing about the source — that is **reported, not failed**. A checker
  that only compared the bytes would fail every CI run on a different
  compiler, and the obvious "fix" would be to delete the check; a checker
  that excused every difference would never catch a stale artefact. The
  compiler's identification is read out of the ELF's **section table**,
  by section name, not by searching the bytes for a familiar string.

- **WHAT CI NOW ASSERTS ABOUT IT.** The hosted runner compiles the guest
  (the source still builds), compares the rebuild with the shipped
  artefact, and then asserts that the **tracked file is unchanged** —
  because a CI job must not leave the checkout holding a different
  binary than the one it is testing. The limit of the check is stated
  rather than hidden: on a DIFFERENT compiler the bytes cannot be
  compared, so the shipped artefact's freshness is decided **on the
  toolchain that produced it**. The chain that the on-target archive's
  provenance rests on is therefore: the archive names the shipped
  binary by digest, and `check-guest-initrd` proves that the shipped
  binary is what this toolchain builds.

- **THE BLIND-SPOT GATE ALSO FORBIDS CI FROM RUNNING THE REFRESH — AND
  THAT IS WHY THE EXEMPTION IS NOT DECORATIVE.** The CI blind-spot gate
  derives its obligations from the Makefile **and from the
  documentation**, so the moment `AGENTS.md` tells a reader to run
  `make guest-initrd-ship`, that target becomes an obligation: "a check
  this tree ships, that CI never reaches". The honest answer is **not**
  to wire it into CI — a CI job that refreshed the tracked artefact
  would leave the checkout holding the runner's binary instead of the
  repository's — but to put it on the record:

      guest-initrd-ship <TAB> RECORD <TAB> <the reason>

  The class is **RECORD** because refreshing the shipped initramfs
  invalidates the archived on-target session, whose provenance names
  that binary **by digest**; the re-capture needs the QNX SDP to build
  the IFS and the Linux guest `Image`, and the archive is the RECORD of
  one canonical run that CI **verifies** rather than rewrites. The
  blind-spot gate has a second rule for this now: **CI must not REACH
  a target that rewrites a tracked artefact** — the other direction of
  the same danger, and the one that would actually dirty the checkout.
  Both rules read the writer set from **one** derivation
  (`_targets_writing_the_shipped_artefact()`), so two gates cannot
  disagree about which targets those are.

### 4v. Facts about the TWO runners (CI-EXPANSION-D)

- **A GREEN HOSTED CI IS A CLAIM ABOUT THE HOSTED RUNNER ALONE.** The
  hosted runner has no QNX SDP, no QEMU and no Linux guest kernel
  `Image`, so every check that needs one of them is a blind spot **on
  that runner** — and that is the v13 audit's blind spot 1, which no
  amount of hosted CI can close, because the tools are simply not there.
  A badge that said "everything passed" would be saying something false
  about the on-target half of the system. The remedy is a **second
  runner**, and the second runner is
  `.github/workflows/on-target.yml`: a **self-hosted** machine with the
  SDP 8.0, QEMU, the cross compiler and the guest `Image`.

- **THE TWO RUNNERS ARE NEVER CREDITED TO EACH OTHER.** This is the
  rule that makes the pair honest rather than decorative. A check is
  "reached by the hosted runner" only if `.github/workflows/ci.yml`
  reaches it, and "reached by the on-target runner" only if
  `.github/workflows/on-target.yml` reaches it. The hosted pipeline's
  reach is the **hosted** pipeline's own reach — not a check the
  on-target workflow happens to run, and not a check the hosted pipeline
  merely *mentions* in a comment.

  **THE KEY IS WHAT THE HOSTED PIPELINE ACTUALLY REACHES, NOT HOW IT
  WAS CLASSIFIED.** `mutation-check` mentions the language model and the
  evidence archive in its own text, so its *classification* says MODEL
  and RECORD; the hosted runner runs it perfectly well all the same. A
  rule keyed off the classification would therefore demand that the
  self-hosted runner run the mutation battery — and the on-target
  register would have to carry a row saying "the on-target runner does
  not run the battery", which is true but for the wrong reason and says
  nothing about the on-target checks. Keyed off the actual reach, the
  rule asks the right question: *what does the hosted pipeline NOT run
  that the self-hosted runner could?*

- **THE DERIVATION IS DERIVED, EVERY PART OF IT.** The runners come
  from the workflows' own `runs-on:` labels, the triggers from the
  workflows' own `on:` blocks, the commands from the workflows' own
  `run:` blocks, and the obligations from `qnx/Makefile` **and the
  documentation** — the same derivation §4p uses for the hosted half.
  The parser is **one** file, `tools/workflow_jobs.py`, shared with the
  local CI mirror: two parsers would be two opinions nobody
  cross-checked, and the second one would be the wrong one the day the
  workflows change. It is hand-rolled on purpose — PyYAML is not in the
  hosted image, and a *policy statement* that only a library can explain
  is a policy statement nobody audits. It is deliberately conservative:
  anything it cannot read it reports as MISSING rather than guessing.

- **A SELF-HOSTED WORKFLOW IS NEVER TRIGGERED BY A PUSH.** A
  self-hosted runner is a licensed workstation with the QNX SDP on it.
  Triggering it on every push of every branch means running whatever
  the branch contains on a machine that holds a licence. The on-target
  workflow runs on `workflow_dispatch` (a human asks) and on the
  nightly schedule (`cron: "17 4 * * *"`). The gate fails if `push`,
  `pull_request` or `pull_request_target` appears in its triggers.

- **ALL HOSTED WORK LIVES IN `ci.yml`.** The blind-spot gate reads
  `ci.yml`. A hosted job in ANOTHER workflow would be a check the
  runner can run and the gate cannot see — the same blind spot, one
  directory deeper. So every workflow other than `ci.yml` must consist
  of self-hosted jobs only, and `ci.yml` must contain no self-hosted
  job: a self-hosted job there would make the on-target checks look
  like hosted checks, on a machine that holds a licence.

- **THE TWO REGISTERS ARE SEPARATE FILES, ON PURPOSE.**
  `tools/ci_exemptions.tsv` describes the HOSTED runner and
  `tools/ci_on_target_exemptions.tsv` describes the SELF-HOSTED one. A
  limitation of one runner is not a limitation of the other: the hosted
  runner lacks SDP, QEMU and IMAGE; the self-hosted runner has all
  three and lacks only the untracked language model (MODEL) and the
  right to rewrite the committed record (RECORD). Merging them into one
  file would make "the runner cannot do this" mean two different
  things, and the gate could not tell which. Both have the same shape
  — pattern, blocking class, prose reason — and both are DATA, so a
  judge can read the whole policy in one place and the mutation battery
  can take the policy apart without taking the gate apart.

- **THE LOCAL MIRROR SKIPS THE SELF-HOSTED JOB, AND SAYS SO.**
  `tools/run_ci_locally.py` is the mirror of the pipeline. A mirror
  that PRETENDED to run the self-hosted job would report a pipeline
  green that it never ran — the same invisible-blind-spot shape, one
  level down. So the mirror must skip the job, print WHY it is
  skipping it, and count the skip separately: **a skip is a THIRD
  outcome, not a pass and not a failure.** The gate checks this
  **behaviourally** — it asks the mirror what it would do, and checks
  the answer — rather than by grepping for a string. It also checks the
  opposite direction: the mirror must NOT skip the hosted job, because
  the hosted pipeline is what gates every commit.

- **WHAT IS STILL OPEN, STATED PLAINLY.** The self-hosted runner is
  **not provisioned** in this repository: the workflow, its rules and
  its register are here, but the machine that carries the SDP licence
  is not. Until it is, the on-target checks are a *documented
  pipeline*, not a green one — and the archive under `docs/evidence/`
  is what the on-target claims rest on in the meantime. Do not let the
  two be confused: the gate says the on-target pipeline is WIRED; only
  a run of it can say it is GREEN.

### 4w. Facts about the WIRE CONTRACT (the trust boundary, in bytes)

- **THE FRAME IS IMPLEMENTED TWICE, AND THAT IS CORRECT.** The guest
  packs it (`guest/latch_action.c`, freestanding AArch64 C) and the
  trusted supervisor parses it (`qnx/governor_wire.c`). The guest must
  NOT link against the host's code — it is the untrusted side — so the
  two implementations are separate by design. What must not be separate
  is the **format**.

- **THE FORMAT IS DEFINED ONCE: `shared/latch_wire.h`.** It is a
  freestanding header (`<stdint.h>`, `<stddef.h>`, nothing else) that
  BOTH sides include: `qnx/latch_protocol.h` (the host) and
  `guest/latch_action.h` and `guest/latch_guest_init.c` (the guest). It
  carries the magic, the two versions, the joint byte, the frame size,
  the CRC's polynomial, the CRC's coverage, the v2 field offsets, the
  message kinds, the legacy demo flags, the NaN sentinel — **and the
  CRC-32 implementation itself**. Before this, the magic, the versions,
  the joint byte, the size, the polynomial and the offsets were written
  out again in each implementation: **seven places, fourteen constants,
  and NOTHING that compared them.**

- **THE FAILURES THAT DUPLICATION ALLOWS ARE NOT ALL LOUD.** This is
  the reason the rule is worth enforcing:

  | what drifts | what happens | what it looks like |
  |---|---|---|
  | the magic | the host drops **every** frame | "the guest went quiet" |
  | the CRC's coverage | the host drops **every** frame | "the transport is noisy" |
  | the CRC's polynomial | the host drops **every** frame | "the transport is noisy" |
  | a **field offset** | **nothing is dropped at all** | **nothing at all** |

  The last row is the dangerous one. A wrong offset is not a failure:
  the supervisor reads the wrong number and applies the wrong angle, and
  the plant does exactly what the frame asked, just with the wrong
  bytes.

- **THE CRC IMPLEMENTATION IS SHARED, AND THAT IS THE POINT.** There
  used to be two copies of the CRC-32 — a `static inline` in
  `qnx/latch_protocol.h` and an exported function in
  `guest/latch_action.c` — with the polynomial written out twice. Two
  copies of a CRC are two chances to compute different CRCs for the
  same bytes. There is now ONE, `static inline` in the shared header:
  each side still gets its own machine code, compiled by its own
  compiler, inside its own binary. **A SHARED INTERFACE, NEVER A SHARED
  OBJECT** — that is the pattern the trust boundary requires.

- **THE GUEST'S HEADER AND THE HOST'S HEADER ALIAS THE SAME NAMES.**
  `LATCH_WIRE_V2_SIZE`, `LATCH_WIRE_JOINT_DEFAULT`,
  `LATCH_GOV_KIND_*`, `GOVERNOR_WIRE_FRAME_BYTES` and the rest survive
  as **aliases** (`#define X Y`, never `#define X 32u`), so every
  existing user of them keeps working unchanged and neither side can
  drift. The gate enforces this: **no C or C++ file outside
  `shared/latch_wire.h` may DEFINE a wire constant with a literal.**

- **THE PYTHON COPIES ARE CHECKED INSTEAD OF SHARED.** A Python module
  cannot include a C header, and `tools/governor_client.py` is an SDK a
  user may copy out of the tree, so its constants stay as literals. The
  gate therefore checks every Python copy's **value** against the
  canonical header, mapping the Python name onto the canonical constant
  by **suffix** (`_MAGIC`, `_VERSION_V1`, `_VERSION_V2`, `_JOINT`,
  `_NAN_MRAD`, `_SIZE`/`_FRAME_BYTES`, `_FLAG_*`). The names that carry
  a **fault bit** (`FAULT_MAGIC`, `MAGIC_FAULT`) are not wire constants
  and are excluded by name.

- **THE FIELD OFFSETS ARE DERIVED FROM THE GUEST'S OWN STRUCT.** The
  gate parses the packed `latch_wire_v2_t` out of
  `guest/latch_action.h`, computes each field's offset **from the
  field's type**, and requires the canonical header's
  `LATCH_WIRE_OFF_*` to agree. So the layout is not a list somebody
  maintained: it is the layout the compiler will use. The struct must
  also be **packed** — otherwise the compiler may insert padding and
  the struct's offsets stop being the wire's offsets.

- **THE CONFORMANCE TEST IS NOT "BOTH ACCEPT A GOOD FRAME".** It is:
  *for every frame, the two implementations reach the SAME conclusion
  about the bytes.* `qnx/latch_wire_conformance_test.c` compiles the
  guest's packer, checker and restamp **and** the host's parser into
  ONE program, and asks them about every byte of every frame: each
  kind round-trips field by field; a corrupted magic, version, joint,
  sequence number, confidence or CRC is rejected by BOTH; a short frame
  is rejected by both; the guest's restamp still passes the host; and a
  **universal sweep** — every byte × every mask, with the CRC
  **re-sealed over the corrupted bytes** so that only the STRUCTURE can
  reject — proves the two sides never disagree about a frame's
  structure. Re-sealing is what makes the sweep meaningful: without it
  the CRC would reject everything and the sweep would prove nothing.

- **THE HOST IS ALLOWED TO BE STRICTER, AND THE GATE KNOWS IT.** The
  host's parser also applies the **kind rules** (a command needs an
  explicit unit id; a heartbeat carries no command; ...), and the
  guest's structural checker deliberately does not: the host owns the
  safety decision, the guest only owns the structure. So the host may
  report `LATCH_FAULT_RESERVED` where the guest says "well formed".
  What may NOT happen is the host reporting `LATCH_FAULT_MAGIC` or
  `LATCH_FAULT_CRC` where the guest found the frame well formed — that
  would be a disagreement about the BYTES, which is exactly the drift
  this file exists to catch.

- **THE GATE IS DERIVED, EVERY PART OF IT.** The canonical values come
  from the canonical header; the field offsets come from the guest's
  struct; the Python copies' expected values come from the canonical
  header; the freestanding rule comes from the header's own includes;
  and the "both sides use it" rule comes from scanning the tree for
  the include. Nothing is hand-listed. The gate also checks the
  arithmetic — the CRC's HEAD coverage ends where the CRC field begins,
  and its TAIL coverage ends where the frame ends — so a coverage that
  does not line up with the offsets is a build failure, not a silent
  protocol change.

- **WHAT IS STILL OPEN, STATED PLAINLY.** The v1 frame's layout is
  carried by the guest's `lath_frame_t` struct and by `liar.py`'s
  `struct` format strings; those are checked by the host's own
  `_Static_assert`s and by the 200-tick suite, not by this gate's
  struct derivation. The v2 frame — the one the GOVERNOR path uses — is
  fully derived.

### 4x. Facts about `slog2` (the supervisor's LIVE diagnostic channel)

These were read out of the installed QNX SDP 8.0 sysroot on 2026-11-30,
while building the A07 diagnostic channel. They cost a boot cycle and a
long read of `sys/slog2.h`; read them before touching `qnx/latch_slog.c`.

- **`slog2_register()` TAKES THREE ARGUMENTS IN SDP 8.0, AND THE SECOND
  ONE IS AN ARRAY.** The installed
  `~/qnx800/target/qnx/aarch64le/usr/include/sys/slog2.h` declares

  ```c
  int slog2_register(const slog2_buffer_set_config_t *__config,
                     slog2_buffer_t *__handles, _Uint32t __flags);
  ```

  — so the call is `slog2_register(&config, handles, flags)` with
  `handles` a `slog2_buffer_t[]` of one handle **per configured buffer**.
  The earlier draft of this module used the **TWO-argument** form
  (`slog2_register(&config)`), which does not exist; the compile error
  would have been on the target only, because the host build has no
  `slog2` at all.

- **`slog2f()` TAKES THREE ARGUMENTS BEFORE THE FORMAT STRING.** The
  installed header declares

  ```c
  int slog2f(slog2_buffer_t __buffer, int __code, int __severity,
             const char *__format, ...);
  ```

  and the header's own `__format__(__printf__, 4, 5)` attribute says so
  independently: the format string is the **fourth** parameter. **This
  corrects an earlier note in this project**, which had claimed the
  format string was the *third*.

- **THE RETRY LIMIT IS OFF BY DEFAULT, AND THAT IS THE SAFETY FACT.**
  The header says of `slog2_register()`: *"A maximum number of retries
  when writing to the buffer can be specified via slog2_register() by
  passing the `SLOG2_LIMIT_RETRIES` flag and setting the number of
  retries desired via `slog2_buffer_set_config_t.max_retries`. By
  default, there is no limit."* So the **default is an unbounded retry**
  — and an unbounded retry inside the supervisor's SCHED_FIFO 63 decision
  loop is a defect, not a default to accept. The bound has to be
  **asked for**: `SLOG2_LIMIT_RETRIES` in the flags word **and**
  `max_retries` set in the config. `SLOG2_LIMIT_RETRIES` is `(1 << 8)`.

- **THE SEVERITIES ARE NUMBERS, AND THE HEADER SPELLS THEM OUT.**
  `SLOG2_SHUTDOWN 0`, `SLOG2_CRITICAL 1`, `SLOG2_ERROR 2`,
  `SLOG2_WARNING 3`, `SLOG2_NOTICE 4`, `SLOG2_INFO 5`, `SLOG2_DEBUG1 6`,
  `SLOG2_DEBUG2 7`. `SLOG2_MAX_BUFFERS` is **4**. The shipped header
  (`qnx/latch_slog.h`) re-spells the five severities the module uses so
  the file compiles on a POSIX host, and `qnx/latch_slog.c` carries five
  `_Static_assert`s that tie the copy to the platform's — **because a
  copy of a platform constant that is not asserted is a copy that rots
  into a lie**, and a log line that says CRITICAL and is filed as INFO is
  exactly that lie.

- **`slog2info -W` IS THE LIVE-FOLLOW MODE, AND THE REVIEW NEVER
  DEMONSTRATED IT.** The installed `slog2info` binary's own usage text
  reads: *"-w / -W  Wait mode … [-w] Prints all available older logs
  prior to live; [-W] Ignores all older logs and starts live
  streaming"*. It also takes `-e code1,code2,…` and `-b bset1,…`
  filters. The review of 2026-11-30 found that the project's claims
  about live diagnostics had never been demonstrated on the target, so
  the `-W` follow was proved on the QEMU AArch64 `virt` take
  (N-03) and the transcript is in the verification folder.

- **`slog2info` AND `slogger2` ARE BOTH ALREADY IN THE IFS, AND THE
  POLICY ALREADY ALLOWS THE CHANNEL.** `dumpifs` on the built image
  shows `proc/boot/slogger2` and `proc/boot/slog2info` present, and
  `qnx/latch.secpol` already carries `type slogger2_t;` (`:36`),
  `allow_attach slogger2_t /dev/slog2*;` (`:190-193`) and
  `allow latchd_t slogger2_t:channel connect;` (`:235`). **So the
  A07 work needed NO security-policy change at all** — the channel was
  already permitted and the module was simply missing.

- **THE HOST SIMULATION HAS NO `slog2`, AND `host-sim` IS BUILT FROM
  THE SAME SOURCE LIST AS THE TARGET.** `qnx/Makefile` builds `host-sim`
  from the **same** source list as the supervisor, so
  `qnx/latch_slog.c` must carry an `#ifdef __QNXNTO__` split, and
  `-lslog2` must be on the **target's** link line **only**. The
  Makefile therefore carries a `SLOG2_LDFLAGS` block that is EMPTY for
  `host-sim` and `native`, and the gate
  `verify_slog_diagnostics_are_bounded()` reads that block as three
  **branches** — "empty on the host" and "present on the target" are two
  different facts about one variable, and a check that only looked for
  `-lslog2` *somewhere* would be satisfied by a block that put it on the
  host as well.

- **A DIAGNOSTIC ON THE SAFETY CORE MUST BE AN EVENT, AND THE EDGE HAS
  TO BE COMPUTED IN THE MODULE.** The supervisor runs at 1 kHz, so a line
  per tick is 1000 lines a second — which drowns the 8-page buffer and
  hides the event that matters. The edge needs the **previous** tick's
  facts, and the call site does not have them: the module keeps them
  (`g_slog_prev`). So the call site hands the module the tick's facts
  **unconditionally**, and the module decides. A conditional at the call
  site would be the policy leaking back out, and a second call site
  would be a second implementation of it — hence the gate's rules:
  **exactly one** call, **no `return`** anywhere in the tick's body
  (the idle path used to `return` early, so a skipped tick would be
  compared against a tick two ticks old), and the call as the **last
  statement**.

- **A GATE THAT COMPILES THE PROJECT'S OWN TEST IS CIRCULAR.** "The
  shipped test says PASS" proves nothing about the property if the test
  is the thing that can be weakened. So `verify_slog_diagnostics_are_bounded()`
  writes **its own probe** at run time, compiles it against the shipped
  module, and states the property in the gate's own terms — three
  refused ticks produce **EXACTLY ONE** event; a clean tick produces
  **NONE**; a rung change, a newly latched fault bit, and the **first**
  lease expiry are each their own event; and a **sustained** lease
  expiry is **not** re-reported every tick. The project's own host test
  is run too, because a broken shipped test is still a broken tree — but
  it is not the proof.

---

- **A BOUNDED WRITE ON THE SAFETY CORE IS STILL A WRITE ON THE SAFETY
  CORE, AND IT MEASURED LIKE ONE.** This is the measured lesson of
  2026-12-04, and it cost a whole day to learn, so it is written down
  with the numbers.

  The supervisor runs its decision loop at **SCHED_FIFO 63** on CPU 0,
  and the signed contract's dead-man is **2 ms**
  (`timing.period_us` 1000 × `timing.watchdog_ticks` 2). The `slog2`
  integration added in commit `2c36bc7` wrote the diagnostic **on that
  thread**: `latch_slog_tick()` computed the edge and called `slog2f()`
  inline, on the safety core, once per tick. The write was **bounded**
  (`SLOG2_LIMIT_RETRIES` with `max_retries = 2`) and **rare** (the event
  policy is edge-based, and a healthy session emits only ~10–20 events),
  and it was still worth moving off the safety core — for the reason
  above, whatever its measured effect turned out to be.

  **THE A/B MATRIX THAT WAS RECORDED HERE WAS WRONG, AND IT WAS CORRECTED
  ON 2026-12-04 BY A CONTROL.** The matrix said this:

  | tree | pinning | signature | verdict |
  |---|---|---|---|
  | `dce5514` (no `slog2` integration at all) | unpinned | **84 / 12 / 7** | PASS |
  | HEAD `3d4e668` | `LATCH_CAPTURE_CPUS=0-11` | 84 / 8 / 74 | FAIL |
  | HEAD `3d4e668` | `taskset -c 2-11` | 84 / 8 / 74 | FAIL |
  | HEAD `3d4e668` | `taskset -c 0,1` | 84 / 8 / 74 | FAIL |
  | HEAD `3d4e668`, `slog2` path neutralised | unpinned | **84 / 12 / 7** | PASS |

  Read the way it was written, it says: the host was not the cause, the
  pinning was not the cause, and the supervisor-side `slog2` write WAS.
  **It also says that a DIFFERENT TOOL REVISION, ON A DIFFERENT DAY, ON A
  DIFFERENT HOST STATE, WAS COMPARED WITH THE SAME TOOL.** That is not an
  A/B; it is two observations, and the host's state is one of the
  variables that changed between them.

  The control was run on **one host, in one session, with one variable
  changed**: the known-good tree `dce5514` was built fresh (its `latchd`
  is `0x14000` bytes, so the `slog2` module really is absent), its IFS
  was swapped into the working tree's IFS path, and the **working tree's
  own capture tool** was run against it with `--out` pointed at a scratch
  directory — so the tool, the comparison, the parser, the pinning
  derivation and the verdict logic were the working tree's, and the
  published archive was untouched.

  | run | tree | `slog2` module | pinning | signature | worst decision latency | proposal-backlog peak |
  |---|---|---|---|---|---|---|
  | **A** | `dce5514` (**the control**) | **none** | 2-11 | 84 / 8 / 74 **FAIL** | 1 779 872 ns | 3 frames |
  | B | `3d4e668` + the off-core fix | present | 2-11 | 84 / 8 / 74 **FAIL** | 1 989 712 ns | 2 frames |
  | C | `3d4e668` + the off-core fix | present | 0-11 | 84 / 8 / 74 **FAIL** | 3 982 688 ns | 1 frame |

  For contrast, the healthy archived sessions: `09-canonical-session.txt`
  is 84 / 12 / 7 with a worst decision latency of **435 888 ns** and a
  backlog peak of **28**; `20261129-231342-status.txt` is 84 / 12 / 7 with
  **1 313 904 ns** and a backlog peak of **24**.

  **RUN A IS THE FINDING: THE KNOWN-GOOD TREE FAILS EXACTLY LIKE THE
  CHANGED ONE.** The `slog2` integration is **exonerated**; the host is
  the cause. The discriminator is the **proposal-backlog peak** — a
  healthy session holds 24–28 frames, and today's three sessions held
  1–3 — so the cover that the transport's 6296 µs gap requires (§4t:
  `ceil(6296 / 1000)` = **7** frames) never built, the 2 ms dead-man
  fired, and the supervisor failed closed.

  **THE GUEST WAS EXONERATED BY ITS OWN TIMELINE.** The control guest
  paced its nine phases at **73.9 ms** and finished its 84-frame suite in
  **3.398 s**, against the healthy archived session's **80.2 ms** and
  **3.409 s** — so the guest was marginally FASTER than the healthy run,
  with a byte-identical guest binary (`1db472e7…`) and a byte-identical
  signed contract (`1a8e1023…`). The delay is host-side.

  **THE SUPERVISOR'S OWN PER-TICK COST SAYS THE SAME THING.** The median
  `latency_cycles` is **160** on the healthy archived tape and **186** on
  the control's — the typical cost is unchanged — while the maximum is
  **4 082** against **10 126**. A host that is slower on its worst ticks
  is a host that missed its deadlines.

  **THE OFF-CORE WRITER IS KEPT, AND IT IS NOT CLAIMED TO HAVE FIXED THE
  REGRESSION.** Run B is the tree WITH the off-core writer, and it fails
  the way run A fails without any `slog2` module at all. The off-core
  writer is kept because a bounded write on the SCHED_FIFO 63 safety core
  is still a write on it, and because the drop counter and the
  writer-thread priority readback are worth having on their own terms. The
  measured cost is **+4 KB** of `latchd` in the IFS (`0x14000` →
  `0x15000`), inside this tree's own 2 MB stop-limit.

  **THE GENERAL LESSON, AND IT IS THE ONE THAT COST THE DAY: A CONTROL
  HAS TO CHANGE EXACTLY ONE VARIABLE.** The original matrix compared two
  tool revisions on two different days on a host whose state had moved,
  and it read the host's state as the tree's property. A control that
  changes the TREE and holds the tool, the host, the pinning, the guest
  binary and the signed contract is what settles it. The archive's own
  record of the experiment is
  `docs/evidence/resolution/07-slog2-blame-is-the-host.txt`, and it
  carries the three images' digests as its own input.

  **THE SIGNATURE OF A STARVED SUPERVISOR LOOKS LIKE A SAFETY-LOGIC
  BUG.** The failed session came back 84 proposals with **8** wire
  faults and **74** envelope vetoes against the designed **84 / 12 / 7**,
  its latched fault bits were `0x01AA` (CRC|NAN|KEEPOUT|RATE|WATCHDOG)
  against the healthy `0x01AE` (+SEQ), and the four designed replay
  frames were counted as RATE vetoes instead of SEQ wire faults — because
  the retraction had re-based the sequence baseline. **Every number in
  the safety logic was CORRECT; the data path was late.** This is §4t's
  lesson again, one level up: *when a safety counter is wrong, suspect
  the data path before you suspect the safety logic*.

- **THE FIX: THE WRITE MOVES OFF THE SAFETY CORE, ONTO A DEDICATED
  WRITER THREAD AT `LATCH_SLOG_WRITER_PRIO` = 40.** The handoff is a
  **lock-free SPSC ring** (64 slots, `atomic_ulong` head/tail, release
  on the producer and acquire on the consumer) plus a POSIX `sem_t` to
  wake the writer. **No mutex and no condition variable anywhere on the
  producer's path** — a mutex on the safety core is a priority-inversion
  hazard, because a priority-40 writer holding it could block a
  priority-63 decision thread. The writer thread **reads its own priority
  back** (`pthread_getschedparam`) and **refuses to write** if it is not
  SCHED_FIFO 40; `latch_slog_init()` waits for that verdict **sleeping
  (`nanosleep`), never spinning**, because the caller is the SCHED_FIFO
  63 thread and a spin loop there would be the very defect being fixed.
  Priority 40 is the house precedent: it is the feedback publisher's
  writer priority (`FB_PUB_THREAD_PRIO 40` in
  `qnx/latch_feedback_pub.c`), below the safety core (63) and above the
  actuator worker (20).

  `slog2f()` now appears **exactly once** in the module, inside
  `latch_slog_write()`. The **host stub drains the ring inline** — the
  host has no `slog2`, and the producer must not block on a ring nobody
  is draining, so the host path drains it on the producer's side; that
  is why the gate's new rules run against the **target's** preprocessor
  view (`_c_select_branches(mod_code, {"__QNXNTO__"})`) rather than
  against the whole file.

  **THE DROP COUNTER IS PUBLIC, BECAUSE A SILENT DROP IS A LIE.**
  `latch_slog_dropped_count()` exposes the number of events the ring
  could not take. A diagnostic channel that drops events without saying
  so is the same defect as a dropped console marker (§4s): the reader
  believes they saw everything.

  **THE SIZE COST IS MEASURED, AND IT IS INSIDE THE STOP-LIMIT.** The
  "1.44 MB image" in the sprint brief is a **do-not-build item from the
  brief, not this tree's image**; this tree's own stop-limit is **2 MB of
  IFS growth** (AGENTS.md §4y). Measured: `latchd` grew from `0x14000`
  to `0x15000` in the IFS (**+4 KB**) and from **93 064** to **97 912**
  bytes on disk (**+4 848 B**).

- **A DIAGNOSIS THAT SENDS THE READER TO THE WRONG TREE COSTS MORE THAN
  NO DIAGNOSIS AT ALL.** This is why `starvation_diagnosis()` grew a
  THIRD case. The two-case diagnosis read "the worst decision latency is
  INSIDE the signed window" as "the guest is at fault" — and the session
  that broke it had a worst latency of **1 453 696 ns**, comfortably
  INSIDE the 2 000 000 ns window. The guest was exonerated by its own
  counters (it sent every frame the policy designs), and the cause was
  **the environment** — the host's own timing, not a defect in either
  the guest policy or the supervisor's tree. **A two-case diagnosis is not
  "enough for now": every two-case diagnosis has a third case, and the
  third case is the one that is expensive.**

  The third case is recognised by the **retraction signature**, a
  conjunction of the session's OWN counters: every frame arrived
  (`proposals` equals the designed count) AND a frame was reclassified
  (`wire_faults` fell below the designed count) AND a spurious RATE veto
  appeared (`envelope_vetoes` rose above it). The **order** is a
  decision: a latency above the window wins, because the host starvation
  is the **upstream** cause and naming the symptom sends the reader after
  the wrong tree. The three cases are proved against **archived
  sessions**, not against probes the gate constructs — `04-run3-no-
  guest-pacing.txt` is the HOST case, `02-run1-51-envelope-vetoes.txt` is
  the DELIVERY case, and the archive's own text for that second file
  already says the supervisor was starved and the RATE vetoes are
  spurious.

### 4y. Facts about KERNEL-EVENT TRACING (tracelogger integration)

These were established during the opt-in tracelogger integration (HEAD
2c36bc7). Read them before modifying the trace variant.

- **`tracelogger` REQUIRES `trace` ABILITY (PROCMGR_AID_TRACE=32)**. The
  `sys/procmgr.h` header defines `PROCMGR_AID_TRACE 32u`. The ability
  name is `"trace"`. It must be granted to `tracelogger_t` in the
  security policy: `allow tracelogger_t self:ability { nonroot pathspace
  public_channel trace };`. The `ABLE_ALLOW_ROOT` flag does NOT bypass
  an explicit type grant — the type's `allow ... self:ability` block is
  authoritative.

- **`tracelogger` RUNS AS A BARE BACKGROUNDED `on`, WITH A WAITFOR
  START PROBE**. The startup script does NOT support subshells or
  `&&`/`||` chains (both measured to fail there), so the launch is
  `on -T tracelogger_t tracelogger -s @TRACE_SECONDS@ -f /dev/shmem/latch_trace.kev &`
  followed by `waitfor /dev/shmem/latch_trace.kev 4` and
  `display_msg "TRACE_START_WAIT_DONE"`. The `.kev` output file is
  created by tracelogger at START (not at exit) — verified on QEMU
  AArch64 target. The marker prints UNCONDITIONALLY (there is no
  `&&`/`||` to gate it), so it means "the start probe ran", not "the
  file exists"; fail-closed attribution lives in the payload
  assertions — a tracelogger that never creates the file fails the
  `toybox wc -c` size probe (rc≠0) and the base64 transfer (rc≠0).
  There is NO `TRACE_STOP_*` sentinel: nothing in the shipped script
  prints one.

- **TIME-BASED LEADING MODE (`-s N`) IS THE RIGHT DEFAULT, AND THE
  WINDOW — NOT THE EVENT CLASSES — IS WHAT WAS TUNED**. The
  `tracelogger` documentation (`/tmp/tracelogger.txt`) says `-s num` is
  "time-based leading mode (default 0 unlimited)". Size knobs `-n N`
  (iterations, default 32) and `-F num` (disable class) were measured
  but deliberately NOT fixed: the first full QEMU boot showed a 300 s
  trace produces a `.kev` of at least 16.7 MB (see the transfer bullet
  below), and the remedy was to shorten the window — `TRACE_SECONDS`
  default **180**, which covers the bounded governor scenario with
  margin — rather than to disable event classes, so the trace keeps
  every class. Override per run; the Makefile passes the same value to
  the verifier as `LATCH_TRACE_SECONDS`, so the build and the duration
  wait cannot diverge.

- **THE OPERATOR-SHELL PROMPT SENTINEL MUST BE RE-SENT, NOT SENT ONCE**.
  The verifier types `echo LATCH_TRACE_PROMPT_$?` at t≈0.5 s — before the
  target's console session exists — and waits for the sentinel with its
  exit-code digit. MEASURED (QEMU AArch64 TCG, this tree, 2026-12-03): one
  run's boot WON that race (the line queued to the startup script's open
  console and was inherited by `ksh`, so the sentinel came back) while the
  next run's slower console-open DISCARDED it: the boot reached the `ksh`
  prompt (the transcript ends in `# `) and then sat idle until the
  deadline, because nothing re-sent the line. From the outside a lost line
  and a hung shell are IDENTICAL after a single send, so the verifier
  re-sends every 5 s until the sentinel answers (150 s deadline).
  Re-sending is safe: the sentinel carries the digit, extra copies of an
  idempotent `echo` at the prompt are harmless, and the loop stops at the
  first answer.

- **TRANSFER PATH: `toybox base64` OVER SERIAL → HOST `traceprinter`**.
  The minimal IFS has no `cat`, `ls`, `dd`, `sleep`. The SDP 8.0
  `toybox` aarch64le (444 KB) includes the `base64` applet (confirmed
  via `strings`). The **runnable on-Linux** host `traceprinter` is
  `$QNX_HOST/usr/bin/traceprinter` (i.e.
  `~/qnx800/host/linux/x86_64/usr/bin/traceprinter`, 182,216 B,
  v1.02, interpreter `/lib64/ld-linux-x86-64.so.2`). MEASURED: the
  similarly named `target/qnx/x86_64/usr/bin/traceprinter`
  (177,832 B) is a **QNX** binary (interpreter
  `/usr/lib/ldqnx-64.so.2`) and fails on Linux with "required file
  not found" — so a verifier default must point at the `host/` copy.
  The host binary exits **255** on no-args / missing file / garbage
  input, so `returncode == 0` is a sound success assertion. It parses
  the decoded `.kev`.
  Verifier assertions:
  1. Operator shell came up (sentinel with exit-code digit)
  2. `TRACE_START_WAIT_DONE` observed (the start probe ran)
  3. Trace duration elapsed (`-s N` + 30 s margin)
  4. `toybox wc -c /dev/shmem/latch_trace.kev` rc 0, non-zero byte
     count — the target-reported size DERIVES the transfer window
  5. `toybox base64 /dev/shmem/latch_trace.kev; echo TAG_$?` rc 0,
     non-empty payload
  6. Host `traceprinter -f <decoded.kev>` exit 0
  7. Output contains `name:proc/boot/latchd`
  8. Output contains THREAD events carrying latchd's pid (pid resolved
     from the `PROCCREATE_NAME` block; the line shape is
     `THREAD :THREADY pid:<pid> tid:<tid>`)
  9. Non-empty `-- KERNEL EVENTS --` section
  Empty/unparsable trace → FAIL.

- **traceprinter 1.02'S REAL OUTPUT SHAPE — THE `THREAD pid:` FORM DOES
  NOT EXIST**. MEASURED (host `traceprinter -f` on run 4's decoded
  78,870,763-byte `.kev`, 2026-12-03): 5,115,045 output lines, **0**
  occurrences of the string `THREAD pid:`. A process is registered by a
  `PROCESS :PROCCREATE_NAME` event whose payload prints THREE indented
  lines with the pid directly above the name:
  `ppid:1` / `pid:16390` / `name:proc/boot/latchd` (the name line occurs
  exactly once). THREAD events read
  `t:0x... CPU:01 THREAD          :THREADY            pid:16390 tid:1 `
  — THREAD and the pid ARE on the same line, with the event name
  (`:THREADY`/`:THCREATE`/`:THRUNNING`/`:THREPLY`) between them; run 4
  had **556,236** such lines for latchd's pid. So the verifier resolves
  the pid by scanning the 200 bytes BEFORE the name line for the LAST
  `\bpid:` (the `\b` keeps `ppid:` from matching) and asserts THREAD
  lines with `THREAD[^\n]*\bpid:<pid>\b` on ONE line. The first version
  of the check searched FORWARD from the name line for `THREAD pid:` and
  therefore always returned None — **a check that could never pass**,
  which is the shape of a gate that was written against an assumed tool
  output instead of a measured one. The bounded excerpt leads with the
  header + KERNEL EVENTS head + the ppid/pid/name block and then fills
  with THREAD lines, so the registration can never be squeezed out of
  the 80-line budget by the 556k THREAD lines that precede it in the
  file.

- **THE BASE64 TRANSFER WINDOW IS DERIVED FROM THE TARGET-REPORTED
  FILE SIZE, AND THE FULL PAYLOAD MUST BE KEPT**. MEASURED (QEMU
  AArch64 TCG, this tree, 2026-12-03): a 300 s trace produced a `.kev`
  of AT LEAST 16.7 MB — 22.28 MB of base64 landed inside a fixed 180 s
  window and the stream was still being cut off MID-LINE when the
  window expired (the `LATCH_TRACE_B64_0` sentinel never arrived).
  The earlier estimate (~3.4 MB `.kev`, ~47 s on the wire) was ~5× too
  small, so estimates are gone: the verifier runs
  `toybox wc -c /dev/shmem/latch_trace.kev` first, parses the byte
  count, and sets the window to `size × 4/3 ÷ 40000 B/s + 30 s`,
  clamped to [120 s, **3600 s**] — a conservative rate against the
  measured **~100–124 KB/s** console throughput, i.e. ≥3× margin.
  `run()` returns the moment the sentinel arrives, so a generous
  deadline costs nothing on a healthy run — it only bounds a transfer
  that has genuinely stalled. The size is printed as the evidence line
  (`captured .kev = N bytes`). The extraction keeps the FULL payload
  and drops only the shell's echoed command via the
  `LATCH_TRACE_B64_$?` echo marker — the sentinel carries a DIGIT and
  base64's alphabet has no `_`, so the split on `LATCH_TRACE_B64_0`
  can only break on the real end-of-command echo. An earlier
  extraction kept only the last 50 KB (`parts[-2][-50000:]`); a suffix
  decodes to a fragment with no `.kev` header, so `traceprinter` would
  have failed even with the sentinel present.

- **THE UPPER CLAMP WAS TOO LOW, AND THE READER WAS O(n²) — BOTH
  MEASURED ON THE SAME FAILED RUN**. The first size-derived window
  clamped to 900 s. MEASURED (run 3, 2026-12-03): a 180 s trace
  produced a `.kev` of **78,890,123 bytes** (~105.2 MB of base64), the
  uncapped derivation asked for **2660 s**, and the 900 s clamp cut the
  stream — 62,526,707 bytes landed (~69.5 KB/s effective, below the
  ~100–124 KB/s the console was measured at) and the sentinel never
  arrived. Two defects compounded:
  - the **clamp**: it exists only to bound a genuinely stalled
    transfer, so it now sits at 3600 s — above any size the bounded
    scenario can produce, and `run()`'s early return means a healthy
    run never waits on it;
  - the **reader**: `run()` re-decoded and re-squashed the WHOLE
    buffer on every 0.25 s poll (`_squash(text()[mark:])`), which is
    O(n²) on a 105 MB payload — enough host CPU to starve the pty
    reader and slow the very transfer being measured. It now decodes
    only bytes NEW since the last poll, with a 64-character overlap so
    a sentinel split across two reads still matches. Tail-only
    matching is sound because the sentinel contains `_`, which is not
    in base64's alphabet.
  **The general lesson: a deadline derived from a measured rate is
  only as good as the reader that produces the rate — and when a
  transfer comes in under its assumed throughput, suspect the harness
  before suspecting the wire.**

- **IFS GROWTH ≈661 KB, WELL UNDER 2 MB STOP-LIMIT**. Measured:
  `tracelogger` 25 KB + `libtracelog.so.1` 61 KB + `traceprinter` 191 KB
  (target) + `toybox` 444 KB + `libfsnotify.so.1`/`libz.so.2`/`libm.so.3`
  (target libs). The governor build already ships `libsecpol.so.1` and
  `libm.so`. `dumpifs` verification after first build confirms
  resolution.

- **CIRCUMSTANTIAL: mkifs DOES NOT SUBSTITUTE ENV VARS IN `[+script]` BLOCKS**.
  The `@TRACE_SECONDS@` placeholder is substituted by a `sed` recipe in
  the Makefile (`ifs-qemu-trace` target) into
  `$(BUILD_DIR)/latch_qemu_trace.build`. This is a known QNX mkifs
  limitation — variables only work in file entries like `${GUEST_IMAGE}`.

### 4z. Facts about VALIDATING THIS TREE (a clone, not an archive)

These were measured on 2026-12-03, while validating the commit that
closed the empty-directory defect. They cost two full battery runs each,
so read them before building a validation environment.

- **A `git archive` SNAPSHOT IS NOT A VALIDATION ENVIRONMENT FOR THIS
  TREE.**  A snapshot carries the FILES and no `.git`, and two things
  break because of that:

  - the consistency checker's `shipped_files()` cannot ask the tree's
    own repository what it ships, so it has to ask git ABOUT the tree
    (see below);
  - `verify_evidence_bundle_is_live()` reads the archive's own git
    history, and with no history it reports *"the commit that ADDED
    docs/evidence/on-target/… is not in this checkout's history… fetch
    the full history"* and fails.

  **A REAL CLONE IS THE CI-FAITHFUL ENVIRONMENT.**  `git clone` of the
  branch, checked out at the commit under test: 378 tracked files, no
  untracked and no ignored files, and the consistency checker green
  with **0 errors**. That is the environment CI gets, so it is the
  environment a local validation must reproduce.

- **THE SHIPPED FILE SET IS GIT'S SET, AND THE FALLBACK NOW ASKS GIT
  ABOUT THE TREE.**  `shipped_files()` answers "what does this tree
  publish?", and it must answer it with git's own exclusion rules,
  because `.gitignore` is a DECLARATION and not a filesystem property.
  A plain walk answers a DIFFERENT question — "what is on disk?" — and
  the two coincide in a clean checkout, which is why the defect was
  invisible for so long.

  **THE DEFECT WAS MEASURED, NOT THEORISED.**  The mutation battery
  PLANTS a canary at `.agents/skills/_latch_canary/SKILL.md` — a path
  `.gitignore` excludes — carrying a recipe for the `clean` target,
  which the shipped documentation never tells a reader to run. Against
  a snapshot (no `.git`) the old plain-walk fallback saw the canary,
  `clean` became a CI obligation, and the battery's BASELINE went
  red: **the battery could not measure the tree it was built to
  measure.** The fallback now creates a throwaway repository whose work
  tree is the tree in hand and asks git about it, so a tree with no
  repository answers the same question a tree with one answers. The
  last resort — a machine with no git at all — is still a walk, and it
  is documented as the weaker answer it is.

  **THE OLD DOCSTRING WAS FALSE, AND IT MATTERED.**  It claimed the
  fallback was safe because the battery's scratch copy "is built from
  the SHIPPED set in the first place". It is not: the scratch copy is
  `shutil.copytree(REPO_ROOT, dst, …)`, which copies the WHOLE WORKING
  TREE. The fallback was unreachable in the battery only because the
  copy happens to carry a `.git`.

- **A STALE MUTATION IS A HOLE IN THE PROOF, AND A DOCUMENT THAT MAY NAME
  THE SAME PATH MORE THAN ONCE MUST NOT PIN THE COUNT.**  The U-4
  pointer mutation replaced one occurrence of
  `` `docs/evidence/governor/LATENCY.md` `` in `docs/LATCH-implementation.md`
  and expected the anchor to occur exactly once. The document grew a
  SECOND pointer to the same archive file, so the battery reported the
  mutation as **STALE** — and a stale mutation is a failure of the
  battery, not a warning (§3).

  **THE FIX IS THE REPO'S OWN "all" CONVENTION (§4g):** the anchor still
  has to EXIST, but its count is not frozen. That is the only count
  under which the mutation models the defect it names — the gate asks
  "does the document point at the measurement?", so replacing ONE of
  two pointers would leave the question answered and the mutation
  uncaught. Replacing EVERY occurrence is what makes the document lose
  its pointer.

- **A SHIPPED DOCUMENT MUST NOT QUOTE A MUTATION COUNT, AND MUST NOT
  WRITE A LITERAL `make <target>` INVOCATION.** Two separate gates
  enforce this:

  1. `verify_no_document_quotes_a_mutation_count()` scans every
     non-changelog Markdown file for the phrase "N mutations" where
     the sentence also names the battery. The mutation battery's size
     is a fact about the CODE (it grows every time a gate is added);
     a document that copies the number is wrong the moment the next
     mutation lands. The changelog is the only exemption — it records
     what was true AT THAT RELEASE.

  2. The CI blind-spot gate (`verify_ci_reaches_every_obligation()`)
     derives its obligation set from three sources: the Makefile's
     real dependencies, the workflow's `run:` blocks, **and the
     documentation**. Every `make -C qnx <target>` or `make <target>`
     a reader is told to run becomes a CI obligation — if the
     documentation tells a reader to run it, the reader WILL try, and
     if it fails the documentation is a lie. This is how `stack-usage`
     (the v13 audit's blind spot 6) entered the set: the architecture
     notes told a reader to run it, and nothing ran it. A prose hint
     ("Run 'make guest-initrd' first" in a recipe comment) is NOT a
     dependency and is followed for CLASSIFICATION only; it does not
     credit CI with a build it never performs.

  **A DOCUMENT THAT QUOTES A MUTATION COUNT OR A LITERAL `make`
  COMMAND IS A LIVE CLAIM THAT ROTS.** The fix is to POINT AT THE
  COMMAND THAT DERIVES THE NUMBER (`python3 tools/mutation_check.py
  --list`) or to remove the instruction if the target is not meant to
  be run by readers. The `verify_no_baked_home_paths()` gate has the
  same shape for paths.

---

## 5. What this project must never claim

- No ASIL / SIL / ISO 26262 / IEC 61508 / IEC 62304 certification claim.
  Claim a **measured fail-closed runtime filter** and show the faults on
  camera.
- No "WCET" for a number that is a TCG observation. Report the **last** and
  the **max** decision latency, in cycles and in nanoseconds, against the
  manifest's `timing.wcet_budget_us`, and name the machine.
- No "WCET" for the **U-4 distribution** either, and no "worst case". It is
  the observed distribution of one emulated target under TCG, where the
  supervisor shares host cores with the guest and with QEMU — so its
  maxima are the **host's** scheduling noise. Its percentiles are **bucket
  ranges**, not exact values, and its workload is **one** workload (a HOLD
  at 100 mrad). Point at `docs/evidence/governor/LATENCY.md`; do not copy
  a figure out of it into a hand-written document, where it would rot
  silently the moment the archive is refreshed.
- On the **QEMU AArch64 virt** take, `latchd` runs with `-n` (mock I²C):
  **no PCA9685 is present and the horn does not move.** Say so. The Raspberry
  Pi 4B build is the same binary with the real `i2c-bcm2711` bus.
- The guest policy is **PID 1**. There is no separate guest process to
  `kill -9`. Say *"the guest stopped sending; the 1 kHz loop did not stop."*
- No SSH on the virt IFS: it has no `sshd` and no NIC driver. The operator
  shell is on the serial console.
- No "production-grade", no "certified", no "formally verified".

---

## 6. Commits and hygiene

- The public repo must contain one coherent story. Do not publish unrelated
  tooling, and do not commit build artifacts (`qnx/build/` is gitignored).
- `TARGET.md` is gitignored and must contain **no passwords or private
  keys**. If you need target connection details, ask the user; never guess,
  and never proceed to touch a target before the connection is verified.
- `qnx/build/` is a build output and is gitignored.
  `guest/linux-guest.initrd` is the one TRACKED binary: the build
  writes to `qnx/build/`, and **only** `make guest-initrd-ship` refreshes
  the tracked path — refreshing a shipped artefact is an ACT, not a side
  effect of a build (see §4u). Keep it in sync with
  `guest/latch_guest_init.c`, and re-capture the on-target evidence when
  it changes: the archived session names the guest binary by digest.
