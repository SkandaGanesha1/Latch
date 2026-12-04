LATCH -- on-target defect resolution
=====================================

This file is part of the resolution record: each defect below was found by
running the built IFS under QEMU AArch64 `virt` and reading the supervisor's
own counters and the evidence tape, and each fix was proven by the same
counters moving.

The defects were INDEPENDENT. Fixing any one of them alone still left the
on-target signature wrong, which is why the bring-up needed nine runs.

Defect 6 is the one that mattered most: it was not a tooling bug but a
LIVE SAFETY DEFECT in the supervisor, and it is the reason the archive came
to contain two contradictory sessions. See
`resolution/06-session-reset-defect.txt`.

Record 07 is not a seventh defect. It is the CORRECTION of a MISDIAGNOSIS:
the 2026-12-04 matrix that blamed the supervisor's `slog2` write was wrong,
and a control experiment is what proved it. See
`resolution/07-slog2-blame-is-the-host.txt`.


The summary table
-----------------

| # | Defect | Symptom | Fix | Before -> After |
|---|---|---|---|---|
| 1 | PSCI never reached the guest FDT | the Linux guest hung for tens of minutes after `cacheinfo` | `set psci-supported on` | >30 min -> **8.1 s** to `/init` |
| 2 | QNX 8.0 `cpu` syntax | the 7.1 one-line form is *rejected*; a bare block leaves the vCPU **floating** on every core | indented `cpu` / `cluster _cpu-N` / `sched 8r` block, one cluster per block | vCPU floating -> **pinned** (`cy-guest-qemu-virt/0`, `/1`) |
| 3 | `on -C`/`-R` cannot express "CPUs 2+3" | `Invalid cluster runmask specified` | start `qvm` with an **unconstrained** runmask; the qvmconf pins do the isolating | boot refused -> **boots** |
| 4 | The transport starved the supervisor | 51 envelope vetoes, last seq 25 | vdev `sched 60`; no artificial pacing in the bridge; the guest produces 4 frames / 200 us in 128-byte writes; the guest's markers go to `/dev/kmsg` | 51 -> 27 -> **7** vetoes, seq 25 -> 35 -> 57 -> **80** |
| 5 | A second `vdev virtio-console` for the guest's markers | **REJECTED**: it corrupted the frame channel | the single-virtio-console design was restored; the markers go to `/dev/kmsg` | 26 of 84 frames -> **84 of 84** |
| 6 | Opening the proposal node reset the supervisor | 15 envelope vetoes, last_seq frozen at 4, `VERIFY_RC=1` | a session reset is a historical fix made reset a session event; the current code rejects a second writer with `EBUSY` (target validation pending) | 15 vetoes / `VERIFY_RC=1` -> **7 vetoes / `VERIFY_RC=0`** |

The measured progression
------------------------

| Run | What changed | frames | wire | envelope | last seq | VERIFY_RC |
|---|---|---|---|---|---|---|
| run1 | Run 1 -- guest's 40 ms phase pauses | 84 | 8 | 51 | 25 | 0 |
| run3 | Run 3 -- guest pauses removed entirely (IDENTICAL to run 2) | 84 | 8 | 48 | 35 | 0 |
| run4 | Run 4 -- vdev forwarding priority + unpaced bridge | 84 | 8 | 27 | 57 | 0 |
| run6 | Run 6 -- guest pacing fixed (suite now exactly right) | 84 | 12 | 7 | 80 | 1 |
| run7 | Run 7 -- latch_verify paced (all five invariants PASS) | 84 | 12 | 7 | 80 | 0 |
| final | FINAL -- the canonical session | 84 | 12 | 7 | 80 | 0 |

Each run differs from the one before it by exactly one fix. Run 3
is the pivot: removing the guest's pauses changed NOTHING (48 vetoes,
seq 35 -- identical to run 2), which proved the guest was not the
variable and the transport was.

The starvation signature, measured on the tapes
----------------------------------------------

| tape log | envelope vetoes | wire faults | last seq | starvation stalls | longest stall |
|---|---|---|---|---|---|
| `latch_tape` | 51 | 8 | 25 | 9 | 63 ticks |
| `latch_tape2` | 27 | 8 | 57 | 8 | 27 ticks |
| `latch_tape4` | 27 | 8 | 57 | 8 | 21 ticks |
| `latch_tape5` | 27 | 8 | 57 | 9 | 23 ticks |
| `latch_tape6` | 7 | 12 | 80 | 1 | 3 ticks |

A *starvation stall* is a run of supervisor ticks during which no
new frame was consumed. The supervisor's 2-tick watchdog fires
inside a stall, fails closed into HA-HOLD, and retracts theta --
which turns every later frame into a spurious RATE veto. The
correct run has one 3-tick stall; the broken runs have stalls of
21 to 63 ticks.

The rejected experiment
----------------------

A second `vdev virtio-console` was added at `0x1c0b0000`, reserved
for the guest's human-readable phase markers, so that they would
not have to travel over the slow PL011 console.

Measured result: **26 frames delivered instead of 84, and 26 wire faults instead of 8.**
The second vdev corrupted the frame channel. It was removed, the
single-virtio-console design was restored, and the markers were
routed to `/dev/kmsg` (non-blocking) instead. The guest's console
markers are cosmetic and may be dropped by the slow PL011 under
load; the HOST's evidence tape is the artefact that carries the
safety story, and it is complete.

The correction of 2026-12-04
----------------------------

A matrix recorded in `AGENTS.md` 4x on 2026-12-03/04 said that the
supervisor's new `slog2` write was what broke the on-target session:
the known-good tree passed on the same host, and the same tree failed
on every pinning. **That matrix was wrong**, and it was wrong in the
direction that sends a reader to the wrong tree -- so it was
corrected, and the correction is measured rather than argued.

The control: the known-good tree `dce5514` was built fresh, its IFS
was swapped into the working tree's build path, and the working tree's
OWN capture tool was run against it with `--out` pointed at a scratch
directory. Only the TREE differed; the tool, the comparison, the
pinning and the host were the same.

| tree | slog2 module | pinning | signature | worst decision latency | proposal-backlog peak |
|---|---|---|---|---|---|
| `dce5514` (the control) | **none** | 2-11 | 84 / 8 / 74 **FAIL** | 1 779 872 ns | 3 frames |
| `3d4e668` + the off-core fix | present | 2-11 | 84 / 8 / 74 **FAIL** | 1 989 712 ns | 2 frames |
| `3d4e668` + the off-core fix | present | 0-11 | 84 / 8 / 74 **FAIL** | 3 982 688 ns | 1 frame |

**The known-good tree fails exactly like the changed one.** The
`slog2` integration is therefore NOT the cause; the HOST is. The
discriminator is the proposal-backlog peak: a healthy session holds
24-28 frames, and today's three sessions held 1-3 -- so the cover the
transport's 6.3 ms gap requires never built, the 2 ms dead-man fired,
and the supervisor failed closed (which is the safety property
working, not a defect).

The guest was exonerated by its own timeline: the control guest paced
its nine phases at 73.9 ms and finished its 84-frame suite in 3.398 s,
against the healthy archived session's 80.2 ms and 3.409 s -- so the
guest was marginally FASTER than the healthy run, and the delay is
host-side.

The off-core `slog2` writer is KEPT, because a bounded write on the
SCHED_FIFO 63 safety core is still a write on it. It is NOT claimed to
have fixed the 84 / 8 / 74 regression, because it did not. The full
record, with the inputs it was derived from, is
`resolution/07-slog2-blame-is-the-host.txt`.
