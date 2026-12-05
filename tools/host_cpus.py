#!/usr/bin/env python3
"""The host CPU set a TCG measurement's QEMU process is pinned to.

WHY THE PIN EXISTS AT ALL
-------------------------
A capture under TCG is a MEASUREMENT: the guest's frames have to reach
the supervisor faster than the supervisor's dead-man window, or the
watchdog fires, retracts the plant, and the guest's later frames come
back as spurious RATE vetoes.  The canonical session's signature
(84 / 12 / 7) is only reproducible on a host that can carry the
traffic, so the capture pins QEMU to A SET OF CORES IT CAN COUNT ON --
it cannot count on "the scheduler will probably leave me alone" while a
browser is running.

WHY THE SET IS DERIVED AND NOT WRITTEN DOWN
--------------------------------------------
A literal list is a list of one machine's cores.  `tools/verify_qemu_aarch64.py`
-- the SHIPPED verifier -- used to recommend a literal six-core list for a
twelve-core host, i.e. "the cores that are NOT the host's housekeeping",
and a judge with a different core count must not be handed a list that
names cores this machine does not have.  So the set is derived from the
CPUs this process is actually allowed to run on (`sched_getaffinity`),
minus the LOWEST TWO.  **No shipped TOOL may write a CPU list down**:
the one place the set is computed is this module, and
`tools/consistency_check.py` fails the build if a second place computes
it or if a shipped script recommends a literal list to a reader.  A
hand-written RECORD may STATE the set it measured -- this repository's
`AGENTS.md` §4x control matrix does, and has to, because a
measurement's conditions are part of what was measured.

THE LOWEST TWO ARE LEFT ALONE ON PURPOSE.  On Linux, CPU 0 carries the
interrupt handling and the kernel's own housekeeping, and CPU 1 carries
most of the rest; a measurement that pins its emulator onto those two
cores is asking the kernel's busiest paths to share the measurement's
cores with the measurement.

**THIS WAS A REAL DEFECT, MEASURED ON 2026-12-03.**  The capture pinned
QEMU to `-c 0,1` -- TWO cores -- while QEMU runs one TCG thread per
emulated CPU (four, for the QNX host's four CPUs) plus its I/O threads.
The result on a twelve-core host with 7.5 GiB available was the
STARVED signature: the session came back **84 / 8 / 74** instead of the
designed **84 / 12 / 7**, with a proposal backlog of 35 frames (the
cover was working) and a worst decision latency of 1 453 696 ns --
INSIDE the signed 2 000 000 ns dead-man window, so the harness's own
starvation diagnosis could not attribute it.  The archived canonical
session, captured with QEMU UNPINNED, holds 84 / 12 / 7 on the same
code.

WHY THIS IS A SEPARATE MODULE
-----------------------------
ONE derivation, MANY readers.  The readers are the capture tool itself
and every verifier it names:

  * `tools/capture_evidence.py` -- the on-target capture, which pins
    the QEMU it boots for the plain guest's suite;
  * `tools/verify_infer_qemu.py` -- the in-guest inference verifier,
    which boots a SECOND QEMU for the EXPERIMENTAL inference profile;
  * the feedback, latency, slog2 and tracelogger verifiers, which boot
    their own QEMU each.

Two derivations would be two opinions nobody cross-checked, and the
second one would be the one that is wrong when the host's core count
changes.  The inference verifier was the second reader, and it is the
one that MEASURED the cost of not pinning: on 2026-12-05 the infer
capture's guest heartbeat interval ramped from 13 supervisor ticks to
100, the signed 100-tick lease expired, and the run failed -- twice,
identically, on an unpinned QEMU whose TCG threads were free to land
on the host's busiest cores.

`LATCH_CAPTURE_CPUS` overrides the derivation (e.g. `0-11`, or `3,4,6`),
so a reader can reproduce a run on a machine whose housekeeping cores
matter.
"""

import os
import shutil

#: The environment variable that overrides the derivation.
OVERRIDE_ENV = "LATCH_CAPTURE_CPUS"


def capture_host_cpus():
    """The host CPUs a capture's QEMU process is pinned to, as a taskset list.

    See the module docstring for why the pin exists and why the set is
    derived rather than written down.  Returns a `taskset -c` list:
    a contiguous run becomes "a-b", the rest are comma-separated.
    """
    override = os.environ.get(OVERRIDE_ENV, "").strip()
    if override:
        return override
    try:
        allowed = sorted(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        allowed = list(range(os.cpu_count() or 1))
    if len(allowed) > 3:
        allowed = allowed[2:]
    if not allowed:
        allowed = [0]
    # taskset's list syntax: a contiguous run becomes "a-b", the rest are
    # comma-separated.  A single CPU is "n".
    parts = []
    start = prev = allowed[0]
    for cpu in allowed[1:]:
        if cpu == prev + 1:
            prev = cpu
            continue
        parts.append(str(start) if start == prev else "%d-%d" % (start, prev))
        start = prev = cpu
    parts.append(str(start) if start == prev else "%d-%d" % (start, prev))
    return ",".join(parts)


def qemu_command(qemu, args):
    """The QEMU command line, PINNED to the derived host CPU set.

    ONE place builds a pinned QEMU command, because the pin is a
    property of every TCG measurement and a second implementation would
    be a second opinion nobody cross-checked.  The readers are the
    verifiers the capture tool names (see the module docstring) and the
    capture tool itself.

    `qemu` is the QEMU binary (usually `os.environ.get("QEMU_SYSTEM_AARCH64",
    "qemu-system-aarch64")`) and `args` is the rest of the command line.

    IT FAILS CLOSED IF `taskset` IS MISSING.  A measurement whose QEMU
    silently ran UNPINNED would be a measurement whose result depends on
    where the host's scheduler happened to put the emulator's threads --
    which is exactly the property the pin exists to remove.  So the
    absence of `taskset` is an error, not a reason to run the
    measurement differently.
    """
    if shutil.which("taskset") is None:
        raise RuntimeError(
            "taskset is not on PATH, so the QEMU process cannot be pinned to a "
            "derived host CPU set.  A TCG measurement whose QEMU runs "
            "unpinned is a measurement whose result depends on where the "
            "host's scheduler happened to put the emulator's threads, so this "
            "refuses to run rather than measure something else.")
    return ["taskset", "-c", capture_host_cpus()] + [qemu] + [str(a) for a in args]
