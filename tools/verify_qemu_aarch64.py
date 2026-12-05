#!/usr/bin/env python3
"""
tools/verify_qemu_aarch64.py

Automated end-to-end QEMU AArch64 virt verification harness for LATCH.
Boots the dedicated latch_qemu_legacy_verify.ifs under qemu-system-aarch64,
waits for the Linux guest /init to stream its LATH fault suite over
virtio-console -> pipe -> latch-ingest -> latchd, captures the guest status,
then explicitly terminates the guest and its ingest writer before running the
separate latch_verify session. The test image starts a fixed trigger launcher
as latch_verify_t; the ordinary operator shell does not acquire that type.
"""
import os
import pty
import re
import select
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture_evidence import guest_suite_frames, starvation_diagnosis  # noqa: E402


def report_failure(text: str, headline: str) -> int:
    """A FAILURE MUST SAY WHY, AND THE REPOSITORY ALREADY KNOWS HOW.

    `capture_evidence.starvation_diagnosis()` is the tree's OWN function for
    telling failures apart, and it has THREE answers:

      * THE HOST STARVED THE SUPERVISOR -- the supervisor's worst decision
        latency was longer than the signed dead-man window, so the WATCHDOG
        fired on the host's scheduling latency, the plant was retracted, and
        every later frame became a spurious RATE veto.  That is a
        MEASUREMENT-ENVIRONMENT condition, not a defect in LATCH, and the
        fix is to measure on a host that is not saturated;
      * THE GUEST'S FRAMES DID NOT REACH THE SUPERVISOR IN TIME -- the
        decision latency stayed inside the window (so the host did not
        deschedule the supervisor's decision path beyond it) and yet the
        session carries the retraction signature: every frame arrived, the
        wire-fault count fell below the designed one and the envelope-veto
        count rose above it.  The supervisor failed closed and retracted the
        plant, and the guest's frames became spurious RATE vetoes.  The
        GUEST IS EXONERATED: the delay is between the guest's write and the
        supervisor's dequeue -- the transport, or the supervisor's own
        per-tick cost on a tick with no proposal pending;
      * THE GUEST MISBEHAVED -- the decision latency stayed inside the
        window, the dead-man did not expire on its own, and the session
        does not carry the retraction signature: the frames really did not
        arrive as the guest policy designs them.  That IS a defect, and it
        must be fixed.

    Calling the second one the first is how a perfectly good supervisor gets
    "fixed" into a bad one, and calling the second one the THIRD is how a
    defect in the supervisor's own tree sends the reader into the guest
    policy -- which is exactly what happened on 2026-12-04, when a session
    with a 1 453 696 ns worst decision latency (INSIDE the window) and the
    starved 84 / 8 / 74 signature was reported as a guest defect while the
    cause was the ENVIRONMENT: the host's own timing.  That was settled by a
    CONTROL (the known-good tree `dce5514` was built fresh and run through
    this tree's own capture tool, and it failed identically), so the tree
    was exonerated and the matrix that blamed the supervisor's `slog2` write
    was corrected.  So the harness must not leave the choice to the reader.

    MEASURED 2026-12-02: this harness failed on a saturated host with a
    worst decision latency of 3 159 488 ns against the signed 2 000 000 ns
    window, and reported it as a plain "FAILED assertions" with no
    attribution at all -- so the first thing a reader did was go hunting for
    a defect in a supervisor that was correct.

    EVERY failure path goes through here, not only the assertion block: a
    host-starved run can also die earlier than the assertions -- at the
    "the guest's suite did not arrive" wait, or at the writer handoff -- and
    those two are the SAME environment condition wearing a different hat.
    A diagnosis that only appears on one of the three paths is a diagnosis
    a reader is still left to guess about on the other two.
    """
    try:
        diagnosis = starvation_diagnosis(text)
    except Exception as exc:                                          # noqa: BLE001
        diagnosis = ("the diagnosis could not be computed (%s), so the cause "
                     "cannot be attributed to the host or to the guest." % exc)
    print("\n%s" % headline, file=sys.stderr)
    print()
    print("DIAGNOSIS: %s" % diagnosis)
    print()
    print("WHAT TO DO WITH IT:", file=sys.stderr)
    if diagnosis.startswith("THE HOST STARVED THE SUPERVISOR"):
        print("  This is an ENVIRONMENT condition, not a defect in LATCH.  "
              "Re-run on a host that is not saturated, and PIN the QEMU "
              "process to a derived host CPU set -- the derivation lives in "
              "`tools/host_cpus.py` and is used by every capture tool and "
              "verifier in this tree, so the CPU list is never written down "
              "for a machine that is not this one.  Set LATCH_CAPTURE_CPUS to "
              "override it.", file=sys.stderr)
    elif diagnosis.startswith("THE GUEST'S FRAMES DID NOT REACH THE SUPERVISOR"):
        print("  This is NOT a guest defect: the guest sent every frame the "
              "policy designs, and the supervisor retracted the plant on its "
              "own dead-man.  Look at the DELIVERY PATH (the transport's "
              "sustained rate against the supervisor's 1 kHz consumption) AND "
              "at the SUPERVISOR's own per-tick cost -- the legacy "
              "decision-latency telemetry only covers the path that dequeues "
              "a proposal, so a delay on an IDLE tick is invisible to it.  "
              "Do not change the guest policy on the strength of this "
              "message.", file=sys.stderr)
    elif diagnosis.startswith("The guest's frames did not arrive"):
        print("  This is a real defect in the GUEST's frame stream, and it "
              "must be fixed in the guest policy.", file=sys.stderr)
    else:
        print("  The cause could not be attributed automatically; read the "
              "transcript before changing any code.", file=sys.stderr)
    return 1


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    ifs_path = Path(
        os.environ.get(
            "LATCH_QEMU_IFS",
            repo_root / "qnx" / "build" / "nto-aarch64-le" / "latch_qemu_legacy_verify.ifs",
        )
    )
    if not ifs_path.is_file():
        print(f"ERROR: Missing IFS image at {ifs_path}. Build with 'make -C qnx ifs-qemu-legacy-verify GUEST_IMAGE=/path/to/Image'.", file=sys.stderr)
        return 1

    cmd = [
        "qemu-system-aarch64",
        "-M", "virt,virtualization=on,gic-version=2",
        "-cpu", "cortex-a76",
        "-smp", "4",
        "-m", "2048",
        "-nographic",
        "-serial", "mon:stdio",
        "-kernel", str(ifs_path),
    ]

    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
    )
    os.close(slave_fd)

    buf = bytearray()

    def read_for(secs: float, stop_on: bytes | None = None) -> bool:
        end = time.time() + secs
        while time.time() < end:
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(master_fd, 4096)
                except OSError:
                    break
                if not data:
                    break
                buf.extend(data)
                sys.stdout.buffer.write(data)
                sys.stdout.flush()
                if stop_on and stop_on in buf:
                    return True
        return False

    try:
        if not read_for(25.0, stop_on=b"# "):
            # A host too busy to boot QNX is the SAME environment condition
            # as a host too busy to run the supervisor's decision thread,
            # so it gets the same diagnosis rather than a bare error.
            return report_failure(
                buf.decode("utf-8", errors="replace"),
                "ERROR: Timed out waiting for QNX ksh prompt.")

        # Wait for the Linux 6.12 guest to boot and emit its suite under
        # QEMU TCG. The suite size is read from the guest policy's own
        # source, so this harness can never drift away from the code it
        # is verifying.
        suite_frames = guest_suite_frames()

        # Wait for the guest's suite by STATE, not by a fixed delay: poll
        # `latchctl status` until the supervisor reports that it has
        # received the whole suite.
        deadline = time.time() + 600.0
        received = 0
        while time.time() < deadline:
            os.write(master_fd, b"/proc/boot/latchctl status\n")
            read_for(3.0)
            text = buf.decode("utf-8", errors="replace")
            for m in re.finditer(r"Proposals Received\s*:\s*(\d+)", text):
                received = int(m.group(1))
            if received >= suite_frames:
                break
            read_for(3.0)
        if received < suite_frames:
            return report_failure(
                buf.decode("utf-8", errors="replace"),
                "ERROR: the guest's suite did not arrive (%d of %d frames)."
                % (received, suite_frames))

        # Preserve guest counters BEFORE a new writer session. The ingest
        # process owns the exclusive writer OCB even after the guest stops
        # sending. Stop the disposable QEMU guest and its ingest process to
        # hand that OCB to latch_verify; never weaken writer exclusivity.
        # QNX slay has an unusual, ambiguous exit status; successful opening
        # and completion by latch_verify is the actual handoff test.
        for command, wait_s in [
            (b"/proc/boot/latchctl status\n", 2.0),
            (b"echo LATCH_TEST_GUEST_HANDOFF_BEGIN\n", 1.0),
            (b"/proc/boot/slay -9 qvm\n", 2.0),
            (b"/proc/boot/slay -9 latch-ingest\n", 2.0),
        ]:
            os.write(master_fd, command)
            read_for(wait_s)

        # OBSERVABLE HANDOFF (L-2).
        #
        # The previous revision started latch_verify after a fixed 2 s sleep
        # and relied on the resource manager having processed the ingest's
        # disconnect by then.  When it had not, latch_verify's own open of
        # the proposal node was refused with EBUSY and the run failed for a
        # reason unrelated to the invariants under test -- a timing accident
        # dressed up as a safety result.
        #
        # The supervisor now REPORTS whether the exclusive writer OCB is
        # still held (DCMD_LATCH_GET_SESSION_STATUS).  The verifier is
        # started only after the supervisor itself says the writer is gone,
        # so the ordering is enforced by observed state rather than by a
        # timer.  If the writer is genuinely never released, this fails with
        # "writer still held" instead of a confusing EBUSY from the verifier.
        handoff = False
        handoff_deadline = time.time() + 30.0
        while time.time() < handoff_deadline:
            mark = len(buf)
            os.write(master_fd, b"/proc/boot/latchctl session-status\n")
            read_for(1.5)
            fresh = buf[mark:].decode("utf-8", errors="replace")
            m = re.search(r"Writer Held\s*:\s*([01])\b", fresh)
            if m and m.group(1) == "0":
                handoff = True
                break
        if not handoff:
            return report_failure(
                buf.decode("utf-8", errors="replace"),
                "ERROR: the supervisor still holds the exclusive proposal "
                "writer after the guest teardown; the handoff did not happen.")

        verify_mark = len(buf)
        os.write(master_fd, b"echo start > /dev/shmem/latch_verify_trigger\n")
        verify_deadline = time.time() + 30.0
        while time.time() < verify_deadline:
            read_for(0.5)
            fresh = buf[verify_mark:].decode("utf-8", errors="replace")
            if re.search(r"VERIFY_RC=\d+\b", fresh):
                read_for(0.5)
                break

        text = buf.decode("utf-8", errors="replace")

        checks = [
            (r"syspage::hypinfo::flags=0x00000001", "QNX EL2 VHE hypinfo flag"),
            # The frame count comes from the guest policy, not from a
            # literal. The previous revision asserted 200, which the
            # 84-frame guest can never produce -- so `make verify-qemu`,
            # the command the README advertises as the end-to-end proof,
            # could never pass against the repo's own evidence.
            (r"Proposals Received\s*:\s*%d\b" % suite_frames,
             "%d guest proposals received" % suite_frames),
            (r"Wire Faults Caught\s*:\s*12", "12 wire faults caught"),
            (r"Envelope Vetoes\s*:\s*7\b", "7 keep-out envelope vetoes"),
            (r"Ring Drops / WCET\s*:\s*0 drops", "0 ring drops"),
            (r"LATCH_TEST_GUEST_HANDOFF_BEGIN", "explicit guest handoff"),
            # The handoff itself is asserted, not merely attempted: the
            # supervisor must have reported that the exclusive writer OCB
            # was released BEFORE the verifier was allowed to start.
            (r"Writer Held\s*:\s*0\b", "writer OCB released (observable handoff)"),
            (r"LATCH_TEST_VERIFY_LAUNCH", "typed test verifier launched"),
            (r"\[LATCH VERIFY\] ALL 5 MICROKERNEL CRITICALITY INVARIANTS VERIFIED \(PASS\)\.", "latch_verify 5/5 PASS"),
            (r"VERIFY_RC=0", "VERIFY_RC=0"),
        ]

        failed = []
        for pattern, label in checks:
            if not re.search(pattern, text):
                failed.append(label)

        print("\n=== QEMU AArch64 Verification Summary ===")
        if failed:
            return report_failure(
                text,
                "FAILED assertions: %s" % ", ".join(failed))
        print("PASS: All QEMU AArch64 virt QNX 8.0 + QVM + Linux 6.12 assertions verified.")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        os.close(master_fd)


if __name__ == "__main__":
    raise SystemExit(main())

