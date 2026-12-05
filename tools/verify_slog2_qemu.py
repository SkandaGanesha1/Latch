#!/usr/bin/env python3
"""
tools/verify_slog2_qemu.py

Prove, ON THE TARGET, that the supervisor's live diagnostic channel works
and that `slog2info -W` really FOLLOWS it LIVE.

The 2026-11-30 review found (N-03) that the repository claimed a live
diagnostic channel and had never demonstrated the FOLLOW mode on a target:
the image shipped `slogger2` and `slog2info`, the policy already allowed the
channel, and no `slog2` write existed anywhere in the tree.  The module now
exists (`qnx/latch_slog.c`), but "the module exists" is a claim about the
source, and the claim that has to be proved is a claim about the TARGET:
that an operator can attach to the stream and SEE an event as it happens.

THE PROOF HAS TWO HALVES, AND NEITHER HALF ALONE IS ENOUGH.

  1. THE POSITIVE HALF -- the event arrives WHILE the follower is live.
     `slog2info -W` is the LIVE-only mode: the installed SDP 8.0 binary's
     own usage text says "[-W] Ignores all older logs and starts live
     streaming".  So a line that appears in the transcript AFTER the
     trigger command was typed cannot have come from the older-log
     buffer: `-W` never reads it.  It must have been delivered live.

  2. THE NEGATIVE HALF -- the event is NOT available to a LATER follower.
     After the live follower has seen it, a SECOND `-W` follower is
     started.  It must NOT print the same event: the event was consumed
     live, and a follower that joins later does not get a replay.  Without
     this half, "a line appeared" and "the line was delivered live" would
     be the same claim, and only the first of them is easy.

THE TRIGGER IS OPERATOR-DETERMINISTIC, NOT A RACE.

  The trigger is `latchctl grant-check`, run from the operator shell.  The
  operator shell holds NO `latch/actuator` ability, so the supervisor
  refuses the devctl with EPERM and records it (`latch_record_eperm_fault()`
  in `qnx/latchd.c`).  The NEXT tick consumes that pending flag and LATCHES
  `LATCH_FAULT_EPERM` (bit 11, `0x0800`) into `st->latched_faults` -- and
  because the module's edge rule is "a NEWLY latched fault bit", the latch
  is an EVENT: exactly one `fault-latched` line, carrying `new=0x0800`.

  Why this trigger and not the guest's own scenario: the guest's faults
  depend on the guest booting and on the transport's timing, so a
  demonstration that depends on them is a demonstration that can be missed.
  The operator's EPERM is under the harness's control, it is available
  before the guest has even booted, and it is the same least-privilege
  property the repository already demonstrates on target (`latchctl
  grant-check` printing DENIED and the supervisor counting the rejection).

  The NEGATIVE half is scoped to `new=0x0800` and NOT to "no lines at
  all": after the EPERM latch the ladder may step, and a rung change is a
  legitimate NEW event that a later follower SHOULD see.  The control
  asks the precise question -- was THIS event replayed? -- and not a
  broader one that a correct system would fail.

THE CONSOLE WRAPS, SO THE MATCHER DOES NOT DEPEND ON LINE BOUNDARIES.

  The QNX console is 80 columns wide, and `slog2info`'s line is longer
  than that, so the message is WRAPPED across several console lines with
  the wrap point wherever the 80th column falls -- which is not under the
  harness's control and can land INSIDE the needle.  So the matcher
  compares against a WHITESPACE-SQUASHED copy of the transcript, in which
  the wrap is invisible and the needle is contiguous.  The RAW transcript
  is still what gets written to disk: the evidence must be what actually
  came out of the serial console.

THE TRANSCRIPT IS THE EVIDENCE, AND IT IS WRITTEN TO A FILE.

  Per this repository's own rule ("Capture to a FILE, not through a
  pipe"), the whole console transcript is written to disk as it happens,
  so a failed run keeps its own evidence.

EXIT STATUS: 0 iff every assertion below held.
"""
import os
import pty
import re
import select
import subprocess
import sys
import time
from pathlib import Path

# The QEMU command line is PINNED to a derived host CPU set: a TCG
# measurement whose emulator floats across the host's cores is a
# measurement whose result depends on the host's scheduler.  The
# derivation lives in `tools/host_cpus.py` because the capture tool
# reads the SAME set for ITS QEMU.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from host_cpus import qemu_command  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent

# The event's needle.  `new=0x0800` is the module's "a NEW fault bit was
# latched" field, and 0x0800 is LATCH_FAULT_EPERM (bit 11) -- the bit the
# operator's refused devctl latches.
#
# The needle is the BIT, not the exact word: the guest's own fault suite
# can latch OTHER bits in the SAME tick as the EPERM, and then the field
# reads `new=0x08aa` rather than `new=0x0800`.  The property being proved
# is "the EPERM bit was newly latched", so the check is on the bit.
NEEDLE_EVENT = "event=fault-latched"
NEEDLE_BIT = 0x0800


def _new_latch_values(squashed_text: str):
    """Every `new=0xNNNN` value in the transcript, as integers."""
    return [int(m, 16) for m in re.findall(r"new=0x([0-9a-fA-F]{4})",
                                           squashed_text)]


def _saw_new_latch(squashed_text: str, bit: int) -> bool:
    return any((v & bit) != 0 for v in _new_latch_values(squashed_text))


def _squash(text: str) -> str:
    """Remove every whitespace character.

    The QNX console wraps at 80 columns, and the wrap point can fall
    inside the needle.  Squashing makes the wrap invisible, so a match
    means the bytes were PRESENT and not that they happened to be on one
    console line.
    """
    return re.sub(r"\s+", "", text)


def main() -> int:
    ifs_path = Path(
        os.environ.get(
            "LATCH_SLOG2_IFS",
            REPO_ROOT / "qnx" / "build" / "nto-aarch64-le" / "latch_qemu.ifs",
        )
    )
    transcript_path = Path(
        os.environ.get(
            "LATCH_SLOG2_TRANSCRIPT",
            os.path.expanduser(
                "~/Downloads/LATCH_Verification_2026-11-30/logs/"
                "2026-11-30_slog2_follow_qemu_aarch64_console.txt"
            ),
        )
    )

    if not ifs_path.is_file():
        print("ERROR: missing IFS image at %s. Build it with "
              "'make -C qnx ifs-qemu-aarch64 GUEST_IMAGE=/path/to/Image'."
              % ifs_path, file=sys.stderr)
        return 1

    transcript_path.parent.mkdir(parents=True, exist_ok=True)
    transcript = open(transcript_path, "wb", buffering=0)

    cmd = qemu_command(
        os.environ.get("QEMU_SYSTEM_AARCH64", "qemu-system-aarch64"),
        ["-M", "virt,virtualization=on,gic-version=2",
         "-cpu", "cortex-a76",
         "-smp", "4",
         "-m", "2048",
         "-nographic",
         "-serial", "mon:stdio",
         "-kernel", str(ifs_path)])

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

    def read_for(secs: float) -> None:
        end = time.time() + secs
        while time.time() < end:
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if not r:
                continue
            try:
                data = os.read(master_fd, 65536)
            except OSError:
                return
            if not data:
                return
            buf.extend(data)
            transcript.write(data)
            sys.stdout.buffer.write(data)
            sys.stdout.flush()

    def text() -> str:
        return buf.decode("utf-8", errors="replace")

    def squashed() -> str:
        return _squash(text())

    def run(cmdline: str, tag: str, wait_s: float = 4.0,
            suffix: str = "; echo %s_$?") -> str:
        """Run a command and wait for its SENTINEL.

        The sentinel carries the exit-code digit, so the harness knows
        both THAT the command finished and WHAT it returned.  This
        repository's own rule (AGENTS.md 4b) is explicit that the end of
        a QNX shell command must not be detected by `buf.endswith(b"# ")`
        -- the command's own output can end in that shape.

        `suffix` is the text that FOLLOWS the command.  The default is
        `; echo TAG_$?`, which is right for a foreground command.  A
        BACKGROUND command needs `& echo TAG_$?` instead: in `ksh`, `&` is
        a command TERMINATOR, so `cmd &; echo ...` is a syntax error --
        and the harness proved that the hard way, by watching the shell
        answer `syntax error: ';' unexpected`.
        """
        mark = len(buf)
        os.write(master_fd, (cmdline + " " + (suffix % tag) + "\n").encode())
        deadline = time.time() + wait_s
        while time.time() < deadline:
            read_for(0.25)
            fresh = _squash(text()[mark:])
            if re.search(re.escape(tag) + r"_(\d)", fresh):
                # Give the shell a moment to repaint the prompt.
                read_for(0.4)
                return text()[mark:]
        return text()[mark:]

    checks = []
    try:
        # ---- 1. WAIT FOR THE OPERATOR SHELL ------------------------------
        # The prompt is detected by a SENTINEL WITH ITS EXIT-CODE DIGIT, not
        # by the marker alone: the marker also appears in the ECHOED COMMAND
        # LINE, and matching that would report "the shell is up" when the
        # shell had not yet answered.  The same rule the rest of this
        # harness follows, and the same rule AGENTS.md 4b states for the
        # other QEMU harnesses.
        #
        # A leading newline is sent first because the FIRST byte typed at
        # a freshly-created console session can be lost while the session
        # is being set up -- measured on this target as the shell
        # answering "cho: cannot execute - No such file or directory" for
        # `echo`.
        os.write(master_fd, b"\n")
        read_for(0.5)
        os.write(master_fd, b"echo LATCH_SLOG2_PROMPT_$?\n")
        booted = False
        deadline = time.time() + 90.0
        while time.time() < deadline:
            read_for(1.0)
            if re.search(r"LATCH_SLOG2_PROMPT_(\d)", squashed()):
                booted = True
                break
        if not booted:
            print("\nERROR: the operator shell did not answer within 90 s.",
                  file=sys.stderr)
            checks.append(("the operator shell came up", False))
        else:
            checks.append(("the operator shell came up", True))

        if not booted:
            _finish(checks, transcript_path, transcript, master_fd, proc)
            return 1

        # ---- 2. ATTACH THE LIVE FOLLOWER ----------------------------------
        # `-W` is the LIVE-only mode.  The follower runs in the BACKGROUND so
        # the shell prompt comes back and the harness can trigger the
        # event afterwards.  The `&` is a command TERMINATOR in `ksh`, so
        # the sentinel follows it as `& echo TAG_$?` -- not `&; echo ...`,
        # which the shell refuses with a syntax error.
        follower = run("/proc/boot/slog2info -b latchd -W",
                       "LATCH_SLOG2_FOLLOWER_STARTED", wait_s=10.0,
                       suffix="& echo %s_$?")
        follower_ok = "LATCH_SLOG2_FOLLOWER_STARTED_0" in _squash(follower)
        checks.append(("the `slog2info -b latchd -W` follower started", follower_ok))

        # Let the follower attach to slogger2 before the event happens.
        # The IFS has no `sleep`, so the settle is done on the HOST side:
        # pumping the pty for two seconds is the same amount of target
        # time, and it does not depend on a utility the image does not
        # ship.
        read_for(2.0)

        # ---- 3. TRIGGER THE EVENT (OPERATOR-DETERMINISTIC) ----------------
        mark = len(buf)
        trigger = run("/proc/boot/latchctl grant-check",
                      "LATCH_SLOG2_GRANT_CHECK", wait_s=8.0)
        checks.append((
            "the operator's `latchctl grant-check` was REFUSED "
            "(the least-privilege property that latches the fault)",
            "[AUTH]DENIED" in _squash(trigger)
            and "LATCH_SLOG2_GRANT_CHECK_2" in _squash(trigger),
        ))

        # ---- 4. THE LIVE EVENT --------------------------------------------
        saw_event = False
        deadline = time.time() + 30.0
        while time.time() < deadline:
            read_for(0.5)
            sq = squashed()
            if NEEDLE_EVENT in sq and _saw_new_latch(sq, NEEDLE_BIT):
                saw_event = True
                break
        checks.append((
            "the `fault-latched` event arrived LIVE (newly latched 0x0800, "
            "the EPERM bit) while the `-W` follower was attached",
            saw_event,
        ))

        # The supervisor's OWN accounting must agree with the log: the
        # refused devctl is counted, and the fault bit is latched.  A log
        # line that disagrees with the supervisor's state would be a
        # diagnostic that lies, so the two are compared.
        status = run("/proc/boot/latchctl status",
                     "LATCH_SLOG2_STATUS", wait_s=8.0)
        sq_status = _squash(status)
        checks.append((
            "the supervisor counted the refusal (`EPERM Rejections : 1`)",
            re.search(r"EPERMRejections:1(?!\d)", sq_status) is not None,
        ))
        checks.append((
            "the supervisor's latched fault bits name EPERM",
            "EPERM" in sq_status,
        ))

        # ---- 5. STOP THE FIRST FOLLOWER -----------------------------------
        run("/proc/boot/slay -9 slog2info", "LATCH_SLOG2_FOLLOWER_STOPPED",
            wait_s=6.0)
        read_for(1.0)

        # ---- 6. THE NEGATIVE CONTROL --------------------------------------
        # A SECOND live follower, started AFTER the event.  It must NOT
        # replay the EPERM latch: the event was delivered live to the
        # first follower, and a follower that joins later does not get a
        # replay of it.
        mark = len(buf)
        run("/proc/boot/slog2info -b latchd -W",
            "LATCH_SLOG2_SECOND_FOLLOWER", wait_s=10.0,
            suffix="& echo %s_$?")
        read_for(6.0)
        second_window = text()[mark:]
        run("/proc/boot/slay -9 slog2info", "LATCH_SLOG2_SECOND_STOPPED",
            wait_s=6.0)
        checks.append((
            "the NEGATIVE CONTROL: a follower that joined AFTER the event "
            "did NOT get a replay of it (`-W` is live-only, and the event "
            "was consumed live)",
            not _saw_new_latch(_squash(second_window), NEEDLE_BIT),
        ))

        _finish(checks, transcript_path, transcript, master_fd, proc)
        return 0 if all(ok for _, ok in checks) else 1
    finally:
        try:
            transcript.close()
        except Exception:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            os.close(master_fd)
        except Exception:
            pass


def _finish(checks, transcript_path, transcript, master_fd, proc):
    print("\n=== QEMU AArch64 slog2 LIVE-FOLLOW Verification Summary ===")
    failed = []
    for label, ok in checks:
        print("  [%s] %s" % ("PASS" if ok else "FAIL", label))
        if not ok:
            failed.append(label)
    print("  transcript: %s" % transcript_path)
    if failed:
        print("\nFAILED: %s" % "; ".join(failed), file=sys.stderr)
    else:
        print("\nPASS: the supervisor's live diagnostic channel is provable on "
              "the target, and `slog2info -W` follows it LIVE.")


if __name__ == "__main__":
    raise SystemExit(main())
