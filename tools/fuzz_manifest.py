#!/usr/bin/env python3
"""fuzz_manifest.py — Robustness & Fuzz Testing Harness for Manifest Admissibility.

Fuzzes the schema-3 manifest parser and admissibility checker (`latchctl manifest-verify`)
using mutating bit flips, boundary inputs, type corruptions, and structural perturbations.

WHAT THIS HARNESS PROVES, AND WHAT IT DOES NOT
------------------------------------------------
It proves two things, and both of them are things the previous version of
this file did NOT prove:

  1. **No mutant crashes the parser.**  A signal (SIGSEGV, SIGABRT, …) is
     a memory-safety defect and is always a FAIL.

  2. **Every mutant that MUST be inadmissible IS inadmissible.**  The
     previous version counted *every* non-negative exit code as a
     "fail-closed reject" — so an ACCEPT (exit 0) of a manifest that has
     to be rejected was counted as a SUCCESS.  That is the difference
     between a harness and a counter, and it is the difference between a
     proof and a number.

It does NOT prove memory safety.  It is a black-box campaign against the
shipped parser; the memory-safety proof is the sanitizer pipeline
(`make -C qnx check-asan`), which runs the same sources under ASan/UBSan.

THE TWO CONTROLS ARE WHAT MAKE THE COUNTS MEANINGFUL
-----------------------------------------------------
A fuzzer that cannot tell "accepted" from "rejected" cannot report
anything, and a fuzzer whose every input dies at the sidecar gate proves
nothing about the parser.  So every run starts with TWO controls:

  * **the positive control** — the unmodified base manifest with its
    CORRECT sidecar must be ACCEPTED (exit 0).  If it is not, the
    harness itself is broken and every count below it is meaningless.

  * **the negative control** — the same bytes with a DELIBERATELY WRONG
    sidecar must be REJECTED (non-zero exit, no signal).  This proves the
    sidecar gate is live, so the per-mutant rejects cannot be an artefact
    of every case dying before the parser ran.

  * **the sidecar itself** — every mutant is written with a MATCHING
    SHA-256 sidecar, so the parser is actually reached.  Without it every
    case dies at the sidecar gate and the whole campaign is theatre.

THE CLASSIFICATION IS DERIVED, NOT ASSUMED
--------------------------------------------
Not every mutant is required to be rejected, and pretending otherwise
would make the harness fail on correct behaviour.  A byte corruption can
land on whitespace and leave a perfectly admissible document, so:

  * `type_confusion`, `structural_truncation`, `missing_keys` and
    `boundary_values` produce documents that are REQUIRED to be
    inadmissible — a wrong JSON type, a truncated document, a missing
    REQUIRED key, or a value outside its documented range — so an ACCEPT
    of one of those is a FAIL;

  * `byte_corruption` may land anywhere, so an ACCEPT is a legitimate
    outcome.  An accepted byte-corruption mutant is RE-VERIFIED (the same
    verdict on a second run, and a REJECT under a wrong sidecar), so an
    "accept" cannot be an artefact of a broken harness.

The counts are reported separately — crashes, accepts, rejects, timeouts,
stderr-reported defects, and must-reject violations — because a single
"fail-closed rejects" number cannot distinguish "the parser refused
everything" from "the parser refused everything for the wrong reason".

THREE THINGS THIS HARNESS NOW BOUNDS AND SCANS
-----------------------------------------------
A campaign that only reads the exit status has two holes in it, and both
were open until 2026-12-02:

  1. **A PARSER THAT HANGS.**  A single run had no bound, so one infinite
     loop in the parser turned a 300-iteration campaign into an unbounded
     one.  Every run is now bounded, and a run that overruns the bound is
     reported as a TIMEOUT and fails the campaign.

  2. **A DEFECT THAT REPORTS ITSELF ON STDERR AND EXITS 0.**  That is an
     ACCEPT to a campaign that only reads the exit status.  The stderr is
     now scanned for the sanitizer, signal and assertion markers, and a
     run that reported one is a FAILURE whatever its exit status says.

  3. **A DOCUMENT THAT SAYS "300/300 FAIL-CLOSED".**  The campaign's own
     output is the authority: it reports the real split (accepts,
     rejects, crashes, timeouts, violations), and the shipped summary
     quotes those numbers rather than a single "all rejected" figure.  A
     byte corruption that lands on whitespace leaves the document
     admissible, so an accept is a legitimate outcome -- and a summary
     that claims otherwise is a claim the tool's own output contradicts.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import pathlib
import random
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple


# The repository root is derived from THIS FILE's own location, and not
# from the location of the `latchctl` binary.
#
# The base manifest is the SHIPPED contract, so the campaign must mutate
# the one this tree ships.  Deriving it from the binary's path made the
# campaign depend on where the binary happens to live -- and a gate that
# drives the harness against a STUB `latchctl` (which lives in a scratch
# directory) would otherwise mutate a manifest that does not exist.
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


# The strategies whose mutants are REQUIRED to be rejected.
#
# The requirement is a property of the mutation, not a hope: a wrong JSON
# type where the contract says an integer, a truncated document, a missing
# REQUIRED key, and a value outside its documented range are all
# inadmissible by the loader's own stated rules.  `byte_corruption` is NOT
# in this set, because a flipped byte can land on whitespace and leave the
# document admissible.
MUST_REJECT = frozenset({
    "type_confusion",
    "structural_truncation",
    "missing_keys",
    "boundary_values",
})


# ---------------------------------------------------------------------------
# THE LIVENESS BOUND.
# ---------------------------------------------------------------------------
# A single run is bounded, because a parser that hangs hangs the campaign
# forever.  The bound is generous enough that it cannot fire on a merely
# loaded host -- a manifest verification is a file read and a parse, and it
# takes milliseconds -- and tight enough that a hang is reported in
# seconds rather than hours.
FUZZ_RUN_TIMEOUT_SECONDS = 30

# The exit status a TIMED-OUT run is reported with.  It is deliberately
# POSITIVE and deliberately not 0: a timeout must never be mistaken for an
# accept, and it must never be mistaken for a signal either, because the
# campaign reports a timeout by NAME.
TIMEOUT_RETURNCODE = 124


class TimedOutProcess(subprocess.CompletedProcess):
    """A run that overran its bound.

    It is a `CompletedProcess` so every caller keeps working with the
    shape it already expects, and it carries ONE extra attribute: the
    `timed_out` flag.  The flag is what `classify()` reads FIRST, because
    a timeout has to be reported by NAME -- as a signal it would be
    miscounted as a memory-safety crash, and as a rejection it would be
    counted as the parser having done the right thing.
    """

    timed_out = True


def fuzz_must_reject_violation(strategy: str, verdict: str) -> Optional[str]:
    """Return a violation message when a mutant that MUST be rejected was accepted.

    THE ACCOUNTING IS A FUNCTION, NOT A BRANCH IN THE LOOP, so it can be
    exercised ON ITS OWN.  A gate that can only read the loop's source
    cannot tell a wired check from a dead one; a gate that can CALL this
    function can -- and a gate that can call it also proves that the
    function itself still refuses.

    `None` means "no violation", and it means one of two things:

      * the mutant was REJECTED -- which is what had to happen; or
      * the mutant's class does not REQUIRE rejection (a byte corruption
        can land on whitespace and leave a perfectly admissible document,
        and requiring its rejection would make the harness fail on CORRECT
        behaviour).
    """
    if verdict != "accept":
        return None
    if strategy not in MUST_REJECT:
        return None
    return (f"strategy {strategy}: the mutant was ACCEPTED, and this class "
            "of mutant is REQUIRED to be inadmissible")


def find_latchctl() -> pathlib.Path:
    candidate = REPO_ROOT / "qnx" / "build" / "host-sim" / "latchctl"
    if not candidate.is_file():
        raise FileNotFoundError(f"latchctl binary not found at {candidate}; run 'make -C qnx host-sim' first")
    return candidate


def write_sidecar(manifest_path: pathlib.Path, digest_hex: str) -> pathlib.Path:
    """Write the MATCHING `.sha256` sidecar for `manifest_path`.

    The loader REQUIRES the sidecar (`latch_manifest_load` calls
    `latch_manifest_load_opts(..., require_sidecar=true, ...)`), and a
    missing or mismatched sidecar is rejected BEFORE the document is
    parsed.  So a mutant without a sidecar never reaches the parser at
    all, and a campaign over such mutants measures the sidecar gate and
    nothing else.
    """
    sidecar = manifest_path.with_name(manifest_path.name + ".sha256")
    sidecar.write_text(f"{digest_hex}  {manifest_path.name}\n", encoding="utf-8")
    return sidecar


def write_wrong_sidecar(manifest_path: pathlib.Path) -> pathlib.Path:
    """Write a DELIBERATELY WRONG sidecar, for the negative control."""
    sidecar = manifest_path.with_name(manifest_path.name + ".sha256")
    sidecar.write_text(f"{'0' * 64}  {manifest_path.name}\n", encoding="utf-8")
    return sidecar


def run_verify(latchctl: pathlib.Path, manifest_path: pathlib.Path) -> subprocess.CompletedProcess:
    """Run `latchctl manifest-verify` ONCE, with a BOUND.

    THE BOUND IS LOAD-BEARING.  A parser that hangs hangs the campaign
    forever: there is no iteration limit on a single run, so one infinite
    loop in the parser turns a 300-iteration campaign into an unbounded
    one, and a campaign that never finishes proves nothing at all.  The
    review's own Fix for this finding names it: *"Assert expected reject,
    scan stderr for sanitizer/signals/timeouts."*

    A run that overruns the bound is killed and reported as a TIMEOUT, not
    as a crash -- "the parser refused the document" and "the parser never
    came back" are different results, and the campaign must be able to say
    which happened.
    """
    try:
        return subprocess.run(
            [str(latchctl), "manifest-verify", str(manifest_path)],
            capture_output=True,
            text=False,
            timeout=FUZZ_RUN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as exc:
        return TimedOutProcess(
            args=[str(latchctl), "manifest-verify", str(manifest_path)],
            returncode=TIMEOUT_RETURNCODE,
            stdout=exc.stdout or b"",
            stderr=(exc.stderr or b"") + (
                b"\n[FUZZ] the run exceeded the %d s bound and was killed\n"
                % FUZZ_RUN_TIMEOUT_SECONDS),
        )


# ---------------------------------------------------------------------------
# THE SANITIZER / SIGNAL MARKERS, IN DATA.
# ---------------------------------------------------------------------------
# A defect that reports itself on STDERR and exits 0 is, to a campaign that
# only looks at the exit status, an ACCEPT.  That is the half of the
# review's finding that the MUST_REJECT classification alone does not
# cover, and it is why the markers are a list rather than a substring
# test: "runtime error:" is UBSan, "AddressSanitizer" is ASan, and the
# SIGSEGV/SIGABRT lines are what a killed process leaves behind.
SANITIZER_MARKERS = (
    "runtime error:",
    "AddressSanitizer",
    "addresssanitizer",
    "UndefinedBehaviorSanitizer",
    "LeakSanitizer",
    "MemorySanitizer",
    "stack-buffer-overflow",
    "heap-buffer-overflow",
    "use-after-free",
    "SEGV on unknown address",
    "==ERROR:",
    "SUMMARY: ",
)

SIGNAL_MARKERS = (
    "Segmentation fault",
    "SIGSEGV",
    "SIGABRT",
    "SIGBUS",
    "core dumped",
    "Assertion `",
    "assertion failed",
    "stack smashing detected",
)


def stderr_says_defect(proc: subprocess.CompletedProcess) -> str | None:
    """What does the run's STDERR say, if anything?

    Returns the marker that proves the process reported a defect, or None.
    The text is decoded leniently: the parser's own output is not
    guaranteed to be UTF-8, and a decoding failure must not hide the
    marker that was in the bytes.
    """
    raw = proc.stderr or b""
    if isinstance(raw, str):
        text = raw
    else:
        text = raw.decode("utf-8", "replace")
    for marker in SANITIZER_MARKERS:
        if marker in text:
            return marker
    for marker in SIGNAL_MARKERS:
        if marker in text:
            return marker
    return None


def classify(proc: subprocess.CompletedProcess) -> str:
    """Turn a run into a verdict the campaign can count.

    A NEGATIVE exit status is a signal: the process was killed by it, and
    that is a memory-safety defect.  It is counted separately from a
    rejection, because "the parser refused the document" and "the parser
    died on the document" are completely different results.

    Three verdicts were added with the review's Fix:

      * **timeout** -- the run did not finish inside its bound.  The
        parser hung, which is a fail-closed defect in the only sense that
        matters to a watchdog: it never returned an answer at all;
      * **sanitizer** -- the run reported a sanitizer diagnostic, a
        signal, or an assertion on STDERR.  A sanitizer report with a
        zero exit status is an ACCEPT to a campaign that only reads the
        exit status, and that is exactly the hole this closes;
      * **signal** -- the run died on a signal that it reported itself.

    The STDERR scan comes BEFORE the exit-status reading, because a
    process that prints "runtime error:" and exits 0 has failed, whatever
    its exit status says.
    """
    if getattr(proc, "timed_out", False):
        return "timeout"
    marker = stderr_says_defect(proc)
    if marker is not None:
        return "sanitizer" if marker in SANITIZER_MARKERS else "signal"
    if proc.returncode < 0:
        return "crash"
    if proc.returncode == 0:
        return "accept"
    return "reject"


def mutate_bytes(strategy: str, base_text: str, base_json: Dict[str, Any],
                 rng: random.Random) -> bytes:
    """Produce one mutant's bytes for the named strategy."""
    if strategy == "byte_corruption":
        raw = bytearray(base_text.encode("utf-8"))
        for _ in range(rng.randint(1, 5)):
            idx = rng.randint(0, len(raw) - 1)
            raw[idx] = rng.randint(0, 255)
        return bytes(raw)

    if strategy == "boundary_values":
        doc = copy.deepcopy(base_json)
        k = rng.choice(["v_max", "a_max", "j_max", "v_home", "lookahead_ticks"])
        doc["envelope"][k] = rng.choice([0, -1, 2**31 - 1, -(2**31), 2**63 - 1, 10**10])
        if "governor" in doc and "ladder" in doc["governor"]:
            doc["governor"]["ladder"]["clamp_max_step"] = rng.choice([-1, 0, 999999999])
        return json.dumps(doc).encode("utf-8")

    if strategy == "missing_keys":
        doc = copy.deepcopy(base_json)
        sec = rng.choice(["governor", "envelope", "timing", "recovery"])
        if sec in doc and isinstance(doc[sec], dict):
            keys = list(doc[sec].keys())
            if keys:
                del doc[sec][rng.choice(keys)]
        return json.dumps(doc).encode("utf-8")

    if strategy == "type_confusion":
        doc = copy.deepcopy(base_json)
        doc["envelope"]["v_max"] = "twenty_five"
        doc["protocol"]["version"] = [2, 0]
        doc["governor"]["enabled"] = {"active": True}
        return json.dumps(doc).encode("utf-8")

    if strategy == "structural_truncation":
        cut = rng.randint(10, len(base_text) - 10)
        return base_text[:cut].encode("utf-8")

    raise ValueError(f"unknown strategy {strategy!r}")


def run_fuzz_campaign(iterations: int = 500, seed: int = 42) -> int:
    rng = random.Random(seed)
    latchctl = find_latchctl()
    base_manifest_path = REPO_ROOT / "qnx" / "contracts" / "governor_servo.manifest"
    base_text = base_manifest_path.read_text(encoding="utf-8")
    base_json = json.loads(base_text)

    print(f"[FUZZ] Starting {iterations} manifest fuzzing iterations against {latchctl.name}...")
    print(f"[FUZZ] Base manifest: {base_manifest_path.name} (schema_version={base_json.get('schema_version')})")

    crashes = 0
    accepts = 0
    rejects = 0
    timeouts = 0
    sanitizer_reports = 0
    violations: List[str] = []
    control_failures: List[str] = []

    with tempfile.TemporaryDirectory(prefix="latch-fuzz-") as tempdir:
        tmp_dir = pathlib.Path(tempdir)
        tmp_path = tmp_dir / "fuzz.manifest"

        # ------------------------------------------------------------------
        # CONTROL 1: the positive control.
        #
        # The unmodified manifest with its CORRECT sidecar must be
        # ACCEPTED.  If it is not, the harness cannot tell an accept from
        # a reject, and every number below it is meaningless.
        # ------------------------------------------------------------------
        tmp_path.write_bytes(base_text.encode("utf-8"))
        write_sidecar(tmp_path, hashlib.sha256(base_text.encode("utf-8")).hexdigest())
        positive = run_verify(latchctl, tmp_path)
        positive_verdict = classify(positive)
        if positive_verdict != "accept":
            control_failures.append(
                "the POSITIVE control was not ACCEPTED (verdict "
                f"{positive_verdict}, exit {positive.returncode}); the base "
                "manifest must load, so the harness cannot distinguish an "
                "accept from a reject"
            )
            print(f"[FATAL] {control_failures[-1]}")
            print(positive.stderr.decode("utf-8", "replace"))
        else:
            print("[FUZZ] positive control: the base manifest was ACCEPTED (as it must be)")

        # ------------------------------------------------------------------
        # CONTROL 2: the wrong-sidecar negative control.
        #
        # The SAME bytes with a WRONG sidecar must be REJECTED.  This
        # proves the sidecar gate is live, so the per-mutant rejects
        # cannot be an artefact of every case dying before the parser
        # ran.
        # ------------------------------------------------------------------
        write_wrong_sidecar(tmp_path)
        negative = run_verify(latchctl, tmp_path)
        negative_verdict = classify(negative)
        if negative_verdict != "reject":
            control_failures.append(
                "the WRONG-SIDECAR negative control was not REJECTED "
                f"(verdict {negative_verdict}, exit {negative.returncode}); "
                "the sidecar gate is not live, so the campaign's rejects "
                "would prove nothing"
            )
            print(f"[FATAL] {control_failures[-1]}")
        else:
            print("[FUZZ] wrong-sidecar negative control: REJECTED (as it must be)")

        # ------------------------------------------------------------------
        # THE CAMPAIGN.
        # ------------------------------------------------------------------
        for i in range(iterations):
            strategy = rng.choice([
                "byte_corruption",
                "boundary_values",
                "missing_keys",
                "type_confusion",
                "structural_truncation",
            ])

            fuzzed_bytes = mutate_bytes(strategy, base_text, base_json, rng)
            tmp_path.write_bytes(fuzzed_bytes)

            # THE SIDECAR MATCHES THE MUTANT, so the parser is reached.
            write_sidecar(tmp_path, hashlib.sha256(fuzzed_bytes).hexdigest())

            proc = run_verify(latchctl, tmp_path)
            verdict = classify(proc)

            if verdict == "crash":
                crashes += 1
                print(f"[FATAL] Crash detected at iteration {i} "
                      f"(strategy {strategy}, signal {-proc.returncode})!")
                continue

            if verdict == "timeout":
                # A parser that never returns an answer has failed in the
                # only sense that matters to a watchdog, and the campaign
                # STOPS here: one hang is unambiguous, and 299 more
                # iterations cannot make it less so.
                timeouts += 1
                violations.append(
                    f"iteration {i} (strategy {strategy}): the parser did not "
                    f"finish within {FUZZ_RUN_TIMEOUT_SECONDS} s and was "
                    "killed, so the fail-closed guarantee does not cover "
                    "liveness"
                )
                print(f"[FATAL] {violations[-1]}")
                break

            if verdict in ("sanitizer", "signal"):
                # The run REPORTED a defect on stderr.  A sanitizer
                # diagnostic with a zero exit status is an ACCEPT to a
                # campaign that only reads the exit status, and that is
                # the hole the stderr scan closes.
                sanitizer_reports += 1
                marker = stderr_says_defect(proc)
                violations.append(
                    f"iteration {i} (strategy {strategy}): the run reported "
                    f"{marker!r} on stderr (verdict {verdict}, exit "
                    f"{proc.returncode}), so it FAILED even though its exit "
                    "status said otherwise"
                )
                print(f"[FATAL] {violations[-1]}")
                print((proc.stderr or b"").decode("utf-8", "replace"))
                continue

            if verdict == "accept":
                accepts += 1
                violation = fuzz_must_reject_violation(strategy, verdict)
                if violation is not None:
                    violations.append(f"iteration {i} ({violation})")
                else:
                    # A byte corruption may land on whitespace and leave an
                    # admissible document.  Re-verify the ACCEPT so it
                    # cannot be an artefact of a broken harness: the same
                    # verdict on a second run, and a REJECT under a wrong
                    # sidecar.
                    again = classify(run_verify(latchctl, tmp_path))
                    write_wrong_sidecar(tmp_path)
                    wrong = classify(run_verify(latchctl, tmp_path))
                    write_sidecar(tmp_path, hashlib.sha256(fuzzed_bytes).hexdigest())
                    if again != "accept":
                        violations.append(
                            f"iteration {i} (strategy {strategy}): the mutant "
                            f"was ACCEPTED once and {again} the next time, so "
                            "the verdict is not deterministic"
                        )
                    if wrong != "reject":
                        violations.append(
                            f"iteration {i} (strategy {strategy}): the mutant "
                            f"was ACCEPTED under a WRONG sidecar (verdict "
                            f"{wrong}), so the accept did not come from the "
                            "parser"
                        )
            else:
                rejects += 1

    print(f"[FUZZ] Completed {iterations} fuzzing runs: "
          f"{crashes} crashes, {accepts} accepts, {rejects} rejects, "
          f"{timeouts} timeout(s), {sanitizer_reports} stderr-reported "
          f"defect(s), {len(violations)} must-reject violation(s).")

    if control_failures:
        for item in control_failures:
            print(f"[FATAL] {item}")
        print("[FUZZ FAIL] the harness's own controls failed, so the campaign "
              "proves nothing.")
        return 1

    if timeouts > 0:
        print("[FUZZ FAIL] a mutant made the parser HANG -- the fail-closed "
              "guarantee does not cover liveness.")
        return 1

    if sanitizer_reports > 0:
        print("[FUZZ FAIL] a mutant made the parser REPORT A DEFECT on "
              "stderr -- a sanitizer diagnostic or a signal, whatever its "
              "exit status said.")
        return 1

    if crashes > 0:
        print("[FUZZ FAIL] a mutant crashed the parser -- a memory-safety "
              "defect.")
        return 1

    if violations:
        for item in violations:
            print(f"[FATAL] {item}")
        print(f"[FUZZ FAIL] {len(violations)} mutant(s) that MUST have been "
              "rejected were accepted.")
        return 1

    if rejects == 0:
        print("[FUZZ FAIL] not a single mutant was rejected. A parser that "
              "accepts every mutant is not a parser.")
        return 1

    print("[FUZZ PASS] No mutant crashed the parser; every mutant whose "
          "class requires rejection WAS rejected; the base manifest was "
          "accepted and a wrong sidecar was refused. This run does not "
          "prove memory safety -- the sanitizer pipeline does that.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Manifest Fuzz Testing Harness")
    parser.add_argument("--iterations", type=int, default=300, help="Number of fuzz iterations")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    args = parser.parse_args()
    return run_fuzz_campaign(iterations=args.iterations, seed=args.seed)


if __name__ == "__main__":
    sys.exit(main())
