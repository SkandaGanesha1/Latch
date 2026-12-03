#!/usr/bin/env python3
"""fuzz_summary.py -- the GENERATOR for the archived fuzz / ASan summary.

WHY THIS FILE EXISTS
====================

`docs/evidence/derived/fuzz-summary-20261128.txt` was a HAND-WRITTEN file.
It had no generator anywhere in the tree (`git log --all -S "fuzz-summary" --
tools/` returns zero hits), it asserted a claim the current fuzzer does not
make -- *"300/300 fail-closed rejects"* -- and it carried a detached
SHA-256 sidecar, so the stale claim was **attested**.

That is the shape of the defect AGENTS.md warns about in more general terms:
an artefact under `docs/evidence/` that no tool can regenerate, carrying a
number that has since stopped being true, with a checksum that makes the
staleness look like integrity.

THE RULE THIS TOOL ENACTS
=========================

**A GENERATED ARTEFACT THAT CANNOT BE RE-RUN MUST CARRY ITS OWN INPUT.**

The fuzz campaign is 300 parser invocations and the sanitizer campaign is
25 instrumented suites plus a second, uninstrumented pipeline run.  Neither
is cheap enough to re-run inside a consistency gate that the mutation
battery runs several hundred times.  So this tool splits the work in two:

  * the CAPTURE writes a **log** -- the raw output of both campaigns --
    into `docs/evidence/derived/fuzz-campaign-<YYYYMMDD>.log`;
  * the SUMMARY is a **pure function of that log**, so it can be re-derived
    in milliseconds and DIFFed.

This is the same arrangement `docs/evidence/governor/LATENCY.md` already
uses (AGENTS.md §4d): the expensive artefact carries its own input, and the
generator's body is a pure function of that input.

WHAT THE SUMMARY MAY AND MAY NOT SAY
====================================

The campaign does NOT reject every mutant, and it does not claim to.  A
byte corruption can leave a manifest admissible, and the harness says so
itself: *"Not every mutant is required to be rejected"*.  So the summary
reports **accepts and rejects SEPARATELY**, and it never writes an
"N/N fail-closed" split.  The claim it makes is the one the tool makes:

  * no mutant CRASHED the parser;
  * no mutant HUNG it (the campaign is bounded);
  * no mutant made it REPORT A DEFECT on stderr (the stderr is scanned, so
    a sanitizer diagnostic with a zero exit status is a defect);
  * every mutant whose class REQUIRES rejection WAS rejected;
  * the positive control was ACCEPTED and the wrong-sidecar control was
    REFUSED.

WHAT IS DERIVED, AND FROM WHERE
================================

  * the **suite list** comes from `qnx/Makefile`'s own `check-asan`
    recipe, parsed with the tree's ONE Makefile parser
    (`consistency_check.parse_makefile`) -- a second parser would be a
    second opinion nobody cross-checked;
  * the **iteration count** comes from `qnx/Makefile`'s own `fuzz`
    recipe;
  * the **mutation strategies** come from `tools/fuzz_manifest.py`'s own
    `rng.choice([...])` list;
  * everything else comes from the campaign's own output.

All of that is recorded in the LOG, and the SUMMARY reads only the log.
The consistency gate then re-derives the summary from the archived log and
compares it byte for byte, and separately checks the log against the
Makefile -- so a stale log is caught as well as a stale summary.

USAGE
=====

    python3 tools/fuzz_summary.py capture    # run both campaigns, archive
    python3 tools/fuzz_summary.py derive     # re-derive from the archived log
    python3 tools/fuzz_summary.py show       # print the archived summary
"""

import argparse
import datetime
import hashlib
import io
import os
import re
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(REPO_ROOT, "tools")
ARCHIVE_DIR = os.path.join(REPO_ROOT, "docs", "evidence")
DERIVED_DIR = os.path.join(ARCHIVE_DIR, "derived")

LOG_PREFIX = "fuzz-campaign-"
SUMMARY_PREFIX = "fuzz-summary-"
LOG_SUFFIX = ".log"
SUMMARY_SUFFIX = ".txt"

# THE MARKERS THE CAMPAIGNS MUST PRODUCE.  The summary is derived from the
# log, so the log has to CARRY the verdicts -- and the gate checks that it
# does, because a log without them cannot produce a summary that claims
# anything.
FUZZ_PASS_MARKER = "[FUZZ PASS]"
ASAN_PASS_MARKER = ("[ASAN/UBSAN] ALL SANITIZER SUITES PASSED "
                     "(0 MEMORY / UB VIOLATIONS)")
ASAN_PIPELINE_MARKER = ("[ASAN/UBSAN] THE HOST-SIM PIPELINE RAN UNDER THE "
                        "SANITIZERS AND AGREED WITH THE PLAIN RUN")

_LOG_HEADER_RE = re.compile(
    r"^LATCH FUZZ / ASAN / UBSAN CAMPAIGN LOG - (\d{4}-\d{2}-\d{2})\s*$", re.M)
_LOG_FILE_RE = re.compile(r"^Log file\s*:\s*(\S+)\s*$", re.M)
_FUZZ_CMD_RE = re.compile(
    r"^Command:\s*(python3 \S*fuzz_manifest\.py --iterations (\d+))\s*$", re.M)
_STRATEGIES_RE = re.compile(r"^Strategies:\s*(.+?)\s*$", re.M)
_ASAN_CMD_RE = re.compile(r"^Command:\s*(make -C qnx check-asan)\s*$", re.M)
_ASAN_CC_RE = re.compile(r"^Sanitizer compiler:\s*(\S+)\s*$", re.M)
_SUITES_RE = re.compile(r"^Suites:\s*(.+?)\s*$", re.M)
_FUZZ_COUNTS_RE = re.compile(
    r"^\[FUZZ\] Completed (\d+) fuzzing runs: (\d+) crashes, (\d+) accepts, "
    r"(\d+) rejects, (\d+) timeout\(s\), (\d+) stderr-reported defect\(s\), "
    r"(\d+) must-reject violation\(s\)\.\s*$", re.M)


class LogError(ValueError):
    """The log does not carry what the summary needs."""


# --------------------------------------------------------------------------
# THE DERIVATIONS -- THE FACTS THE LOG CARRIES
# --------------------------------------------------------------------------

def _makefile_recipe_steps(makefile_rel, target):
    """The recipe lines of `target` in `makefile_rel`.

    THE TREE'S ONE MAKEFILE PARSER.  `consistency_check.parse_makefile()` is
    the parser the CI blind-spot gate and the sanitizer-coverage gate both
    use, so this tool uses it too: a second parser is a second opinion
    nobody cross-checked.

    The import is INSIDE the function on purpose.  `consistency_check.py`
    imports this module (its gate re-derives the summary), so a module-level
    import here would be a circular one.
    """
    from consistency_check import parse_makefile
    path = os.path.join(REPO_ROOT, makefile_rel)
    with io.open(path, encoding="utf-8") as f:
        text = f.read()
    _rules, recipes, _vars = parse_makefile(text)
    return recipes.get(target, [])


def fuzz_iterations_from_makefile():
    """The campaign's iteration count, from `qnx/Makefile`'s own recipe."""
    steps = _makefile_recipe_steps("qnx/Makefile", "fuzz")
    for line in steps:
        m = re.search(r"--iterations\s+(\d+)", line)
        if m:
            return int(m.group(1))
    raise LogError("qnx/Makefile's `fuzz` recipe does not name an "
                   "--iterations count, so the campaign's size cannot be "
                   "derived from it.")


def asan_suites_from_makefile():
    """The unit suites `qnx/Makefile`'s `check-asan` recipe runs.

    The recipe's OWN words: every `-o $(BUILD_DIR)/asan/<name>_test` is a
    suite the recipe builds and then runs.
    """
    steps = _makefile_recipe_steps("qnx/Makefile", "check-asan")
    body = "\n".join(steps)
    suites = re.findall(r"-o\s+\$\(BUILD_DIR\)/asan/(\w+_test)\b", body)
    if not suites:
        raise LogError("qnx/Makefile's `check-asan` recipe names no "
                       "`-o $(BUILD_DIR)/asan/<name>_test` suite, so the "
                       "suite list cannot be derived from it.")
    # The recipe runs each suite once; a repeated name is the same suite.
    seen = []
    for name in suites:
        if name not in seen:
            seen.append(name)
    return seen


def fuzz_strategies_from_source():
    """The mutation strategies, from `tools/fuzz_manifest.py`'s own list."""
    path = os.path.join(TOOLS_DIR, "fuzz_manifest.py")
    with io.open(path, encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"strategy\s*=\s*rng\.choice\(\[(.*?)\]\)", text, re.S)
    if not m:
        raise LogError("tools/fuzz_manifest.py has no `rng.choice([...])` "
                       "strategy list, so the corpus's strategies cannot be "
                       "derived from it.")
    names = re.findall(r'"([A-Za-z0-9_]+)"', m.group(1))
    if not names:
        raise LogError("tools/fuzz_manifest.py's strategy list is empty.")
    return names


# --------------------------------------------------------------------------
# THE LOG
# --------------------------------------------------------------------------

def build_log_text(log_name, summary_name, date_iso, fuzz_cmd, iterations,
                   strategies, fuzz_output, fuzz_rc, asan_cmd, asan_cc,
                   suites, asan_output, asan_rc):
    """Assemble the campaign log.

    The log carries EVERYTHING the summary needs, so the summary can be a
    pure function of the log and nothing else.
    """
    L = []
    L.append("LATCH FUZZ / ASAN / UBSAN CAMPAIGN LOG - %s" % date_iso)
    L.append("=" * 52)
    L.append("")
    L.append("This file is the INPUT to `tools/fuzz_summary.py`.  The summary")
    L.append("beside it is a PURE FUNCTION of this file, so it can be re-derived")
    L.append("and DIFFed in milliseconds -- no campaign is re-run.")
    L.append("")
    L.append("Log file      : %s" % log_name)
    L.append("Summary file  : %s" % summary_name)
    L.append("Campaign date : %s" % date_iso)
    L.append("")
    L.append("[FUZZ CAMPAIGN]")
    L.append("Command: %s" % fuzz_cmd)
    L.append("Strategies: %s" % ", ".join(strategies))
    L.append("Exit status: %d" % fuzz_rc)
    L.append("--- fuzz output begin ---")
    L.append(fuzz_output.rstrip("\n"))
    L.append("--- fuzz output end ---")
    L.append("")
    L.append("[ASAN / UBSAN CAMPAIGN]")
    L.append("Command: %s" % asan_cmd)
    L.append("Sanitizer compiler: %s" % asan_cc)
    L.append("Suites: %s" % ", ".join(suites))
    L.append("Exit status: %d" % asan_rc)
    L.append("--- check-asan output begin ---")
    L.append(asan_output.rstrip("\n"))
    L.append("--- check-asan output end ---")
    L.append("")
    return "\n".join(L)


def log_date(log_text):
    """The campaign's date, from the log's own header."""
    m = _LOG_HEADER_RE.search(log_text)
    if not m:
        raise LogError("the campaign log has no "
                       "`LATCH FUZZ / ASAN / UBSAN CAMPAIGN LOG - <date>` "
                       "header, so its date cannot be read.")
    return m.group(1)


def log_name(log_text):
    """The log's own declared file name."""
    m = _LOG_FILE_RE.search(log_text)
    if not m:
        raise LogError("the campaign log does not declare its own file name "
                       "(`Log file : ...`), so the summary cannot name its "
                       "input.")
    return m.group(1)


def log_suites(log_text):
    """The suite list the log carries."""
    m = _SUITES_RE.search(log_text)
    if not m:
        raise LogError("the campaign log carries no `Suites:` line, so the "
                       "summary cannot state which suites ran.")
    return [s.strip() for s in m.group(1).split(",") if s.strip()]


def log_fuzz_counts(log_text):
    """The campaign's own counts, from its own summary line."""
    m = _FUZZ_COUNTS_RE.search(log_text)
    if not m:
        raise LogError("the campaign log carries no "
                       "`[FUZZ] Completed N fuzzing runs: ...` line, so the "
                       "summary cannot state the campaign's result.")
    return {
        "iterations": int(m.group(1)),
        "crashes": int(m.group(2)),
        "accepts": int(m.group(3)),
        "rejects": int(m.group(4)),
        "timeouts": int(m.group(5)),
        "sanitizer_reports": int(m.group(6)),
        "must_reject_violations": int(m.group(7)),
    }


def log_strategies(log_text):
    m = _STRATEGIES_RE.search(log_text)
    if not m:
        raise LogError("the campaign log carries no `Strategies:` line, so "
                       "the summary cannot state the corpus's shape.")
    return [s.strip() for s in m.group(1).split(",") if s.strip()]


def log_fuzz_command(log_text):
    m = _FUZZ_CMD_RE.search(log_text)
    if not m:
        raise LogError("the campaign log carries no fuzz `Command:` line.")
    return m.group(1), int(m.group(2))


def log_asan_command(log_text):
    m = _ASAN_CMD_RE.search(log_text)
    if not m:
        raise LogError("the campaign log carries no check-asan `Command:` "
                       "line.")
    return m.group(1)


def log_sanitizer_compiler(log_text):
    m = _ASAN_CC_RE.search(log_text)
    if not m:
        raise LogError("the campaign log carries no `Sanitizer compiler:` "
                       "line.")
    return m.group(1)


# --------------------------------------------------------------------------
# THE SUMMARY -- A PURE FUNCTION OF THE LOG
# --------------------------------------------------------------------------

def summary_from_log(log_text):
    """Derive the summary from the campaign log.

    THIS IS A PURE FUNCTION.  The same log text always yields the same
    summary text, byte for byte, and the function reads NOTHING but its
    argument.  That is what makes the gate cheap: it re-derives and DIFFs,
    instead of re-running two campaigns.
    """
    date_iso = log_date(log_text)
    src_name = log_name(log_text)
    suites = log_suites(log_text)
    counts = log_fuzz_counts(log_text)
    strategies = log_strategies(log_text)
    fuzz_cmd, iterations = log_fuzz_command(log_text)
    asan_cmd = log_asan_command(log_text)
    asan_cc = log_sanitizer_compiler(log_text)

    if not suites:
        raise LogError("the campaign log's suite list is empty.")
    if iterations != counts["iterations"]:
        raise LogError("the campaign log's command says %d iterations but its "
                       "own summary line says %d; the log does not describe "
                       "one campaign."
                       % (iterations, counts["iterations"]))
    if counts["crashes"] or counts["timeouts"] or counts["sanitizer_reports"] \
            or counts["must_reject_violations"]:
        raise LogError("the campaign log records a FAILING campaign "
                       "(%d crash(es), %d timeout(s), %d stderr-reported "
                       "defect(s), %d must-reject violation(s)); a summary of "
                       "a failing campaign is not a summary of a pass."
                       % (counts["crashes"], counts["timeouts"],
                          counts["sanitizer_reports"],
                          counts["must_reject_violations"]))
    if FUZZ_PASS_MARKER not in log_text:
        raise LogError("the campaign log carries no `%s` marker, so the "
                       "campaign's own verdict is not in the log."
                       % FUZZ_PASS_MARKER)
    if ASAN_PASS_MARKER not in log_text:
        raise LogError("the campaign log carries no `%s` marker, so the "
                       "sanitizer campaign's own verdict is not in the log."
                       % ASAN_PASS_MARKER)
    if ASAN_PIPELINE_MARKER not in log_text:
        raise LogError("the campaign log carries no `%s` marker, so the "
                       "sanitized pipeline's AGREEMENT with the plain run is "
                       "not in the log." % ASAN_PIPELINE_MARKER)

    digest = hashlib.sha256(log_text.encode("utf-8")).hexdigest()
    n_suites = len(suites)

    L = []
    L.append("FUZZ / ASAN / UBSAN SUMMARY — %s" % date_iso)
    L.append("=" * 40)
    L.append("")
    L.append("**This file is GENERATED.** Its generator is")
    L.append("`tools/fuzz_summary.py`, and it is a PURE FUNCTION of the")
    L.append("campaign log beside it. Re-derive it and DIFF it, and a")
    L.append("hand-edit fails the build.")
    L.append("")
    L.append("Provenance")
    L.append("----------")
    L.append("Input         : %s" % src_name)
    L.append("Input SHA-256 : %s" % digest)
    L.append("Generator     : tools/fuzz_summary.py (summary_from_log)")
    L.append("")
    L.append("=== MANIFEST FUZZ (%d iterations) ===" % counts["iterations"])
    L.append("Command: %s" % fuzz_cmd)
    L.append("Strategies: %s" % ", ".join(strategies))
    L.append("Result: %d crashes, %d accepts, %d rejects, %d timeout(s), "
             "%d stderr-reported defect(s), %d must-reject violation(s)."
             % (counts["crashes"], counts["accepts"], counts["rejects"],
                counts["timeouts"], counts["sanitizer_reports"],
                counts["must_reject_violations"]))
    L.append("Controls: the base manifest was ACCEPTED, and the same manifest")
    L.append("under a WRONG sidecar was REFUSED.")
    L.append("Verdict: PASS — no mutant crashed the parser, none hung it, none")
    L.append("made it report a defect on stderr, and every mutant whose class")
    L.append("REQUIRES rejection WAS rejected.")
    L.append("")
    L.append("**THE ACCEPTS ARE NOT A DEFECT, AND THEY ARE NOT COUNTED AS "
             "ONE.**")
    L.append("A byte corruption can leave a manifest admissible, and the")
    L.append("harness says so itself: not every mutant is required to be")
    L.append("rejected. The claim this summary makes is the claim the tool")
    L.append("makes — %d must-reject violation(s), and the accepts and the"
             % counts["must_reject_violations"])
    L.append("rejects are reported SEPARATELY so that neither can hide the")
    L.append("other.")
    L.append("")
    L.append("=== ADDRESS SANITIZER & UNDEFINED BEHAVIOR SANITIZER ===")
    L.append("Command: %s" % asan_cmd)
    L.append("Sanitizer compiler: %s" % asan_cc)
    L.append("Suites executed (%d unit suites, derived from the qnx/Makefile"
             % n_suites)
    L.append("check-asan recipe):")
    for i, name in enumerate(suites, 1):
        L.append("  %2d. %s" % (i, name))
    L.append("All %d suites: 0 memory errors, 0 undefined behavior violations."
             % n_suites)
    L.append("The host-sim pipeline ran under the sanitizers AND agreed with")
    L.append("the plain run on every behaviour column.")
    L.append("")
    L.append("=== CLAIM VERIFICATION ===")
    L.append('"%d crashes" — VERIFIED (fuzz)' % counts["crashes"])
    L.append('"%d timeout(s)" — VERIFIED (fuzz)' % counts["timeouts"])
    L.append('"%d stderr-reported defect(s)" — VERIFIED (fuzz)'
             % counts["sanitizer_reports"])
    L.append('"%d must-reject violation(s)" — VERIFIED (fuzz)'
             % counts["must_reject_violations"])
    L.append('"0 memory / UB violations" — VERIFIED (check-asan, %d/%d suites)'
             % (n_suites, n_suites))
    L.append('"the sanitized pipeline agrees with the plain pipeline" — '
             "VERIFIED (check-asan)")
    L.append("")
    L.append("=== WHAT THIS DOES NOT PROVE ===")
    L.append("- It does NOT prove memory safety of the QNX target build: the")
    L.append("  sanitizer campaign builds and runs the HOST SIMULATION's")
    L.append("  sources, not the QNX image.")
    L.append("- It does NOT prove the manifest parser is free of every")
    L.append("  possible malformed input. %d mutants are a SAMPLE, not an"
             % counts["iterations"])
    L.append("  exhaustive enumeration.")
    L.append("- It does NOT say the %d accepted mutant(s) are acceptable in a"
             % counts["accepts"])
    L.append("  plant sense. They are only ADMISSIBLE to the PARSER.")
    L.append("- It certifies nothing. It is a measurement on one host, and the")
    L.append("  numbers above are that host's.")
    L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------
# THE CAPTURE
# --------------------------------------------------------------------------

def _run(cmd):
    """Run a command and capture everything it said."""
    proc = subprocess.run(cmd, cwd=REPO_ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True,
                          errors="replace")
    return proc.stdout, proc.returncode


def _archive_rel(path):
    return os.path.relpath(path, ARCHIVE_DIR).replace(os.sep, "/")


def capture(date_iso=None, iterations=None, dry_run=False):
    """Run both campaigns and archive the log and the summary."""
    if date_iso is None:
        date_iso = datetime.date.today().isoformat()
    compact = date_iso.replace("-", "")

    if iterations is None:
        iterations = fuzz_iterations_from_makefile()
    strategies = fuzz_strategies_from_source()
    suites = asan_suites_from_makefile()

    log_name = "%s%s%s" % (LOG_PREFIX, compact, LOG_SUFFIX)
    summary_name = "%s%s%s" % (SUMMARY_PREFIX, compact, SUMMARY_SUFFIX)

    print("[FUZZ SUMMARY] the fuzz campaign: %d iteration(s), %d strategy(ies)"
          % (iterations, len(strategies)))
    fuzz_out, fuzz_rc = _run(["make", "-C", "qnx", "fuzz"])
    print("[FUZZ SUMMARY] the fuzz campaign exited %d" % fuzz_rc)

    print("[FUZZ SUMMARY] the sanitizer campaign: %d suite(s)" % len(suites))
    asan_out, asan_rc = _run(["make", "-C", "qnx", "check-asan"])
    print("[FUZZ SUMMARY] the sanitizer campaign exited %d" % asan_rc)

    if fuzz_rc != 0:
        sys.stderr.write("[FUZZ SUMMARY] ERROR: the fuzz campaign failed "
                         "(exit %d); its own transcript says why.\n" % fuzz_rc)
        return 1
    if asan_rc != 0:
        sys.stderr.write("[FUZZ SUMMARY] ERROR: the sanitizer campaign failed "
                         "(exit %d); its own transcript says why.\n" % asan_rc)
        return 1

    m = re.search(r"^=== sanitizer compiler: (\S+) ===\s*$", asan_out, re.M)
    asan_cc = m.group(1) if m else "unknown"

    fuzz_cmd = "python3 ../tools/fuzz_manifest.py --iterations %d" % iterations
    asan_cmd = "make -C qnx check-asan"

    log_text = build_log_text(
        log_name=_archive_rel(os.path.join(DERIVED_DIR, log_name)),
        summary_name=_archive_rel(os.path.join(DERIVED_DIR, summary_name)),
        date_iso=date_iso,
        fuzz_cmd=fuzz_cmd,
        iterations=iterations,
        strategies=strategies,
        fuzz_output=fuzz_out,
        fuzz_rc=fuzz_rc,
        asan_cmd=asan_cmd,
        asan_cc=asan_cc,
        suites=suites,
        asan_output=asan_out,
        asan_rc=asan_rc)

    summary_text = summary_from_log(log_text)

    if dry_run:
        sys.stdout.write(log_text)
        sys.stdout.write("\n")
        sys.stdout.write("=" * 52 + "\n")
        sys.stdout.write(summary_text)
        return 0

    _supersede(log_name, summary_name)
    _write(os.path.join(DERIVED_DIR, log_name), log_text)
    _write(os.path.join(DERIVED_DIR, summary_name), summary_text)
    print("[FUZZ SUMMARY] archived %s and %s"
          % (_archive_rel(os.path.join(DERIVED_DIR, log_name)),
             _archive_rel(os.path.join(DERIVED_DIR, summary_name))))
    print("[FUZZ SUMMARY] now rebuild the archive: python3 "
          "tools/capture_evidence.py index && python3 "
          "tools/evidence_bundle.py build")
    return 0


def derive():
    """Re-derive the archived summary from the archived log, and DIFF it."""
    log_path, summary_path = _find_archive_pair()
    with io.open(log_path, encoding="utf-8") as f:
        log_text = f.read()
    derived_text = summary_from_log(log_text)
    with io.open(summary_path, encoding="utf-8") as f:
        archived = f.read()
    if derived_text != archived:
        sys.stderr.write("[FUZZ SUMMARY] ERROR: the archived summary is NOT "
                         "what the generator produces.\n")
        for i, (a, b) in enumerate(zip(archived.splitlines(),
                                       derived_text.splitlines())):
            if a != b:
                sys.stderr.write("  line %d\n    archived : %s\n"
                                 "    derived  : %s\n" % (i + 1, a, b))
                break
        else:
            sys.stderr.write("  (the two differ in length: %d vs %d lines)\n"
                             % (len(archived.splitlines()),
                                len(derived_text.splitlines())))
        return 1
    print("[FUZZ SUMMARY] the archived summary IS what the generator "
          "produces: %s" % _archive_rel(summary_path))
    return 0


def show():
    log_path, summary_path = _find_archive_pair()
    with io.open(summary_path, encoding="utf-8") as f:
        sys.stdout.write(f.read())
    return 0


def _find_archive_pair():
    logs = sorted(f for f in os.listdir(DERIVED_DIR)
                  if f.startswith(LOG_PREFIX) and f.endswith(LOG_SUFFIX))
    summaries = sorted(f for f in os.listdir(DERIVED_DIR)
                       if f.startswith(SUMMARY_PREFIX)
                       and f.endswith(SUMMARY_SUFFIX))
    if len(logs) != 1 or len(summaries) != 1:
        raise LogError("the archive must hold exactly ONE campaign log and "
                       "ONE summary; it holds %d log(s) and %d summary(ies)."
                       % (len(logs), len(summaries)))
    return (os.path.join(DERIVED_DIR, logs[0]),
            os.path.join(DERIVED_DIR, summaries[0]))


def _supersede(log_name, summary_name):
    """Remove the OLDER dated log and summary.

    The archive holds ONE campaign.  Two dated summaries would leave a
    reader choosing between them, and the older one is a superseded result
    -- which is exactly the defect this tool exists to remove.

    The DETACHED SIDECARS go too.  A sidecar whose artefact is gone is a
    lie waiting to be read: `sha256sum -c` on it either fails or names a
    file that is not there.  The bundle tool prunes those as well, but the
    capture must not leave one behind in the first place -- the archive
    should never hold a stale attestation between two captures.
    """
    for prefix, suffix, keep in ((LOG_PREFIX, LOG_SUFFIX, log_name),
                                 (SUMMARY_PREFIX, SUMMARY_SUFFIX,
                                  summary_name)):
        for name in sorted(os.listdir(DERIVED_DIR)):
            if (name.startswith(prefix) and name.endswith(suffix)
                    and name != keep):
                os.remove(os.path.join(DERIVED_DIR, name))
                print("[FUZZ SUMMARY] superseded %s" % name)
                # ... and the sidecar that attested to it.
                sidecar = os.path.join(DERIVED_DIR, name + ".sha256")
                if os.path.isfile(sidecar):
                    os.remove(sidecar)
                    print("[FUZZ SUMMARY] superseded %s.sha256" % name)


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, "w", encoding="utf-8") as f:
        f.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate the archived fuzz / ASan summary.")
    sub = parser.add_subparsers(dest="command")
    cap = sub.add_parser("capture", help="run both campaigns and archive them")
    cap.add_argument("--date", default=None,
                     help="the campaign date (YYYY-MM-DD); today by default")
    cap.add_argument("--iterations", type=int, default=None,
                     help="override the campaign size (the Makefile's own "
                          "count by default)")
    cap.add_argument("--dry-run", action="store_true",
                     help="print the log and the summary instead of writing "
                          "them")
    sub.add_parser("derive", help="re-derive the archived summary and DIFF it")
    sub.add_parser("show", help="print the archived summary")
    args = parser.parse_args(argv)

    try:
        if args.command == "capture":
            return capture(date_iso=args.date, iterations=args.iterations,
                           dry_run=args.dry_run)
        if args.command == "derive":
            return derive()
        if args.command == "show":
            return show()
    except LogError as exc:
        sys.stderr.write("[FUZZ SUMMARY] ERROR: %s\n" % exc)
        return 2
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
