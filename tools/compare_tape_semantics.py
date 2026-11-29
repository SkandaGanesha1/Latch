#!/usr/bin/env python3
"""Compare two evidence tapes on everything that is NOT a cycle count.

Two runs of the SAME pipeline produce two tapes.  The cycle columns
(`cycles_in`, `cycles_out`, `latency_cycles`) are wall-clock readings:
they differ from run to run BY CONSTRUCTION, and that is not a defect.
Every other column -- the tick, the sequence number, the proposal, the
applied angle, the mode, the fault bits -- is the system's BEHAVIOUR,
and two runs of the same code must agree on it exactly.

So this tool compares the two tapes on every column whose name does not
mention a cycle, and reports the first differences it finds.

WHY IT EXISTS
-------------

The sanitizer run of the host-sim pipeline is only worth something if it
exercised the SAME behaviour as the plain run.  "It exited zero" proves
that the sanitizers found nothing; it does NOT prove that the
instrumented binaries did the same work.  This comparison is what turns
"it did not crash" into "it did exactly what the plain build did".

THE COLUMN RULE IS DERIVED, NOT A LIST
---------------------------------------

A column is a wall-clock reading if and only if its NAME mentions a
cycle.  The tape's header is the format's own description of itself, so
a new column is classified by its name rather than by a list somebody
has to remember to update.

Usage:
    compare_tape_semantics.py <reference.csv> <candidate.csv> [--label TEXT]
"""

from __future__ import annotations

import argparse
import csv
import os
import sys

# How many differing rows to print before giving up.  A mismatch is a
# FAILURE either way; the printout is for the reader.
MAX_REPORTED = 10


def is_wall_clock(name: str) -> bool:
    """Is this column a wall-clock reading rather than behaviour?"""
    return "cycle" in name.lower()


def read_tape(path: str):
    with open(path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError("%s has no header row" % path)
        return list(reader.fieldnames), list(reader)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("reference")
    ap.add_argument("candidate")
    ap.add_argument("--label", default=None,
                    help="the text to print in the failure message")
    args = ap.parse_args()

    label = args.label or ("%s vs %s"
                            % (os.path.basename(args.reference),
                               os.path.basename(args.candidate)))

    for p in (args.reference, args.candidate):
        if not os.path.isfile(p):
            print("[TAPE-COMPARE] FAIL %s: %s does not exist" % (label, p),
                  file=sys.stderr)
            return 1

    ref_header, ref_rows = read_tape(args.reference)
    cand_header, cand_rows = read_tape(args.candidate)

    if ref_header != cand_header:
        print("[TAPE-COMPARE] FAIL %s: the two tapes have different "
              "columns.\n  reference: %s\n  candidate: %s"
              % (label, ",".join(ref_header), ",".join(cand_header)),
              file=sys.stderr)
        return 1

    if len(ref_rows) != len(cand_rows):
        print("[TAPE-COMPARE] FAIL %s: the two tapes have different row "
              "counts: %d (reference) vs %d (candidate).  A pipeline that "
              "died half way through produces a SHORT tape, so a row-count "
              "mismatch is a failure of the run, not a difference in "
              "behaviour." % (label, len(ref_rows), len(cand_rows)),
              file=sys.stderr)
        return 1

    compared = [c for c in ref_header if not is_wall_clock(c)]
    ignored = [c for c in ref_header if is_wall_clock(c)]

    differences = []
    for i, (r, c) in enumerate(zip(ref_rows, cand_rows)):
        for name in compared:
            if r.get(name) != c.get(name):
                differences.append((i, name, r.get(name), c.get(name)))
                if len(differences) >= MAX_REPORTED:
                    break
        if len(differences) >= MAX_REPORTED:
            break

    if differences:
        print("[TAPE-COMPARE] FAIL %s: the two tapes disagree on %d "
              "behaviour column(s).  The first differences:" % (label, len(differences)),
              file=sys.stderr)
        for i, name, rv, cv in differences:
            print("    row %d, column %r: reference %r, candidate %r"
                  % (i, name, rv, cv), file=sys.stderr)
        print("    (the wall-clock columns %s are excluded by "
              "construction: they are readings, not behaviour)"
              % ", ".join(ignored), file=sys.stderr)
        return 1

    print("[TAPE-COMPARE] PASS %s: %d row(s) agree on every behaviour "
          "column (%s); the wall-clock columns (%s) are excluded by "
          "construction." % (label, len(ref_rows), ", ".join(compared),
                             ", ".join(ignored)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
