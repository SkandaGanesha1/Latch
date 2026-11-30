#!/usr/bin/env python3
"""Run every `run:` step of .github/workflows/*.yml locally, in order.

This reproduces the GitHub Actions job exactly (same shell, same commands,
same working directory) so that every step is verified BEFORE the change is
pushed -- instead of discovering the next failure one push at a time.

Usage:
    python3 tools/run_ci_locally.py [--only <substring>] [--keep-going]
                                     [--list]

THE SELF-HOSTED JOB IS SKIPPED, AND SAYS SO
===========================================
This repository has a SECOND runner: a self-hosted machine with the QNX
SDP, QEMU and the Linux guest kernel Image.  Its workflow cannot run on
this workstation -- there is no SDP licence here -- and a local mirror
that PRETENDED to run it would be a lie: it would report "all steps
passed" for a pipeline that never ran.

So the mirror SKIPS the self-hosted job, prints WHY it is skipped, names
the runner that would run it, and counts the skip separately.  A skip is
a THIRD outcome: not a pass, and not a failure.

The workflow parser is the SAME one the consistency gate uses
(`tools/workflow_jobs.py`): two parsers would be two opinions nobody
cross-checked, and the second one would be the wrong one the day the
workflows change.
"""
from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from workflow_jobs import parse_workflow_jobs  # noqa: E402

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

# GitHub Actions runs `run:` blocks with `bash -e {0}`.
BASH_ARGS = ["bash", "-e"]

# Why a self-hosted job cannot be mirrored locally.  It is a CONSTANT, not
# a string built at the call site, so the gate can assert that the reason
# is present and non-empty instead of trusting that somebody typed one.
SKIP_REASON = (
    "it runs on a SELF-HOSTED runner (the QNX SDP, QEMU and the Linux "
    "guest kernel Image), and this workstation is not that runner; the "
    "on-target verification happens there, on `workflow_dispatch` or on "
    "the nightly schedule"
)


def parse_steps(text: str):
    """Yield (name, script) for each `- name:` step that has a `run:` block."""
    lines = text.splitlines()
    steps = []
    i = 0
    while i < len(lines):
        m = re.match(r"^      - name:\s*(.+?)\s*$", lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        # Find the `run:` key of this step (indented deeper than the `- name:`).
        j = i + 1
        run_indent = None
        while j < len(lines):
            line = lines[j]
            if re.match(r"^      - name:", line):
                break
            rm = re.match(r"^(\s+)run:\s*(\|.*|>.*|)$", line)
            if rm:
                run_indent = len(rm.group(1))
                j += 1
                break
            j += 1
        if run_indent is None:
            i = j
            continue
        # A block scalar: collect the more-indented body.
        body = []
        body_indent = None
        while j < len(lines):
            line = lines[j]
            if line.strip() == "":
                body.append("")
                j += 1
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent <= run_indent:
                break
            if body_indent is None:
                body_indent = indent
            body.append(line[body_indent:] if len(line) >= body_indent else line.strip())
            j += 1
        steps.append((name, "\n".join(body).rstrip() + "\n"))
        i = j
    return steps


def discover_workflows():
    """Every workflow file in `.github/workflows/`, in name order."""
    if not WORKFLOWS_DIR.is_dir():
        return []
    names = sorted(p.name for p in WORKFLOWS_DIR.iterdir()
                   if p.suffix in (".yml", ".yaml"))
    out = []
    for name in names:
        path = WORKFLOWS_DIR / name
        text = path.read_text(encoding="utf-8")
        out.append({"name": name, "text": text,
                    "jobs": parse_workflow_jobs(text)})
    return out


def plan_jobs():
    """The jobs this mirror will run, and the ones it will SKIP.

    Each entry is a dict:

      {"workflow": the workflow file's name,
       "job":      the job's id,
       "name":     the job's display name,
       "runs_on":  the labels the job asks for,
       "skipped":  True for a self-hosted job,
       "reason":   why it was skipped (empty when it is not),
       "steps":    the (name, script) pairs it would run}
    """
    plan = []
    for wf in discover_workflows():
        for job in wf["jobs"]:
            skipped = "self-hosted" in job["runs_on"]
            plan.append({
                "workflow": wf["name"],
                "job": job["id"],
                "name": job["name"],
                "runs_on": list(job["runs_on"]),
                "skipped": skipped,
                "reason": SKIP_REASON if skipped else "",
                "steps": parse_steps(job["text"]),
            })
    return plan


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default=None, help="only run steps whose name contains this")
    ap.add_argument("--keep-going", action="store_true")
    ap.add_argument("--list", action="store_true",
                    help="list the jobs and whether they will run or be skipped")
    args = ap.parse_args()

    plan = plan_jobs()
    if not plan:
        print("[CI-LOCAL] no jobs parsed -- the workflow layout changed",
              file=sys.stderr)
        return 2

    if args.list:
        for entry in plan:
            state = "SKIP" if entry["skipped"] else "RUN"
            print("[CI-LOCAL] %-4s %s :: %s (%d step(s)) -- %s"
                  % (state, entry["workflow"], entry["name"],
                     len(entry["steps"]),
                     ", ".join(entry["runs_on"]) or "no runs-on label"))
            if entry["skipped"]:
                print("           %s" % entry["reason"])
        return 0

    failures = []
    skipped = []
    steps_run = 0
    for entry in plan:
        if entry["skipped"]:
            skipped.append(entry)
            print(f"\n{'=' * 78}\n[CI-LOCAL] SKIP: {entry['name']} "
                  f"({entry['workflow']}, runs-on: "
                  f"{', '.join(entry['runs_on'])})\n{'=' * 78}")
            print(f"[CI-LOCAL] {entry['reason']}")
            continue
        for index, (name, script) in enumerate(entry["steps"], start=1):
            if args.only and args.only.lower() not in name.lower():
                continue
            steps_run += 1
            print(f"\n{'=' * 78}\n[CI-LOCAL] {entry['name']} -- step "
                  f"{index}: {name}\n{'=' * 78}", flush=True)
            proc = subprocess.run(BASH_ARGS + ["-c", script], cwd=REPO_ROOT,
                                  capture_output=True, text=True)
            out = (proc.stdout or "") + (proc.stderr or "")
            if out.strip():
                print(out.rstrip())
            print(f"[CI-LOCAL] -> exit {proc.returncode}")
            if proc.returncode != 0:
                failures.append((name, proc.returncode))
                if not args.keep_going:
                    break

    print(f"\n{'=' * 78}\n[CI-LOCAL] SUMMARY: {steps_run} step(s) run, "
          f"{len(skipped)} job(s) SKIPPED, {len(failures)} failure(s)")
    for name, rc in failures:
        print(f"  FAILED (exit {rc}): {name}")
    for entry in skipped:
        print(f"  SKIPPED: {entry['name']} ({entry['workflow']}) -- "
              f"{entry['reason']}")
    print("=" * 78)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
