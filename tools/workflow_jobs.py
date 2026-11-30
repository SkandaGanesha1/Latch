#!/usr/bin/env python3
"""A hand-rolled GitHub Actions workflow parser.

It answers ONE question: which jobs does each workflow declare, which
runner does each job ask for, what triggers the workflow, and what
commands does each job run.

WHY IT IS HAND-ROLLED
---------------------
PyYAML is not installed in the hosted CI image, and -- more to the point
-- the thing being read is a POLICY STATEMENT: which runner runs which
job, on what trigger, doing what.  A policy statement that only a
library can explain is a policy statement nobody audits.  The parser is
therefore small, explicit, and deliberately conservative: anything it
cannot read it reports as MISSING rather than guessing.

WHAT IT IS USED FOR
-------------------
Three readers, ONE parser:

  * `tools/consistency_check.py` -- the CI blind-spot gate, which has to
    know which runner reaches which check;
  * `tools/run_ci_locally.py` -- the local mirror of the pipeline, which
    has to know which jobs it CAN run and which it must skip;
  * the two-runner policy itself -- the gate that says the hosted
    runner and the self-hosted runner are never credited to each other.

Two parsers would be two opinions nobody cross-checked, and the second
one would be the one that is wrong when the workflows change.

THE GRAMMAR IT READS
--------------------
The subset of YAML a GitHub Actions workflow uses:

    on:                       # the trigger block (mapping or a list)
      push: { ... }
      schedule:
        - cron: "..."
    jobs:
      <job-id>:
        name: <text>
        runs-on: <label>            # a scalar, a flow list, or a block
        steps:
          - name: <text>
            run: |
              ...

A `#` starts a comment only when it is OUTSIDE a quoted string and is
preceded by whitespace: a workflow carries shell fragments, and cutting
a line at its `#` would change what the workflow says.
"""

from __future__ import annotations

import re

__all__ = ["parse_workflow_jobs", "workflow_code"]


def _yaml_uncomment(line: str) -> str:
    """A YAML line with its trailing comment removed.

    A `#` starts a comment only when it is outside a quoted string and
    is preceded by whitespace.  A `#` inside a quoted string is DATA: a
    workflow carries shell fragments, and cutting a line at its `#`
    would change what the workflow says.
    """
    out = []
    quote = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote is not None:
            out.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
        i += 1
    return "".join(out)


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _top_level_block(lines, key):
    """(inline value, body lines) for a top-level key, or (None, None)."""
    pattern = re.compile(r"^(?:%s|\"%s\")\s*:" % (re.escape(key), re.escape(key)))
    for i, line in enumerate(lines):
        m = pattern.match(line)
        if not m:
            continue
        value = line[m.end():].strip()
        body = []
        j = i + 1
        while j < len(lines):
            nxt = lines[j]
            if not nxt.strip():
                body.append(nxt)
                j += 1
                continue
            if not nxt[:1].isspace():
                break
            body.append(nxt)
            j += 1
        return value, body
    return None, None


def _keys_at(lines, indent):
    """The keys of the mapping block whose lines sit at `indent`."""
    out = []
    for line in lines:
        if not line.strip():
            continue
        if _indent_of(line) != indent:
            continue
        m = re.match(r"^([^\s:#][^:]*?)\s*:\s*(.*)$", line.strip())
        if m:
            out.append((m.group(1).strip(), m.group(2).strip()))
    return out


def _scalar_list(value: str):
    """A YAML flow sequence or scalar, as a list of strings."""
    value = value.strip()
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1]
        return [x.strip().strip("'\"") for x in inner.split(",") if x.strip()]
    if not value:
        return []
    return [value.strip("'\"")]


def parse_workflow_jobs(text: str):
    """The jobs a workflow declares.

    Returns a list of dicts:

      {"id":       the job's key in the `jobs:` mapping,
       "name":     the job's `name:` (its id if it has none),
       "runs_on":  the labels the job asks for,
       "triggers": the workflow-level trigger names,
       "text":     the job's own body}
    """
    lines = [_yaml_uncomment(l) for l in text.splitlines()]

    # --- the workflow-level `on:` block ---------------------------------
    triggers = []
    on_value, on_body = _top_level_block(lines, "on")
    if on_value:
        triggers = _scalar_list(on_value)
    elif on_body is not None:
        indents = [_indent_of(l) for l in on_body if l.strip()]
        if indents:
            for key, _ in _keys_at(on_body, min(indents)):
                triggers.append(key)

    # --- the `jobs:` block ----------------------------------------------
    jobs = []
    _, jobs_body = _top_level_block(lines, "jobs")
    if jobs_body is None:
        return jobs

    indents = [_indent_of(l) for l in jobs_body if l.strip()]
    if not indents:
        return jobs
    job_indent = min(indents)

    headers = []
    for idx, line in enumerate(jobs_body):
        if not line.strip():
            continue
        if _indent_of(line) != job_indent:
            continue
        m = re.match(r"^([^\s:#][^:]*?)\s*:\s*(.*)$", line.strip())
        if m:
            headers.append((idx, m.group(1).strip()))
    headers.append((len(jobs_body), None))

    for k in range(len(headers) - 1):
        start, job_id = headers[k]
        end = headers[k + 1][0]
        body = jobs_body[start + 1:end]
        own = [_indent_of(l) for l in body if l.strip()]
        own_indent = min(own) if own else None
        name = job_id
        runs_on = []
        if own_indent is not None:
            for key, value in _keys_at(body, own_indent):
                if key == "name":
                    name = value.strip("'\"") or job_id
                elif key == "runs-on":
                    runs_on = _scalar_list(value)
                    if not runs_on:
                        # a block sequence:
                        #   runs-on:
                        #     - self-hosted
                        #     - linux
                        for line in body:
                            if _indent_of(line) <= own_indent:
                                break
                            item = line.strip()
                            if item.startswith("- "):
                                runs_on.append(item[2:].strip().strip("'\""))
        jobs.append({"id": job_id, "name": name, "runs_on": runs_on,
                     "triggers": list(triggers),
                     "text": "\n".join(body)})
    return jobs


def workflow_code(text: str) -> str:
    """The workflow's CODE -- its text with the comments removed.

    The gate derives what a runner PROVIDES from the workflow's own
    commands, so a tool named only in a COMMENT must not count: a
    comment is a sentence about the workflow, not the workflow.
    """
    return "\n".join(_yaml_uncomment(l) for l in text.splitlines())
