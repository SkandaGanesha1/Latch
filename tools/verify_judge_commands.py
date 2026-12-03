#!/usr/bin/env python3
"""
verify_judge_commands.py -- prove that the judge-facing command blocks work.

WHY THIS EXISTS
---------------
`README.md`, `docs/DEVPOST_SUBMISSION.md` and `docs/DEMO_VIDEO_SCRIPT.md`
carry the command blocks and the path references a judge is expected to
read, copy and run.  On 2026-11-30 those documents prefixed every
repository path with `latch/` -- as if the repository root directory were
itself named `latch/` -- so **17** of the documented command invocations
across **3** documents failed with `No such file or directory` (exit 2) on
a clean clone.  (See `04_Current_Head_Loophole_Register.md` §N-14.)

A documentation gate that READS the text cannot see this: the text is
well-formed, the paths look plausible, and the failure appears only when
the command is EXECUTED.  So this gate RESOLVES the text instead.

THE FOUR RULES, AND WHY EACH IS PRECISE
---------------------------------------
  R1 -- **No documented path may be prefixed with the repository
         directory's own name.**  The repository root *is* the LATCH
         project, so `latch/qnx/latchd.c` names a directory that does not
         exist, and the GitHub repository is `Latch` while a local
         checkout is `latch`, so a prefix can never be right for both.
         The two exceptions are NOT paths and are excluded explicitly:
         the QNX custom **ability** names (`latch/actuator`,
         `latch/propose`, `latch/guestctl`) and the **device** paths
         (`/dev/latch/...`).

  R2 -- **Every `path:line` anchor must resolve to a real file.**  These
         are the "open this file and land on this line" references a
         judge uses to check a claim, so a dangling one is a claim that
         cannot be checked.

  R3 -- **Every `make -C <pkg> <target>` must name a real package and a
         real target.**  A document that names a target the Makefile does
         not declare is a command that fails.

  R4 -- **Every `python3 <script>` and `cd <dir>` must resolve.**

WHAT IT DELIBERATELY DOES NOT DO
--------------------------------
It does not RUN the commands.  Three of them boot QEMU, one is a
twenty-minute measurement, and one needs a physical target; a gate whose
runtime is an hour is a gate nobody runs, and a gate nobody runs is a
gate that proves nothing.  This gate is fast, deterministic and runs on
every commit -- and it is the check that would have caught the `latch/`
prefix.  The BEHAVIOURAL half of the same question is `make -C qnx
check`, `check-governor`, `check-asan` and the mutation battery, which
run the real code.

The commands themselves are listed by `--list`, and can be run for real
with `--run`.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DOCUMENTS = [
    "README.md",
    "docs/DEVPOST_SUBMISSION.md",
    "docs/DEMO_VIDEO_SCRIPT.md",
    "docs/HACKATHON_COMPLIANCE.md",
    "codelab/dead-mans-handle.md",
    "docs/architecture/tracelogger_integration_plan.md",
]

# --------------------------------------------------------------------------
# R1 -- the repository-directory prefix.
# --------------------------------------------------------------------------
# The names the project has been documented under.  The GitHub repository
# is `Latch`; the local checkout is `latch`.  Both are wrong as a PATH
# prefix, and both have been written down, so both are checked.
REPO_DIR_NAMES = {"latch", "Latch"}

# NOT paths: the QNX custom ability names.  A `latch/<ability>` token is
# a NAME that the policy and the code both use verbatim.
ABILITY_NAMES = {"actuator", "propose", "guestctl"}

# `latch/<something>` anywhere in the text.
PREFIX_TOKEN = re.compile(
    r"(?<![\w/@.-])"
    r"(?P<dir>[A-Za-z0-9_.-]+)"
    r"/"
    r"(?P<rest>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)"
)

# --------------------------------------------------------------------------
# R2 -- the `path:line` anchors.
# --------------------------------------------------------------------------
ANCHOR = re.compile(
    r"(?<![\w/.-])"
    r"(?P<path>[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)"
    r":(?P<start>\d+)(?:-(?P<end>\d+))?"
)

# --------------------------------------------------------------------------
# R3 / R4 -- the commands.
# --------------------------------------------------------------------------
MAKE_RE = re.compile(r"make\s+(?:-C\s+(?P<pkg>[\w./-]+)\s+)?(?P<target>[\w.*-]+)")
PY_RE = re.compile(r"python3\s+(?P<script>[.\w/-]+\.py)")
CD_RE = re.compile(r"(?:^|[\s|`(])cd\s+(?P<dir>[\w./-]+)")


def make_targets(makefile: Path) -> set[str]:
    """The target names a Makefile declares."""
    targets: set[str] = set()
    try:
        text = makefile.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return targets
    for line in text.splitlines():
        if line.startswith("\t") or not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.$()/%+-]+)\s*::?(?!=)", line)
        if match:
            targets.add(match.group(1).strip())
    return targets


def strip_markup(line: str) -> str:
    """Remove the Markdown decoration that surrounds a command in a table cell."""
    return line.replace("<br>", " ").replace("`", "")


def command_positions(text: str) -> list[tuple[int, str]]:
    """
    The lines that are actually COMMANDS, with their line numbers.

    A prose mention is not a command.  `make AI safe from within AI` is
    prose; `make check` in a fenced block is a command.  The difference
    is POSITIONAL, and it is decidable:

      * a line inside a fenced code block is a command;
      * a table cell whose whole content is one backticked token is a
        command;
      * a line that BEGINS with a command (after a list marker) is a
        command.

    A command mentioned mid-sentence -- "the output of `make check`" --
    is none of those, and is excluded.  Without this rule the gate
    reports English as if it were a command, and a gate that cries wolf
    is a gate that gets switched off.
    """
    positions: list[tuple[int, str]] = []
    in_fence = False
    fence_is_command = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith("```"):
            if not in_fence:
                # A `text` fence is a DIRECTORY TREE, not a shell session:
                # its lines are file names and comments, and a file name
                # that happens to read `make check` is not a command.
                language = stripped[3:].strip().lower()
                fence_is_command = language in ("", "bash", "sh", "shell", "console")
            in_fence = not in_fence
            continue
        if in_fence:
            if fence_is_command:
                positions.append((lineno, raw))
            continue
        if stripped.startswith("|"):
            # A table row: each cell may be a whole command.
            for cell in raw.split("|"):
                cell = cell.strip()
                if cell.startswith("`") and cell.endswith("`") and cell.count("`") == 2:
                    positions.append((lineno, cell.strip("`")))
            continue
        # A line-leading command.
        #
        # An ENVIRONMENT-VARIABLE PREFIX IS PART OF THE COMMAND:
        # `GUEST_IMAGE=/path/to/Image make ifs-qemu-governor` is the
        # command a judge pastes, and a gate that only recognised a line
        # beginning with `make ` would silently stop checking it.  That
        # is the same class of hole this gate exists to close -- the text
        # looks fine, the failure appears only when the command is run --
        # so the prefix is stripped for the purpose of the position test
        # and the variable assignment is left in place for the command
        # parsers.
        body = re.sub(r"^(?:[-*+]\s+|\d+[.)]\s+)", "", stripped)
        bare = re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+", "", body)
        if bare.startswith(("make ", "python3 ", "cd ", "./")):
            positions.append((lineno, body))
    return positions


def documented_commands(text: str) -> list[tuple[int, str, str]]:
    """Every command the document shows, with its line number and kind."""
    found: list[tuple[int, str, str]] = []
    for lineno, raw in command_positions(text):
        line = strip_markup(raw)
        for match in MAKE_RE.finditer(line):
            pkg = match.group("pkg") or "."
            found.append((lineno, f"make -C {pkg} {match.group('target')}", "make"))
        for match in PY_RE.finditer(line):
            found.append((lineno, f"python3 {match.group('script')}", "python"))
        for match in CD_RE.finditer(line):
            found.append((lineno, f"cd {match.group('dir')}", "cd"))
    return found


def resolve(path_text: str, base: Path) -> Path | None:
    """Resolve a documented path against a base directory."""
    if path_text.startswith(("http://", "https://")):
        return None
    candidate = Path(path_text)
    if candidate.is_absolute():
        return candidate if candidate.exists() else None
    resolved = (base / candidate).resolve()
    return resolved if resolved.exists() else None


def check_prefix_rule(rel: str, text: str, failures: list[str]) -> int:
    """R1.  Returns the number of tokens examined."""
    examined = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        for match in PREFIX_TOKEN.finditer(raw):
            examined += 1
            directory = match.group("dir")
            rest = match.group("rest")
            if directory not in REPO_DIR_NAMES:
                continue
            first = rest.split("/", 1)[0]
            if first in ABILITY_NAMES:
                # An ability NAME, not a path.
                continue
            failures.append(
                f"{rel}:{lineno}: documented path `{directory}/{rest}` is prefixed "
                f"with the repository directory's own name; the repository root "
                f"IS the project, so write `{rest}`"
            )
    return examined


def check_anchor_rule(rel: str, text: str, failures: list[str]) -> int:
    """R2.  Returns the number of anchors examined."""
    examined = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        for match in ANCHOR.finditer(raw):
            examined += 1
            path_text = match.group("path")
            if resolve(path_text, REPO_ROOT) is None:
                failures.append(
                    f"{rel}:{lineno}: anchor `{path_text}:{match.group('start')}` "
                    f"names a file that does not exist in the repository"
                )
    return examined


def check_command_rule(rel: str, text: str, failures: list[str],
                        commands: list[tuple[str, str]]) -> int:
    """
    R3 and R4.  Returns the number of commands examined.

    The commands are walked IN ORDER, because a document's current
    directory changes: a block that says `cd qnx` and then names
    `../tools/verify_governor_qemu.py` is correct, and the same text
    without the `cd` would not be.
    """
    examined = 0
    context = REPO_ROOT
    for lineno, cmd, kind in documented_commands(text):
        examined += 1
        commands.append((f"{rel}:{lineno}", cmd))
        if kind == "cd":
            target = cmd.split(None, 1)[1]
            resolved = resolve(target, context)
            if resolved is None or not resolved.is_dir():
                failures.append(
                    f"{rel}:{lineno}: `{cmd}` names a directory that does not "
                    f"exist in the repository"
                )
            else:
                context = resolved
            continue
        if kind == "make":
            match = MAKE_RE.search(cmd)
            assert match is not None
            pkg = match.group("pkg") or "."
            target = match.group("target")
            # `make -C qnx ...` names the repository's qnx package.  A
            # reader who is standing in `qnx/` would have to write
            # `make -C . ...`, so the package is resolved against BOTH the
            # current context and the repository root, and a package that
            # exists in NEITHER is the failure.
            candidates = []
            if pkg != ".":
                candidates.append((context / pkg).resolve())
                candidates.append((REPO_ROOT / pkg).resolve())
            else:
                candidates.append(context)
            pkg_dir = next((c for c in candidates if c.is_dir()), None)
            if pkg_dir is None:
                failures.append(
                    f"{rel}:{lineno}: `{cmd}` names a directory that does not "
                    f"exist ({candidates[0]})"
                )
                continue
            makefile = pkg_dir / "Makefile"
            if not makefile.is_file():
                failures.append(
                    f"{rel}:{lineno}: `{cmd}` names a package with no Makefile"
                )
                continue
            targets = make_targets(makefile)
            if target not in targets and "*" not in target:
                body = makefile.read_text(encoding="utf-8", errors="replace")
                if target not in body:
                    failures.append(
                        f"{rel}:{lineno}: `{cmd}` names a target that "
                        f"{makefile.name} does not declare"
                    )
        elif kind == "python":
            script = PY_RE.search(cmd)
            assert script is not None
            if resolve(script.group("script"), context) is None:
                failures.append(
                    f"{rel}:{lineno}: `{cmd}` names a script that does not "
                    f"exist in the repository"
                )
    return examined


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true",
                        help="print every documented command and exit")
    parser.add_argument("--run", action="store_true",
                        help="actually execute the documented commands")
    args = parser.parse_args()

    failures: list[str] = []
    commands: list[tuple[str, str]] = []
    n_prefix = n_anchor = n_command = 0

    for rel in DOCUMENTS:
        path = REPO_ROOT / rel
        if not path.is_file():
            failures.append(f"{rel}: the document does not exist")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        n_prefix += check_prefix_rule(rel, text, failures)
        n_anchor += check_anchor_rule(rel, text, failures)
        n_command += check_command_rule(rel, text, failures, commands)

    if args.list:
        for where, cmd in commands:
            print(f"{where}: {cmd}")
        return 0

    if args.run:
        print("[JUDGE COMMANDS] running the documented commands for real")
        for where, cmd in commands:
            proc = subprocess.run(cmd, shell=True, cwd=REPO_ROOT,
                                  capture_output=True, text=True, timeout=1800,
                                  env={**os.environ, "CCACHE_DISABLE": "1"})
            status = "OK" if proc.returncode == 0 else f"EXIT {proc.returncode}"
            print(f"[JUDGE COMMANDS] {status}: {where}: {cmd}")

    print(f"[JUDGE COMMANDS] {n_prefix} path token(s), {n_anchor} anchor(s), "
          f"{n_command} command(s), {len(failures)} failure(s)")
    for item in failures:
        print(f"[JUDGE COMMANDS FAIL] {item}")
    if failures:
        print("[JUDGE COMMANDS FAIL] a judge-facing document names something "
              "that is not in the repository")
        return 1
    print("[JUDGE COMMANDS PASS] every path, anchor and command a judge-facing "
          "document names resolves in the repository")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
