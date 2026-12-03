#!/usr/bin/env python3
"""
tools/guest_disk_provenance.py -- the guest asset disk's PROVENANCE.

WHAT THIS IS FOR
----------------
The guest's asset disk (`build/latch_guest_disk.img`) is an ext4 image
that carries the language model and the statically linked inference
program into the untrusted guest.  It is a BUILD OUTPUT, and it is built
from three inputs that live OUTSIDE this repository:

    * the language model            (a 138 MiB GGUF file),
    * the inference binary          (a cross-compiled AArch64 ELF),
    * the inference program's SOURCES (this repository's `guest/` tree).

The trap this tool closes
-------------------------
`qnx/Makefile`'s `check-guest-disk` used to test that the image FILE
EXISTED.  An existence check cannot tell a fresh disk from a stale one,
and a stale disk is a silent lie: the on-target run boots, the guest
mounts the disk, the inference program inside it is the one that was
built BEFORE the last source change, and every transcript the run
produces describes code that is no longer in the tree.

That is not hypothetical.  On 2026-12-03 the disk in `build/` embedded an
inference binary from 2026-11-26 while `guest/latch_infer.cpp` had been
changed on 2026-11-30 (commit `53694ab`, "track the ABSOLUTE angle, not
an accumulated delta") -- and the existence-only gate was green.

THE RULE
--------
A generated artefact that cannot be re-run must carry its own inputs
(the same rule the evidence archive follows).  So the disk carries a
PROVENANCE STAMP inside the image, at `/latch_provenance.txt`, and the
gate compares that stamp against the CURRENT state of the three inputs.

The stamp is INSIDE the image on purpose.  A sidecar file can be
separated from the artefact it describes -- copied, forgotten, edited --
and then it proves nothing about the bytes the guest actually mounts.  A
stamp inside the read-only asset disk travels with the artefact.

WHAT THE STAMP RECORDS
----------------------
    format                 the stamp's own version tag
    model_sha256           the language model the disk was built from
    model_size             ... and its size
    infer_sha256           the inference binary the disk was built from
    infer_size             ... and its size
    infer_source_sha256    a digest over the inference program's SOURCES
    infer_source_files     the source files that digest covers

`infer_source_sha256` is the one that catches the trap above.  A source
edit that has NOT been rebuilt leaves the binary's own digest unchanged,
so a digest of the binary alone cannot see it; a digest of the SOURCES
can.  The source set is DERIVED, not written down: it is the
`latch_infer` rule's own prerequisites in `guest/Makefile`, closed over
the quoted `#include`s that resolve inside this repository.  A hand-
written list would be a second source of truth that rots the first time
the build recipe changes.

USAGE
-----
    guest_disk_provenance.py stamp --model M --infer I --out FILE
    guest_disk_provenance.py check --image IMG --model M --infer I
    guest_disk_provenance.py show  --image IMG

`check` exits non-zero, with a named reason, when the disk is stale.
"""

import argparse
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# The stamp's file name INSIDE the image, and the stamp's format tag.
STAMP_BASENAME = "latch_provenance.txt"
STAMP_FORMAT = "latch-guest-disk-provenance-v1"

# The stamp's keys, in the order they are written.  `parse_stamp()` is
# STRICT: a missing key, an unknown key, a short digest or a wrong
# format tag is a refusal, never a best-effort read.  A provenance
# record that tolerates drift is a provenance record that proves nothing.
STAMP_KEYS = (
    "format",
    "model_sha256",
    "model_size",
    "infer_sha256",
    "infer_size",
    "infer_source_sha256",
    "infer_source_files",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ProvenanceError(Exception):
    """A provenance record that cannot be established, or is not valid."""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read(path):
    with io.open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


# ---------------------------------------------------------------------------
# THE SOURCE SET -- derived from the build recipe, closed over the includes.
# ---------------------------------------------------------------------------

def _makefile_rule_prerequisites(text, target):
    """The prerequisite list of `target` in a Makefile, as written.

    A rule head may be continued onto the next line with a trailing
    backslash, so the lines are joined before the prerequisites are
    split.
    """
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^([A-Za-z0-9_.$(){}/%\- ]+?)\s*:(?!=)(.*)$", line)
        if not m or m.group(1).strip() != target:
            continue
        prereq = m.group(2)
        j = i
        while prereq.rstrip().endswith("\\") and j + 1 < len(lines):
            j += 1
            prereq = prereq.rstrip()[:-1] + " " + lines[j]
        return prereq.split()
    return []


def _quoted_includes(text):
    """The `#include "..."` headers a C/C++ source names."""
    return re.findall(r'(?m)^\s*#\s*include\s+"([^"]+)"', text)


def infer_source_files(repo_root=None):
    """The repository files the inference binary is built from.

    DERIVED, in two steps:

      1. the `latch_infer` rule's own prerequisites in `guest/Makefile`
         that exist in `guest/` -- a prerequisite that expands a
         variable (the llama.cpp build) is EXTERNAL and is not ours;
      2. the transitive closure of the quoted `#include`s that resolve
         inside this repository -- which is how `shared/latch_wire.h`
         gets in, and it matters: the wire format is shared with the
         trusted supervisor, so a change to it changes the guest.

    A failure to derive the set is a REFUSAL, not an empty set: an empty
    set would digest to the same value for every tree, and a gate that
    compares against a constant proves nothing.
    """
    root = os.path.abspath(repo_root or REPO_ROOT)
    guest_mk = os.path.join(root, "guest", "Makefile")
    if not os.path.isfile(guest_mk):
        raise ProvenanceError("guest/Makefile is missing, so the inference "
                              "binary's source set cannot be derived")
    prereqs = _makefile_rule_prerequisites(_read(guest_mk), "latch_infer")
    seeds = []
    for p in prereqs:
        if "$" in p:
            continue                      # a variable: an external build
        cand = os.path.join(root, "guest", p)
        if os.path.isfile(cand):
            seeds.append(cand)
    if not seeds:
        raise ProvenanceError("the `latch_infer` rule in guest/Makefile names "
                              "no source file that exists, so the inference "
                              "binary's source set cannot be derived")

    seen = set()
    queue = list(seeds)
    while queue:
        path = queue.pop()
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        if not path.endswith((".c", ".cc", ".cpp", ".h", ".hpp")):
            continue
        try:
            text = _read(path)
        except (IOError, OSError):
            continue
        base = os.path.dirname(path)
        for inc in _quoted_includes(text):
            for cand in (os.path.join(base, inc),
                         os.path.join(root, inc),
                         os.path.join(root, "guest", inc)):
                if os.path.isfile(cand) and os.path.realpath(cand) not in seen:
                    queue.append(cand)
                    break
    files = []
    for real in seen:
        rel = os.path.relpath(real, root)
        files.append(rel.replace(os.sep, "/"))
    return sorted(files)


def infer_source_digest(repo_root=None, files=None):
    """A digest over the inference program's sources.

    The digest covers each file's NAME as well as its content, so a file
    that is RENAMED changes the digest even when the bytes do not.
    """
    root = os.path.abspath(repo_root or REPO_ROOT)
    if files is None:
        files = infer_source_files(root)
    h = hashlib.sha256()
    for rel in sorted(files):
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            raise ProvenanceError("the inference source %s is missing" % rel)
        h.update(rel.encode("utf-8") + b"\0")
        h.update(sha256_file(path).encode("ascii") + b"\n")
    return h.hexdigest()


# ---------------------------------------------------------------------------
# THE STAMP
# ---------------------------------------------------------------------------

def compute_stamp(model_path, infer_path, repo_root=None):
    """The provenance record for a disk built from these inputs."""
    root = os.path.abspath(repo_root or REPO_ROOT)
    for path, what in ((model_path, "language model"),
                       (infer_path, "inference binary")):
        if not os.path.isfile(path):
            raise ProvenanceError("the %s '%s' does not exist" % (what, path))
    files = infer_source_files(root)
    return {
        "format": STAMP_FORMAT,
        "model_sha256": sha256_file(model_path),
        "model_size": str(os.path.getsize(model_path)),
        "infer_sha256": sha256_file(infer_path),
        "infer_size": str(os.path.getsize(infer_path)),
        "infer_source_sha256": infer_source_digest(root, files),
        "infer_source_files": ",".join(files),
    }


def format_stamp(stamp):
    """The stamp as the text that is installed inside the image."""
    missing = [k for k in STAMP_KEYS if k not in stamp]
    if missing:
        raise ProvenanceError("the stamp is missing %s" % ", ".join(missing))
    return "".join("%s=%s\n" % (k, stamp[k]) for k in STAMP_KEYS)


def parse_stamp(text):
    """Parse a stamp, STRICTLY.

    Every key must be present exactly once, no key may be unknown, the
    digests must be 64 hex characters, the sizes must be integers and
    the format tag must be the one this tool writes.  Anything else is a
    refusal: a stamp that is read "best effort" is a stamp that can be
    made to say whatever the reader wants.
    """
    values = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ProvenanceError("the stamp has a line that is not "
                                  "key=value: %r" % raw)
        key, _, value = line.partition("=")
        key = key.strip()
        if key in values:
            raise ProvenanceError("the stamp names `%s` twice" % key)
        values[key] = value.strip()
    unknown = sorted(set(values) - set(STAMP_KEYS))
    if unknown:
        raise ProvenanceError("the stamp carries unknown key(s): %s"
                              % ", ".join(unknown))
    missing = [k for k in STAMP_KEYS if k not in values]
    if missing:
        raise ProvenanceError("the stamp is missing %s" % ", ".join(missing))
    if values["format"] != STAMP_FORMAT:
        raise ProvenanceError("the stamp's format tag is '%s', not '%s'"
                              % (values["format"], STAMP_FORMAT))
    for key in ("model_sha256", "infer_sha256", "infer_source_sha256"):
        if not _HEX64.match(values[key]):
            raise ProvenanceError("the stamp's `%s` is not a SHA-256 digest"
                                  % key)
    for key in ("model_size", "infer_size"):
        if not values[key].isdigit():
            raise ProvenanceError("the stamp's `%s` is not a byte count" % key)
    if not values["infer_source_files"]:
        raise ProvenanceError("the stamp names no inference source file")
    return values


def compare_stamp(stamp, model_path, infer_path, repo_root=None):
    """Compare a stamp against the CURRENT inputs.

    Returns the list of problems; an EMPTY list means the disk is
    current.  Every problem names WHAT is stale, because "the disk is
    stale" is not an answer an operator can act on.
    """
    root = os.path.abspath(repo_root or REPO_ROOT)
    problems = []

    for path, what in ((model_path, "language model"),
                       (infer_path, "inference binary")):
        if not os.path.isfile(path):
            problems.append("the current %s '%s' does not exist, so the "
                            "disk's provenance cannot be checked" % (what, path))

    if os.path.isfile(model_path):
        now_sha = sha256_file(model_path)
        now_size = os.path.getsize(model_path)
        if stamp["model_sha256"] != now_sha:
            problems.append(
                "the disk was built from a DIFFERENT language model "
                "(the disk carries sha256 %s, the current model is %s)"
                % (stamp["model_sha256"], now_sha))
        elif int(stamp["model_size"]) != now_size:
            problems.append(
                "the disk's language model digest matches but its SIZE does "
                "not (%s bytes on the disk, %s bytes now)"
                % (stamp["model_size"], now_size))

    if os.path.isfile(infer_path):
        now_sha = sha256_file(infer_path)
        now_size = os.path.getsize(infer_path)
        if stamp["infer_sha256"] != now_sha:
            problems.append(
                "the disk embeds a DIFFERENT inference binary (the disk "
                "carries sha256 %s, the current binary is %s) -- rebuild the "
                "disk with `make -C qnx guest-disk-image`"
                % (stamp["infer_sha256"], now_sha))
        elif int(stamp["infer_size"]) != now_size:
            problems.append(
                "the disk's inference binary digest matches but its SIZE "
                "does not (%s bytes on the disk, %s bytes now)"
                % (stamp["infer_size"], now_size))

    # The SOURCE digest is the one that sees an edit that has not been
    # rebuilt: the binary's own bytes are unchanged, so only the sources
    # can tell that the disk is behind the tree.
    try:
        files = infer_source_files(root)
        now_source = infer_source_digest(root, files)
    except ProvenanceError as exc:
        problems.append("the inference program's source set cannot be "
                        "derived: %s" % exc)
    else:
        if stamp["infer_source_sha256"] != now_source:
            problems.append(
                "the inference program's SOURCES have changed since the disk "
                "was built (the disk was built from sha256 %s over %s, the "
                "current tree is %s over %s) -- rebuild the inference binary "
                "with `make -C guest infer` and the disk with "
                "`make -C qnx guest-disk-image`"
                % (stamp["infer_source_sha256"],
                   stamp["infer_source_files"], now_source, ",".join(files)))
        elif stamp["infer_source_files"] != ",".join(files):
            problems.append(
                "the disk was built from a DIFFERENT SET of inference source "
                "files (%s on the disk, %s now)"
                % (stamp["infer_source_files"], ",".join(files)))
    return problems


# ---------------------------------------------------------------------------
# READING THE STAMP BACK OUT OF THE IMAGE
# ---------------------------------------------------------------------------

def read_stamp_from_image(image, repo_root=None):
    """Read `/latch_provenance.txt` out of an ext4 image.

    `debugfs` (e2fsprogs) reads the filesystem with no mount and no
    root, which is how this tool works in a container and on a machine
    that is not the one that built the image.  A missing `debugfs` is a
    REFUSAL: the alternative -- treating an unreadable provenance as a
    match -- is exactly the existence-only gate this tool replaces.
    """
    if not os.path.isfile(image):
        raise ProvenanceError("the disk image '%s' does not exist" % image)
    debugfs = shutil.which("debugfs")
    if debugfs is None:
        raise ProvenanceError("e2fsprogs' `debugfs` is required to read the "
                              "provenance stamp out of the disk image, and "
                              "it is not installed")
    with tempfile.TemporaryDirectory(prefix="latch-provenance-") as td:
        out = os.path.join(td, STAMP_BASENAME)
        proc = subprocess.run(
            [debugfs, "-R", "dump /%s %s" % (STAMP_BASENAME, out), image],
            capture_output=True, timeout=300)
        if not os.path.isfile(out):
            raise ProvenanceError(
                "the disk image does not carry a provenance stamp at /%s "
                "(debugfs said: %s)"
                % (STAMP_BASENAME,
                   (proc.stdout + proc.stderr).decode("utf-8", "replace")
                   .strip()[:400] or "nothing"))
        return _read(out)


# ---------------------------------------------------------------------------
# THE COMMAND LINE
# ---------------------------------------------------------------------------

def _cmd_stamp(args):
    stamp = compute_stamp(args.model, args.infer)
    text = format_stamp(stamp)
    with io.open(args.out, "w", encoding="utf-8") as f:
        f.write(text)
    for key in STAMP_KEYS:
        print("[guest-disk-provenance] %-22s %s" % (key + ":", stamp[key]))
    return 0


def _cmd_check(args):
    try:
        text = read_stamp_from_image(args.image)
        stamp = parse_stamp(text)
        problems = compare_stamp(stamp, args.model, args.infer)
    except ProvenanceError as exc:
        print("[guest-disk-provenance] STALE: %s" % exc, file=sys.stderr)
        return 1
    if problems:
        print("[guest-disk-provenance] STALE: the disk image '%s' does not "
              "match the tree it is supposed to be built from:" % args.image,
              file=sys.stderr)
        for p in problems:
            print("[guest-disk-provenance]   - %s" % p, file=sys.stderr)
        return 1
    print("[guest-disk-provenance] OK: '%s' was built from the current "
          "language model and the current inference binary (sources: %s)"
          % (args.image, stamp["infer_source_files"]))
    return 0


def _cmd_show(args):
    try:
        text = read_stamp_from_image(args.image)
    except ProvenanceError as exc:
        print("[guest-disk-provenance] ERROR: %s" % exc, file=sys.stderr)
        return 1
    sys.stdout.write(text)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command")

    p = sub.add_parser("stamp", help="write the provenance stamp for a disk")
    p.add_argument("--model", required=True)
    p.add_argument("--infer", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=_cmd_stamp)

    p = sub.add_parser("check", help="refuse a disk that is behind the tree")
    p.add_argument("--image", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--infer", required=True)
    p.set_defaults(func=_cmd_check)

    p = sub.add_parser("show", help="print the stamp carried by a disk")
    p.add_argument("--image", required=True)
    p.set_defaults(func=_cmd_show)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    try:
        return args.func(args)
    except ProvenanceError as exc:
        print("[guest-disk-provenance] ERROR: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
