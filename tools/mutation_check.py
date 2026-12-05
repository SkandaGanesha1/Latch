#!/usr/bin/env python3
"""MUTATION BATTERY for the LATCH consistency gates.

WHAT THIS IS FOR
================
A gate that cannot fail is a gate that proves nothing.  This tool mutates
each property `tools/consistency_check.py` checks and requires the checker
to FAIL every time.  The mutations are written against the REAL defects the
gates were written from -- three measured transport defects, the SIGSEGV that
took PID 1's init group down, the mailbox ring overrun, and the W5
control-loop properties -- so a green gate here means the gate has teeth.

WHY IT RUNS AGAINST A COPY
===========================
The archive under `docs/evidence/` is NEVER hand-edited, and two of the
mutations target that archive itself.  So the whole repository is copied to
a scratch directory and every mutation happens there.  `consistency_check.py`
derives its repository root from its own `__file__`, so the copy is checked
in its own right.  The real tree is only ever READ, and the tool verifies
that at the end by comparing digests.

WHY IT IS IN THE TREE AND NOT IN /tmp
=====================================
An earlier version of this battery lived in a scratch directory and was
never run again after the transport changed from a PTY pair to the polled
verdict file.  When it was finally run, NINE of its twelve mutations were
SKIPPED because their anchors no longer existed -- and the battery still
printed a "PASSED" line for the three that were left.  A test that stops
testing is worse than no test, because it is still green.  So the battery
lives beside the code it tests, and its own anchors are checked for
uniqueness before every mutation.

USAGE
=====
    python3 tools/mutation_check.py            # every mutation
    python3 tools/mutation_check.py --list     # list the mutations, run none
    python3 tools/mutation_check.py --only W5  # run the mutations whose
                                                # label contains "W5"

Exit status: 0 if the baseline is green and every mutation was caught.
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

# The directories that hold build output, not source.  They are excluded
# from the scratch copy: the checker's behaviour does not depend on them,
# and a 2 GB copy per run is a cost nobody should pay for a test.
EXCLUDE_DIRS = {".git", "build", "__pycache__", ".pytest_cache", ".mypy_cache"}


# One file the checker reads out of the build tree.  It is copied when it
# exists, so the scratch tree checks the SAME set of properties as the real
# one; when it is missing, the checker reports one property as unchecked and
# the mutation results are unaffected.
OPTIONAL_BUILD_FILES = [
    os.path.join("qnx", "build", "governor-linux-guest-infer.initrd"),
]


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ---------------------------------------------------------------------------
# Each mutation is (label, relative-path, [(old, new), ...]).
#
# `old` must occur EXACTLY ONCE in the file, or the mutation is SKIPPED and
# counted as a problem.  A silently skipped mutation is a hole in the proof,
# so a skip is a FAILURE of this tool, not a warning.
#
# An edit may carry a third element: the expected occurrence count (the
# default is 1).
#
# The count may also be the string "all", which means "the anchor occurs an
# unpredictable number of times -- replace EVERY occurrence".  The anchor
# must still EXIST (a mutation whose anchor is gone is still stale), but
# its count is not pinned.  This is what a mutation that REMOVES A SUBJECT
# FROM A DOCUMENT needs: a document that names a module in a heading, in
# the running text and beside every file name mentions it an unpredictable
# number of times, and pinning the count would turn every harmless rewording
# of the document into a stale mutation.  The count exists to catch a
# mutation whose anchor has been eaten by an unrelated edit; "all" keeps
# that protection (the anchor has to be there) without freezing the prose.
#
# AN ANCHOR MAY BE A CALLABLE.  It is handed the file's text and returns the
# literal string to replace, or None if the anchor is stale.  This is what a
# mutation whose text DEPENDS on a measured value needs: the plan row's U-4
# sample count is the ARCHIVE's own number, and it changes every time the
# 35-minute measurement is re-run, so a literal anchor would be stale the
# next time it is -- and a stale anchor is a hole in the proof, exactly the
# decay this battery exists to prevent.
# ---------------------------------------------------------------------------


def _resolve_edit(edit, text):
    """Return (old, new) for one edit, or None if the anchor is stale.

    A callable anchor is resolved against the file's CURRENT text; a
    callable `new` is resolved against the same text, so a mutation that
    derives its replacement from what it replaces sees the ORIGINAL value.
    """
    old, new = edit[0], edit[1]
    if callable(old):
        old = old(text)
        if old is None:
            return None
    if callable(new):
        new = new(text)
        if new is None:
            return None
    return old, new


def _rel_name(rel):
    """The repository-relative path a mutation targets.

    A mutation may name its target by a CALLABLE instead of by a literal
    string, and the callable is resolved against the REAL tree when the
    battery starts.

    WHY.  The evidence archive stamps some of its artefacts with the date
    of the capture -- `fuzz-campaign-20261202.log` -- so a literal path
    would go STALE the moment the capture is refreshed.  A stale mutation
    is a hole in the proof: the battery prints "SKIP", the run fails, and
    the person who refreshes the capture is left with a broken battery and
    no obvious cause.  So the path is RESOLVED, not typed in, and the
    mutation survives a re-capture.

    The resolution is against the REAL tree, not the scratch copy, because
    the real tree is the one whose file names are authoritative.
    """
    if callable(rel):
        resolved = rel()
        if resolved is None:
            raise RuntimeError(
                "a mutation names its target by a callable, and the callable "
                "did not resolve -- the mutation is STALE, and a stale "
                "mutation is a hole in the proof")
        return resolved
    return rel


def _one_archived(pattern, what):
    """The single archived file matching `pattern`, or None.

    The archive holds ONE campaign, so the file is FOUND rather than
    typed in -- the same reason the path is a callable.
    """
    import fnmatch
    d = os.path.join(REPO_ROOT, "docs", "evidence", "derived")
    if not os.path.isdir(d):
        return None
    hits = sorted(n for n in os.listdir(d) if fnmatch.fnmatch(n, pattern))
    if len(hits) != 1:
        return None
    return "docs/evidence/derived/%s" % hits[0]


def _archived_fuzz_log():
    """The archived fuzz campaign LOG, found rather than typed in."""
    return _one_archived("fuzz-campaign-*.log", "campaign log")


def _archived_fuzz_summary():
    """The archived fuzz SUMMARY, found rather than typed in."""
    return _one_archived("fuzz-summary-*.txt", "summary")


def _archived_mutation_log():
    """The archived mutation-battery LOG, found rather than typed in."""
    return _one_archived("mutation-campaign-*.log", "campaign log")


def _archived_mutation_summary():
    """The archived mutation-battery SUMMARY, found rather than typed in."""
    return _one_archived("mutation-summary-*.txt", "summary")


def _shipped_transport_key():
    """The transport the shipped on-target configuration actually uses.

    DERIVED the same way the gate derives it: the vdev's type, and the
    host-side program its `hostdev` option spawns.  The battery reads the
    REAL tree's configuration, because the register's row is located by its
    KEY and the key is a fact about the configuration, not about the
    register.
    """
    import re
    path = os.path.join(REPO_ROOT, "qnx", "latch_qemu_virt.qvmconf")
    with io.open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()

    blocks = []
    cur_type = None
    cur_opts = []
    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            if cur_type is not None:
                blocks.append((cur_type, cur_opts))
            cur_type = None
            cur_opts = []
            m = re.match(r"vdev\s+(\S+)\s*$", raw.strip())
            if m:
                cur_type = m.group(1)
            continue
        if cur_type is not None:
            cur_opts.append(raw.strip())
    if cur_type is not None:
        blocks.append((cur_type, cur_opts))

    for vdev_type, opts in blocks:
        for opt in opts:
            if not opt.startswith("hostdev"):
                continue
            m = re.search(r"/proc/boot/([A-Za-z0-9_.\-]+)", opt)
            if m:
                return "%s:%s" % (vdev_type, m.group(1))
    return None


def _transport_row(text):
    """The register's row for the SHIPPED transport, as one line.

    The register's rows are long prose lines whose reason is rewritten
    whenever the measurement is redone, so a literal anchor would be
    brittle.  The row is found by its transport KEY instead -- the same key
    the gate derives from the shipped configuration.
    """
    key = _shipped_transport_key()
    if key is None:
        return None
    for line in text.splitlines(keepends=True):
        if line.startswith(key + "\t"):
            return line
    return None


def _transport_row_field(index, value):
    """The shipped transport's register row with one field replaced.

    The row is four TAB-separated fields (transport, gap_us, class,
    reason), and the gate checks EVERY one of them, so the mutations take
    them apart one at a time.
    """
    def _fn(text):
        row = _transport_row(text)
        if row is None:
            return None
        fields = row.rstrip("\n").split("\t")
        if len(fields) != 4:
            return None
        fields[index] = value
        return "\t".join(fields) + "\n"
    return _fn


def _transport_row_duplicated(text):
    """The shipped transport's register row, declared TWICE."""
    row = _transport_row(text)
    if row is None:
        return None
    return row + row


def _asan_first_suite_block(text):
    """The `check-asan` recipe's FIRST unit-suite block (compile + run).

    **WHY THIS IS DERIVED AND NOT A LITERAL.**  The sanitizer chain's
    suite list is DESIGNED TO GROW -- every new module joins it -- and a
    mutation that spells a suite out in a literal goes STALE the moment
    the first suite changes.  A stale mutation is a hole in the proof:
    the battery SKIPs it, the run fails, and the person who added the
    suite is left with a broken battery and no obvious cause.  So the
    suite is FOUND by the recipe's OWN order, and the mutation removes
    whatever the recipe builds FIRST.

    The block is the compile line AND the run line, because a suite that
    is compiled but never run is not a suite the recipe runs -- and the
    gate's derivation reads the `-o` target, so dropping only the run
    line would leave the suite in the derived list.
    """
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if "$$ASAN_CC $$ASAN_FLAGS" not in line:
            continue
        m = re.search(r"-o\s+\$\(BUILD_DIR\)/asan/(\w+_test)\b", line)
        if not m:
            continue
        output = m.group(1)
        block = line
        if i + 1 < len(lines) and ("$(BUILD_DIR)/asan/" + output) in lines[i+1]:
            block += lines[i + 1]
        return block
    return None


def _asan_line_for_output(output):
    """The `check-asan` compile line that BUILDS `output`, as it stands.

    **WHY THIS IS DERIVED AND NOT A LITERAL.**  The sanitizer chain's
    compile lines name every source of the binary they build, and that
    list **grows** -- `latch_slog.c` joined the supervisor's line in the
    A07 work, which silently invalidated two CI-EXPANSION-B mutations
    whose anchors were literal strings spelling out the OLD list.  They
    went **STALE**, the battery **SKIP**ped them, and a SKIP is a
    failure of the battery: two properties that used to be proved
    stopped being proved, and nothing in the tree noticed except the
    battery itself.

    A literal anchor on a list that is *designed* to grow is an anchor
    that will go stale again.  So the anchor is FOUND by the property
    the mutation is actually about -- *the line that builds THIS
    binary* -- and the mutation removes a source from it.

    The finder selects on the **`-o` target**, not on a source name,
    because a source can be compiled by MORE THAN ONE line: `latch_slog.c`
    is compiled both into the supervisor and into its own unit test, and
    a mutation about the supervisor's chain must not land on the unit
    test's line.  The `-o` argument is matched as a WHOLE token, so
    `latchd` cannot match `latchd_test`.
    """
    def _fn(text):
        needle = "-o $(BUILD_DIR)/asan/" + output
        for line in text.splitlines(keepends=True):
            if "$$ASAN_CC $$ASAN_FLAGS" not in line:
                continue
            idx = line.find(needle)
            if idx < 0:
                continue
            # the `-o` argument must be the WHOLE token
            tail = line[idx + len(needle):]
            if tail and not tail[0].isspace():
                continue
            return line
        return None
    return _fn


def _asan_line_without(output, victim):
    """The `check-asan` compile line for `output`, with `victim` removed.

    This is the MUTATION half of `_asan_line_for_output()`: it removes
    the victim from that binary's own compile line, so the gate under
    test sees a binary that is no longer built from that source.

    The removal is done on the **token**, not on a substring, because a
    substring removal could take `latchd.c` out of a longer name.  The
    victim is removed together with its separating space, and the
    function returns `None` when the victim is not on the line -- so a
    mutation whose subject has left the chain is STALE and is reported
    as such, rather than silently becoming a no-op that "passes".
    """
    def _fn(text):
        line = _asan_line_for_output(output)(text)
        if line is None:
            return None
        if victim not in line:
            return None
        return line.replace(" " + victim, "", 1)
    return _fn


def _asan_entry_for(text):
    """The CI-EXPANSION-B mutation entry about the SUPERVISOR's source.

    Located by its LABEL -- which is the battery's own table's key -- so
    the anchor survives a rewrite of the entry's BODY.  The mutation
    below then replaces the entry's DERIVED anchor with a LITERAL source
    list, which is the defect that
    `verify_mutation_anchors_are_not_brittle()` exists to catch.
    """
    marker = ("    (\"CI-EXPANSION-B: the supervisor's own source is no "
              "longer compiled \"\n")
    idx = text.find(marker)
    if idx < 0:
        return None
    end = text.find("]),", idx)
    if end < 0:
        return None
    return text[idx:end + len("]),")]


def _asan_entry_brittle(text):
    """The same entry, with its DERIVED anchor replaced by a LITERAL list.

    A literal anchor on a source list that is DESIGNED TO GROW goes stale
    the next time a source joins the chain -- which is exactly what
    happened on 2026-11-30, when `latch_slog.c` joined the supervisor's
    line and two CI-EXPANSION-B mutations were SKIPped.
    """
    entry = _asan_entry_for(text)
    if entry is None:
        return None
    derived = ("     [(_asan_line_for_output(\"latchd\"),\n"
               "       _asan_line_without(\"latchd\", \"latchd.c\"))]),")
    if derived not in entry:
        return None
    literal = ("     [(\"$$ASAN_CC $$ASAN_FLAGS latchd.c latch_slog.c "
               "governor_policy.c gov_gate_precheck.c\",\n"
               "       \"$$ASAN_CC $$ASAN_FLAGS governor_policy.c\")]),")
    return entry.replace(derived, literal, 1)


d = None


def _plan_sample_count(text):
    """The plan row's own sample count, as it stands.

    The row is written by the U-4 write-up script from the ARCHIVE's
    number, so this finds the number the row currently carries -- whatever
    the measurement produced -- and the mutation can change exactly that.
    """
    import re
    m = re.search(r"\*\*(\d+) supervisor ticks\*\* sampled", text)
    return m.group(0) if m else None


def _plan_sample_count_wrong(text):
    """The same phrase, with the count OFF BY ONE.

    Off by one rather than obviously wrong: the gate is supposed to catch a
    row that quotes a measurement nobody made, and a count that is merely
    different is the case that matters.
    """
    import re
    m = re.search(r"\*\*(\d+) supervisor ticks\*\* sampled", text)
    if not m:
        return None
    return "**%d supervisor ticks** sampled" % (int(m.group(1)) + 1)


def _plan_u4_verified(text):
    """The plan's U-4 row's VERIFIED token, as it stands.

    THE DATE IS NOT PART OF THE ANCHOR, AND THAT IS THE WHO POINT OF
    THIS FUNCTION.

    The anchor used to be the LITERAL string "**VERIFIED** 2026-11-27:
    the full 35-minute soak ran", and a literal goes STALE the moment the
    measurement is re-run -- because a fresh measurement carries a fresh
    date.  A stale anchor is a hole in the proof in BOTH directions: the
    battery reports a SKIP (and a skip is a failure, so the commit looks
    broken for a reason that has nothing to do with the gate), and a
    mutation that mutates nothing proves nothing.

    So the anchor is DERIVED from the row itself, exactly as the gate
    reads it.  The phrase "the full 35-minute soak ran" is UNIQUE in the
    plan -- it names the U-4 row and nothing else -- so the anchor is
    pinned to the right row without naming the date.
    """
    import re
    m = re.search(r"\*\*VERIFIED\*\*[^\n]*?the full 35-minute soak ran", text)
    return m.group(0) if m else None


def _plan_u4_open(text):
    """The same token, with VERIFIED replaced by OPEN.

    This is the defect the mutation injects: the plan's U-4 row claims
    the item is still OPEN while the archive carries a measurement, so
    the plan UNDERSTATES what has been done.
    """
    import re
    m = re.search(r"\*\*VERIFIED\*\*[^\n]*?the full 35-minute soak ran", text)
    if not m:
        return None
    return m.group(0).replace("**VERIFIED**", "**OPEN**", 1)


def _lat_p50_line(text):
    """The archived report's own decision-path p50 line."""
    import re
    m = re.search(r"^Decision-path p50\s+:.*$", text, re.M)
    return m.group(0) if m else None


def _lat_p50_wrong(text):
    """A decision-path p50 line carrying a figure the report never printed.

    This is the defect class the re-derivation gate exists for: a summary
    figure that no longer matches the raw report underneath it.  It reads as
    a complete figure in the archive AND in every index row derived from
    it, and nobody would notice until a judge compared the two.
    """
    return "Decision-path p50                 : [0, 1) cyc ([0, 1) ns)"


def _lat_samples_line(text):
    """The archived report's own sample-count line."""
    import re
    m = re.search(r"^Samples \(every supervisor tick\)\s+:\s*(\d+)$", text, re.M)
    return m.group(0) if m else None


def _sidecar_digest(manifest_rel):
    """The digest a document must quote for a contract, read from its sidecar.

    THE ANCHOR IS DERIVED, NOT LITERAL.  A literal digest written into the
    battery goes STALE the moment a contract changes, and a stale anchor is
    a hole in the proof: the battery would report a SKIP and fail for a
    reason that has nothing to do with the gate, or -- worse -- it would
    mutate nothing and pass.  So the anchor is read from the sidecar at
    the moment the mutation is resolved, exactly as the gate reads it.
    """
    path = os.path.join(REPO_ROOT, manifest_rel)
    with open(path + ".sha256", "r", encoding="utf-8") as f:
        return f.read().strip().split()[0].lower()


def _lat_samples_wrong(text):
    """The same line, with the sample count off by one."""
    import re
    m = re.search(r"^Samples \(every supervisor tick\)\s+:\s*(\d+)$", text, re.M)
    if not m:
        return None
    return "Samples (every supervisor tick) : %d" % (int(m.group(1)) + 1)


# THE BAD HOME-DIRECTORY PREFIX, ASSEMBLED RATHER THAN WRITTEN DOWN.
#
# The consistency gate scans the WHOLE tree for a path under one person's
# home directory, and this battery is part of that tree.  If the defective
# prefix were written down HERE, the gate would (correctly) fail on the
# BATTERY and the BASELINE would be red -- so the prefix is built at RUN
# TIME, and the defective text exists in this repository only as a VALUE.
#
# A test harness is not an exception to the rule.  It is the one place
# where the defective string has to exist, and it exists there only
# because that is what the battery is FOR.
_BAD_HOME = "/home/" + "skanda"


# THE FRAMEWORK IMPORT, ASSEMBLED RATHER THAN WRITTEN DOWN.
#
# The same trap as the home-directory prefix above, for the same reason: the
# consistency gate scans every dependency-bearing file in the tree for an
# import of an agent framework, and this battery is one of those files.  If
# the import were spelled out HERE, the gate would (correctly) fail on the
# BATTERY and the BASELINE would be red.  So it is built at RUN TIME, and
# the defective text exists in this repository only as a VALUE.
_GAP_LANGGRAPH_IMPORT = "import " + "lang" + "graph\n"


def _register_line(text, prefix):
    """The whole line of a TSV register that starts with `prefix`.

    FIND rather than type in: the register's rows carry long prose
    reasons, and a literal anchor on prose goes stale the moment the prose
    is reworded -- and a stale mutation is a hole in the proof.
    """
    for raw in text.splitlines(True):
        if raw.startswith(prefix + "\t"):
            return raw
    return None


MUTATIONS = [
    # ===================== W4: THE TRANSPORT ==============================
    ("W4: the verdict file is opened GUEST-WRITABLE (the guest could forge "
     "its own verdict)",
     "qnx/latch_qemu_fbprobe.qvmconf",
     [("    hostdev </dev/shmem/latch_feedback.img",
       "    hostdev >/dev/shmem/latch_feedback.img")]),

    ("W4: the probe trusts ONE hard-coded device name",
     "guest/latch_fb_transport.h",
     [('    "/dev/vda",\n    "/dev/vdb",\n    "/dev/vdc"',
       '    "/dev/vda"')]),

    ("W4: the freshness rule is removed (the page cache answers every poll)",
     "guest/latch_fb_transport.h",
     [("            long adv = sys_fadvise64((b)->fd, 0, 0, POSIX_FADV_DONTNEED);",
       "            long adv = 0;")]),

    ("W4: the freshness rule becomes a function (it changes the W4 binary, "
     "and the W4 initrd SHA-256 is the zero-regression witness)",
     "guest/latch_fb_transport.h",
     [("#define LATCH_FB_DROP_CACHE(b)",
       "static inline void LATCH_FB_DROP_CACHE(fb_blk_t *b)")]),

    ("W4: the mailbox ring is not a whole number of frames (the 147th enqueue "
     "overruns ring[] by 20 bytes)",
     "qnx/latch_fb_sink.c",
     [("#define FB_RING_BYTES (146u * FB_FRAME_SIZE)",
       "#define FB_RING_BYTES (4096u)")]),

    ("W4: the mailbox is written BEFORE the verdict file (a full mailbox "
     "starves the transport)",
     "qnx/latch_fb_sink.c",
     [("    fb_publish_to_block(frame);\n    pthread_mutex_lock(&g_fb.lock);",
       "    pthread_mutex_lock(&g_fb.lock);"),
      ("    (void)fb_enqueue(frame);",
       "    (void)fb_enqueue(frame);\n    fb_publish_to_block(frame);")]),

    ("W4: the waitfor self-test is removed (the node's existence no longer "
     "proves the FILE's existence)",
     "qnx/latch_qemu_fbprobe.build",
     [("    waitfor /dev/latch/feedback 4\n", "")]),

    ("W4: the probe runs AFTER the session opens",
     "guest/latch_guest_init.c",
     [("    run_feedback_probe();\n    run_governor_demo(hvc_fd);",
       "    run_governor_demo(hvc_fd);\n    run_feedback_probe();")]),

    ("W4: the probe writes to the console twice",
     "guest/latch_guest_init.c",
     [("    phase_marker(report);\n}",
       "    phase_marker(report);\n    phase_marker(\"[FBPROBE] again\\n\");\n}")]),

    ("W4: the experiment's publisher type leaks into the DEPLOYMENT policy",
     "qnx/latch.secpol",
     [("type pipe_t;", "type pipe_t;\ntype latch_fbpump_t;")]),

    # ===================== W5: THE PUBLISHER ==============================
    ("W5: the publisher is ON by default",
     "qnx/latchd.c",
     [("g_feedback_pub_enabled = false;", "g_feedback_pub_enabled = true;")]),

    ("W5: the publish's return value is not discarded (a failed advisory "
     "publish could take the safety core down)",
     "qnx/latchd.c",
     [("        (void)latch_feedback_pub_publish(&verdict);",
       "        if (latch_feedback_pub_publish(&verdict) != 0) { abort(); }")]),

    ("W5: the writer thread runs at the safety core's priority (it could "
     "delay the tick)",
     "qnx/latch_feedback_pub.c",
     [("#define FB_PUB_THREAD_PRIO 40", "#define FB_PUB_THREAD_PRIO 63")]),

    ("W5: the node is opened without O_NONBLOCK (a publisher could stall)",
     "qnx/latch_feedback_pub.c",
     [("open(g_pub.path, O_WRONLY | O_NOCTTY | O_NONBLOCK)",
       "open(g_pub.path, O_WRONLY | O_NOCTTY)")]),

    ("W5: the EAGAIN retry is unbounded",
     "qnx/latch_feedback_pub.c",
     [("#define FB_PUB_MAX_RETRIES 50", "#define FB_PUB_MAX_RETRIES 1000000")]),

    # ===================== W5: THE VERDICT'S MEANING ======================
    ("W5: a verdict is published for HEARTBEATS too (a verdict that answers "
     "nothing)",
     "qnx/latchd.c",
     [("        prop.wire_version == 2u && prop.kind == GOVERNOR_WIRE_CMD_V2) {",
       "        prop.wire_version == 2u) {")]),

    ("W5: a foreign session gets a verdict (the guest could believe another "
     "session's answer)",
     "qnx/latchd.c",
     [("        gov_is_owner && gov_epoch_ok && st->gov_session_epoch_valid &&",
       "        gov_epoch_ok && st->gov_session_epoch_valid &&")]),

    ("W5: ACCEPT is published without the HP condition (the supervisor may "
     "have failed closed and applied nothing)",
     "qnx/latchd.c",
     [("        verdict.verdict = (gov_frame_accepted &&\n"
       "                           st->mode == (uint8_t)LATCH_MODE_HP)",
       "        verdict.verdict = (gov_frame_accepted)")]),

    ("W5: the host and the guest disagree on the verdict numbers",
     "guest/latch_fb_decode.h",
     [("#define LATCH_FB_VERDICT_REJECT  0x02u",
       "#define LATCH_FB_VERDICT_REJECT  0x03u")]),

    ("W5: the host decoder CHECKS the unknown verdict and then passes it "
     "through ('I did not understand' read as 'yes')",
     "qnx/latch_feedback.c",
     [("    if (!latch_feedback_verdict_is_known(frame.verdict)) return -EBADMSG;",
       "    (void)latch_feedback_verdict_is_known(frame.verdict);")]),

    ("W5: the timeout verdict and the timeout flag may disagree",
     "qnx/latch_feedback.c",
     [("        if (frame.verdict != (uint8_t)LATCH_FEEDBACK_VERDICT_TIMEOUT ||",
       "        if (0 ||")]),

    ("W5: the guest's decoder includes a libc header (it is freestanding)",
     "guest/latch_fb_decode.h",
     [("#include <stdint.h>", "#include <stdint.h>\n#include <stdio.h>")]),

    # ===================== W5: THE CORRELATION =============================
    ("W5: the outstanding predicate is STORED rather than derived",
     "guest/latch_fb_decode.h",
     [("    uint32_t last_seq_verdict;",
       "    uint32_t last_seq_verdict;\n    uint32_t awaiting;")]),

    ("W5: the sequence number is published AFTER the frame goes on the wire",
     "guest/latch_guest_init.c",
     [("    latch_fb_publish_seq_set(&g_fb_seq_sent, &g_fb_cmd_seq, this_seq, is_cmd);\n"
       "    g_fb_frames_sent++;",
       "    g_fb_frames_sent++;"),
      ("    send_governor_frame(hvc_fd, frame, kind, seq, coherence, value,\n"
       "                        confidence_q8, unit_id);\n}",
       "    send_governor_frame(hvc_fd, frame, kind, seq, coherence, value,\n"
       "                        confidence_q8, unit_id);\n"
       "    latch_fb_publish_seq_set(&g_fb_seq_sent, &g_fb_cmd_seq, this_seq, is_cmd);\n}")]),

    ("W5: the fold order is corrupted (note_sent before note_cmd)",
     "guest/latch_guest_init.c",
     [("            latch_fb_note_cmd(&st, cseq);\n"
       "            latch_fb_note_sent(&st, sseq);",
       "            latch_fb_note_sent(&st, sseq);\n"
       "            latch_fb_note_cmd(&st, cseq);")]),

    ("W5: the verdict is published in a 32-bit word (a new sequence number "
     "can be seen with an old verdict)",
     "guest/latch_guest_init.c",
     [("static volatile uint64_t g_fb_verdict_word = 0u;",
       "static volatile uint32_t g_fb_verdict_word = 0u;")]),

    ("W5: the watcher correlates EVERY read, not just a new frame",
     "guest/latch_guest_init.c",
     [("            if (prev_valid == 0u || f.seq != prev_seq) {",
       "            if (1) {")]),

    ("W5: the guest sends NO keepalive while it waits for a verdict (the "
     "dead-man measures liveness, not productivity)",
     "guest/latch_guest_init.c",
     [("        if (((i + 1u) % LATCH_FB_WAIT_KEEPALIVE_POLLS) == 0u) {",
       "        if (0) {")]),

    ("W5: the clone child's stack pointer is at the TOP of its array (the "
     "measured SIGSEGV that took PID 1's init group down)",
     "guest/latch_guest_init.c",
     [("                    (long)(stack + sizeof(stack) - LATCH_FB_STACK_SLACK),",
       "                    (long)(stack + sizeof(stack)),")]),

    # ===================== W5: THE PROFILES ===============================
    ("W5: the W5 build ALSO defines the W4 profile's flag (the two profiles "
     "must be mutually exclusive)",
     "qnx/Makefile",
     [("-DLATCH_GOVERNOR_V2 -DLATCH_GOVERNOR_FEEDBACK_VERDICT",
       "-DLATCH_GOVERNOR_V2 -DLATCH_GOVERNOR_FEEDBACK "
       "-DLATCH_GOVERNOR_FEEDBACK_VERDICT")]),

    ("W5: the W5 image starts the SYNTHETIC publisher (it would measure the "
     "transport again, not the control loop)",
     "qnx/latch_qemu_fbverdict.build",
     [("    on -T latch_fb_sink_t -C 1 /proc/boot/latch_fb_sink",
       "    on -T latch_fb_sink_t -C 1 /proc/boot/latch_fb_pump "
       "/dev/shmem/latch_feedback.img &\n"
       "    on -T latch_fb_sink_t -C 1 /proc/boot/latch_fb_sink")]),

    ("W5: the W5 image does not reuse the W4 qvmconf",
     "qnx/latch_qemu_fbverdict.build",
     [("    on -T latch_guestd_t /proc/boot/latch_guestd -q /proc/boot/qvm "
       "-c /proc/boot/latch_qemu_fbprobe.qvmconf &",
       "    on -T latch_guestd_t /proc/boot/latch_guestd -q /proc/boot/qvm "
       "-c /proc/boot/latch_qemu_fbverdict.qvmconf &")]),

    ("W5: the W5 image does not enable the supervisor's publisher",
     "qnx/latch_qemu_fbverdict.build",
     [(" -n -f /dev/latch/feedback_pub &", " -n &")]),

    ("W5: the harness does not require the completeness sentinel",
     "tools/verify_fbverdict_qemu.py",
     [('if not raw.endswith("end=1"):', 'if not raw.endswith("end=0"):')]),

    ("W5: a marker appears between the warm-up flush and the final silence "
     "(it eats the signed lease)",
     "guest/latch_guest_init.c",
     [("    flush_frames(hvc_fd);\n\n"
       "    /* ---- THE CLEAN PROPOSALS",
       "    flush_frames(hvc_fd);\n\n"
       "    phase_marker(\"[FBVERDICT] a marker inside the supervised window\\n\");\n\n"
       "    /* ---- THE CLEAN PROPOSALS")]),

    # ===================== U-4: THE LATENCY MEASUREMENT ===================
    ("U-4: the measurement image boots a DIFFERENT qvmconf (the static vCPU "
     "pins are the property that makes the number mean anything)",
     "qnx/latch_qemu_latency.build",
     [("-c /proc/boot/latch_qemu_governor.qvmconf",
       "-c /proc/boot/latch_qemu_latency.qvmconf", 1)]),

    ("U-4: the measurement image starts the evidence logger (it perturbs the "
     "very state the measurement is about)",
     "qnx/latch_qemu_latency.build",
     [("    waitfor /dev/latch/actuator 4\n",
       "    waitfor /dev/latch/actuator 4\n"
       "    on -T latchlog_t -C 1 /proc/boot/latchlog "
       "-m /proc/boot/governor_servo.manifest -d /dev/latch/actuator "
       "-o /dev/shmem/governor_tape.csv &\n")]),

    ("U-4: the measurement image enables the feedback publisher (another "
     "concurrent writer of the supervisor's own state)",
     "qnx/latch_qemu_latency.build",
     [("governor_servo.manifest -n &", "governor_servo.manifest -n "
       "-f /dev/latch/feedback_pub &")]),

    ("U-4: the measurement image runs against a DIFFERENT signed contract",
     "qnx/latch_qemu_latency.build",
     [("governor_servo.manifest = ./contracts/governor_servo.manifest",
       "governor_servo.manifest = ./contracts/syringe_governor.manifest")]),

    ("U-4: the Makefile's SOAK_TARGET_HZ disagrees with the guest source's "
     "(the guest's plan marker is stringified out of its own macros, so the "
     "marker would state a rate the build does not use)",
     "qnx/Makefile",
     [("SOAK_TARGET_HZ    ?= 900", "SOAK_TARGET_HZ    ?= 750")]),

    ("U-4: the soak's settling step is too large (the worst-case jerk after "
     "an empty tick exceeds the signed j_max, and the supervisor REFUSES the "
     "command and latches the RATE fault)",
     "guest/latch_guest_init.c",
     [("#define LATCH_GOVERNOR_SOAK_SETTLE_STEP_MRAD 5",
       "#define LATCH_GOVERNOR_SOAK_SETTLE_STEP_MRAD 12")]),

    ("U-4: a marker appears after the warm-up flush (it eats the signed "
     "lease, and the ladder ratchets to LATCH for the wrong reason)",
     "guest/latch_guest_init.c",
     [("    flush_frames(hvc_fd);\n\n"
       "    const uint64_t period_ns = 1000000000ULL",
       "    flush_frames(hvc_fd);\n\n"
       "    phase_marker(\"[LATENCY] a marker inside the supervised window\\n\");\n\n"
       "    const uint64_t period_ns = 1000000000ULL")]),

    ("U-4: the soak's plan grows without the console-drain wait growing with "
     "it (the drain wait has to cover the plan's own console cost)",
     "guest/latch_guest_init.c",
     [('    phase_marker("[LATENCY] the console stays quiet until the soak ends\\n");',
       '    phase_marker("[LATENCY] the console stays quiet until the soak ends\\n");\n'
       '    phase_marker("[LATENCY] and here is a very long extra line of plan '
       'text that makes the console cost of this plan larger than the drain '
       'wait can cover, which is exactly the drift the gate exists to catch, '
       'and it keeps going for a while so that the cost is unambiguous, and '
       'it keeps going still further because the drain wait is a budget and '
       'the budget has to be spent or it is not a budget at all, so here is '
       'the rest of the line to make sure the plan really is more expensive '
       'than the wait that is supposed to be covering it, and here is even '
       'more of it, because the console on this platform costs one and a '
       'half milliseconds for every single character it has to push out '
       'through the PL011 while the host is busy, and the host is always '
       'busy, so a plan that costs more than its drain wait is a plan whose '
       'console traffic is still draining when the session opens\\n");')]),

    ("U-4: the harness infers liveness from the proposal counter instead of "
     "the lease age (the supervisor's CORRECT fail-closed behaviour then "
     "looks like a workload defect)",
     "tools/verify_latency_qemu.py",
     [("                live = lease_age is not None and "
       "lease_age <= LIVE_LEASE_AGE_TICKS",
       "                live = st.get(\"proposals\") is not None")]),

    ("U-4: the harness's million-tick sample floor is lowered (fewer samples "
     "than that is an anecdote, not a distribution)",
     "tools/verify_latency_qemu.py",
     [("DEFAULT_MIN_TICKS = 1_200_000", "DEFAULT_MIN_TICKS = 30_000")]),

    ("U-4: the harness does not recognise the guest's ABORT marker (a soak "
     "that could not be paced burns the whole budget before it fails)",
     "tools/verify_latency_qemu.py",
     [('if "[LATENCY] ABORT" in guest_text:', 'if "[LATENCY] NEVER" in guest_text:')]),

    ("U-4: the deadline pacer accumulates credit again (a host stall becomes a "
     "catch-up burst that overflows the supervisor's proposal ring -- measured "
     "on the target: 186 frames dropped)",
     "guest/latch_soak_pace.h",
     [("        return now;           /* too far behind: DROP the missed deadlines */",
       "        return next;           /* too far behind: KEEP the credit and catch up */")]),

    ("U-4: the deadline pacer drops the credit on ANY lateness (the burst is "
     "gone, but the RATE collapses: measured on the target, 901/s -> 610/s, "
     "so the workload stopped being the one the plan describes)",
     "guest/latch_soak_pace.h",
     [("    if ((now - next) > ((uint64_t)LATCH_SOAK_MAX_LAG_PERIODS * period_ns)) {",
       "    if ((now - next) > 0u) {")]),

    ("U-4: the deadline pacer's lag allowance is ONE period (the first fix's "
     "value -- it drops the credit on ordinary jitter, and the measured rate "
     "fell from 901/s to 610/s)",
     "guest/latch_soak_pace.h",
     [("#define LATCH_SOAK_MAX_LAG_PERIODS 4",
       "#define LATCH_SOAK_MAX_LAG_PERIODS 1")]),

    ("U-4: the deadline pacer loses the 'a little late' branch (the grid is "
     "no longer kept, so ordinary jitter eats the target rate)",
     "guest/latch_soak_pace.h",
     [("    return next;               /* a little late: keep the grid, one frame now */",
       "    return now;                /* a little late: lose the grid too */")]),

    ("U-4: the guest stops using the shared pacing decision (the host test "
     "then tests a copy the guest does not run)",
     "guest/latch_guest_init.c",
     [("    const uint64_t next = latch_soak_next_deadline(*deadline, now, period_ns);",
       "    const uint64_t next = *deadline + period_ns;")]),

    ("U-4: the pacer's host test is removed from the regression suite (the "
     "property is then only asserted by a regex)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-soak-pace-check\n", "")]),

    ("U-4: the harness's achieved-rate check accepts everything (the run that "
     "produced at 610/s under a '900 Hz' workload line passed every other "
     "criterion, and this is the criterion that would have caught it)",
     "tools/verify_latency_qemu.py",
     [("    if stream_rate < lo or stream_rate > hi:",
       "    if False:")]),

    ("U-4: the harness's rate tolerance is widened to a third (the band stops "
     "discriminating: a run at two thirds of the declared rate would pass)",
     "tools/verify_latency_qemu.py",
     [("RATE_TOLERANCE_FRACTION = 0.05", "RATE_TOLERANCE_FRACTION = 0.30")]),

    ("U-4: the harness stops calling the rate check (a pure function that "
     "nothing calls is a function that proves nothing)",
     "tools/verify_latency_qemu.py",
     [("        rate_ok, rate_msg = rate_verdict(stream_rate, target_hz)",
       "        rate_ok, rate_msg = True, \"\"")]),

    ("U-4: the harness reads the achieved rate over the WHOLE window instead "
     "of the streaming window (the tail after the guest stops dilutes the "
     "figure: a 60-second calibration reads 749/s against a measured 898/s)",
     "tools/verify_latency_qemu.py",
     [("    live = [s for s in samples if s.get(\"live\")]",
       "    live = list(samples)")]),

    ("U-4: the archive's summary stops carrying the achieved rate (the rate "
     "is a result, not an input -- and a summary that omits it cannot be "
     "checked against the measurement it summarises)",
     "tools/capture_evidence.py",
     [('        "producer rate      : %s" % producer_rate,\n', "")]),

    ("U-4: the archived report loses its sample count",
     "docs/evidence/governor/LATENCY.md",
     [("Samples (every supervisor tick)", "Samples (ticks)")]),

    ("U-4: the archived report loses its TCG caveat (a TCG observation "
     "without the caveat reads like a hardware measurement)",
     "docs/evidence/governor/LATENCY.md",
     [("TCG OBSERVATION", "TCG OBSERVATIO")]),

    ("U-4: the archived report calls the figure a WCET",
     "docs/evidence/governor/LATENCY.md",
     [("not a WCET", "a WCET"), ("NOT a WCET", "a WCET")]),

    ("U-4: the archived report loses its p99",
     "docs/evidence/governor/LATENCY.md",
     [("Decision-path p99", "Decision-path p9")]),

    ("U-4: the archived report loses its exact minimum and maximum",
     "docs/evidence/governor/LATENCY.md",
     [("Exact min / max (decision path)", "Exact max (decision path)")]),

    ("U-4: the archived report loses the machine it was measured on",
     "docs/evidence/governor/LATENCY.md",
     [("Target machine", "Target box")]),

    ("U-4: the archived report is the REJECTION notice again (a gate that "
     "cannot tell a measurement from a withdrawal proves nothing)",
     "docs/evidence/governor/LATENCY.md",
     [("--- the achieved rates, as the target reported them ---",
       "REJECTED, moved to quarantine\n"
       "--- the achieved rates, as the target reported them ---")]),

    ("U-4: the archived report's SUMMARY quotes a percentile the raw report "
     "does not carry (the summary drifts away from the measurement and "
     "nobody notices)",
     "docs/evidence/governor/LATENCY.md",
     [(_lat_p50_line, _lat_p50_wrong)]),

    ("U-4: the archived report's sample count is hand-edited (the archive "
     "stops being the measurement it claims to be)",
     "docs/evidence/governor/LATENCY.md",
     [(_lat_samples_line, _lat_samples_wrong)]),

    ("U-4: the README loses its pointer at the measurement (a judge is sent "
     "to a summary instead of to the measurement)",
     "README.md",
     [("`docs/evidence/governor/LATENCY.md`",
       "`docs/evidence/governor/LATENCY-SOMEDAY.md`")]),

    # The count is "all" on purpose.  This mutation USED to pin the count
    # at 1, and the document grew a SECOND pointer to the same archive
    # file -- so the anchor became ambiguous and the battery reported the
    # mutation as STALE.  A stale mutation is a hole in the proof, and
    # this one had been open since commit 90cda33.
    #
    # WHY "all" IS THE RIGHT SHAPE HERE AND NOT A WEAKENING.  The gate
    # asks the QUESTION "does the document point at the measurement?", and
    # it answers it with `if u4_archive_rel not in doc`.  Replacing ONE of
    # two pointers would leave the question answered and the mutation
    # uncaught; replacing EVERY occurrence is what makes the document
    # lose its pointer.  So "all" is not a loosening -- it is the only
    # count under which the mutation models the defect it names.
    #
    # AND IT IS THE REPO'S OWN CONVENTION (AGENTS.md 4g): a count is a
    # proxy for "this anchor is still the one I meant", and where the
    # anchor is a path the document may name any number of times, "the
    # anchor is still there" is the real property.  The anchor still has
    # to EXIST -- a mutation whose anchor has been eaten by an unrelated
    # edit is still reported as STALE.
    ("U-4: the implementation document loses its pointer at the measurement",
     "docs/LATCH-implementation.md",
     [("`docs/evidence/governor/LATENCY.md`",
       "`docs/evidence/governor/LATENCY-SOMEDAY.md`", "all")]),

    ("U-4: the README copies a latency figure out of the measurement (the "
     "archive is regenerated, so the copy goes stale silently)",
     "README.md",
     [("**Not quoted here on purpose** — the archive is regenerated by",
       "**p50 = 1,234,567 cycles** — the archive is regenerated by")]),

    ("host-sim: the README copies a host-sim latency figure into the cell "
     "NEXT to the pointer (the host-sim's figure is load dependent, so it "
     "must never be quoted)",
     "README.md",
     [("**Not quoted here on purpose.** The same code has produced archived",
       "**max_latency = 999 ns.** The same code has produced archived")]),

    ("U-4: the evidence index's derived row loses the measurement (the "
     "generator's own row would rot the moment the archive is refreshed)",
     "tools/capture_evidence.py",
     [("| **U-4 decision-latency measurement** | The **trusted supervisor's own "
       "per-tick decision latency**",
       "| **U-4 decision-latency measurement** | The **trusted supervisor's own "
       "per-tick decision latency (GONE)", 1)]),

    ("U-4: the plan's U-4 row is left OPEN while the archive carries a "
     "measurement (the plan understates what has been done)",
     "docs/plan/04_CORRECTIONS_ADDENDUM_AND_TIMELINE.md",
     [(_plan_u4_verified, _plan_u4_open)]),

    ("U-4: the plan's U-4 row quotes a sample count the archive does not "
     "carry (the plan claims a measurement that was never made)",
     "docs/plan/04_CORRECTIONS_ADDENDUM_AND_TIMELINE.md",
     [(_plan_sample_count, _plan_sample_count_wrong, 2)]),

    # ===================== THE EVIDENCE ARCHIVE ==========================
    ("the archive index does not name the feedback family (an orphan is a "
     "silent lie)",
     "docs/evidence/README.md",
     [("      feedback-transport.txt\n", "")]),

    ("the archived feedback evidence loses the guest's STOP (the control "
     "claim rots silently)",
     "docs/evidence/governor/feedback-transport.txt",
     [("stop=reject", "stop=none", 3)]),

    ("the archived feedback evidence claims a DIRTY correlation (a foreign, "
     "stale or duplicate verdict was counted as an answer)",
     "docs/evidence/governor/feedback-transport.txt",
     [("foreign=0", "foreign=3", 2)]),

    ("the archived feedback evidence loses its 'what this does not prove' "
     "section",
     "docs/evidence/governor/feedback-transport.txt",
     [("WHAT THIS DOES NOT PROVE", "SOME NOTES")]),

    ("the evidence index is HAND-EDITED (the next `make evidence` silently "
     "replaces it, so the commit carrying the edit is wrong in a way nobody "
     "can see)",
     "docs/evidence/README.md",
     [("## 2. What is in here", "## 2. What is in here (hand-edited)")]),

    ("the evidence index's PROSE is hand-edited (the file tree is intact, so "
     "only the generator-reproduction gate can catch it)",
     "docs/evidence/README.md",
     [("archive is the target proof. It is raw console output, not a",
       "archive is a nice proof. It is raw console output, not a")]),

    ("the evidence index's GENERATOR is changed (the committed index is no "
     "longer what the generator produces, so the next `make evidence` would "
     "silently rewrite it -- the generator has to be mutation-covered in its "
     "own direction, not only the committed file)",
     "tools/capture_evidence.py",
     [('L.append("# LATCH — Evidence Archive")',
       'L.append("# LATCH — Evidence Archive (MUTATED)")')]),

    # ===================== THE ATTESTATION ================================
    #
    # These four mutations are the DEFECT THAT SHIPPED: the README and the
    # SBOM quoted `6b62927a...` as the GOVERNOR syringe contract's digest
    # long after the file's digest had become `7378df81...`, the HOMEOSTAT
    # contract was quoted in neither document, and the old gate looked at
    # TWO contracts against TWO documents -- so nothing noticed.  Each
    # mutation is one of the three rules of the attestation gate.
    ("ATTEST: a document quotes a digest that NO FILE in the repository has "
     "(the defect that shipped: the GOVERNOR syringe contract's digest was "
     "stale in the README and the SBOM, and the gate did not look)",
     "README.md",
     [(lambda t: "`%s`" % _sidecar_digest("qnx/contracts/syringe_governor.manifest"),
       "`6b62927a81c2566d1f2d7d0e8ff5047d9f22086f1693044ea9a77de7c142b392`")]),

    ("ATTEST: a document quotes ANOTHER contract's digest beside a "
     "contract's name (both digests are live, so only the name-to-digest "
     "pairing can catch it)",
     "README.md",
     [(lambda t: "`%s`" % _sidecar_digest("qnx/contracts/syringe_governor.manifest"),
       (lambda t2: "`%s`" % _sidecar_digest("qnx/contracts/governor_servo.manifest")))]),

    ("ATTEST: the HOMEOSTAT contract is omitted from the SBOM (a contract "
     "no document mentions is a contract whose integrity nobody is told "
     "about)",
     "docs/SBOM.md",
     [(lambda t: "| **`homeostat_servo.manifest`** | Schema 3 | LATCH Project | "
                 "MIT | Safety Contract | None (JSON) | `%s` |\n"
                 % _sidecar_digest("qnx/contracts/homeostat_servo.manifest"), ""),
      (lambda t: "- `qnx/contracts/homeostat_servo.manifest.sha256`: `%s`\n"
                 % _sidecar_digest("qnx/contracts/homeostat_servo.manifest"), "")]),

    ("ATTEST: the HOMEOSTAT contract is omitted from the README",
     "README.md",
     [(lambda t: "`homeostat_servo.manifest` (HOMEOSTAT Servo): `%s`"
                 % _sidecar_digest("qnx/contracts/homeostat_servo.manifest"), "")]),

    ("ATTEST: the HOMEOSTAT contract is omitted from the implementation "
     "document",
     "docs/LATCH-implementation.md",
     [(lambda t: "| `homeostat_servo.manifest` | servo-horn-1d | 3 | `%s` |\n"
                 % _sidecar_digest("qnx/contracts/homeostat_servo.manifest"), "")]),

    # ===================== THE POST-VERIFY FRAME TOTAL ====================
    #
    # The README's card was checked against the archive and the narrative
    # BELOW it was not, so it said "97 frames ... the guest's 84 plus the
    # harness's own 13" while the archive's own post-verify report says
    # 122, and 84 + 38 = 122.  Two different totals, one of them wrong,
    # and a judge who opened both had no way to tell which the project
    # believed.
    ("FRAMES: the README's post-verify frame total is not the archive's "
     "(the defect that shipped: the README said 97 where the archive says "
     "122)",
     "README.md",
     [("post-verify telemetry reads `122`", "post-verify telemetry reads `97`")]),

    ("FRAMES: the README's split of the post-verify total does not add up",
     "README.md",
     [("the guest's 84 plus the harness's own 38",
       "the guest's 84 plus the harness's own 13")]),

    # ===================== THE FIRST-READER DECISION ====================
    #
    # C-1, and it is a LIVE defect: the archived transcript
    # `docs/evidence/governor/feedback-transport-console.txt` carries the
    # two opens of the READ node in the order they happened --
    #
    #     latch_fb_sink: open READ ioflag=0x8880 (----)   <- the `waitfor` probe
    #     latch_fb_sink: open READ ioflag=0x8881 (RD--)   <- the REAL reader
    #
    # The `waitfor` probe opens the READ node with the access bits CLEARED
    # and it is the FIRST open, so the old rule
    # `rd != 0u && g_fb.read_opens == 1u` was FALSE for the real reader
    # (`read_opens` was already 2) and the backlog was NEVER discarded: the
    # guest's first read was a stale verdict.
    #
    # WORTH NOTING: the consistency gate USED TO REQUIRE the broken
    # expression, so it held the defect in place.  A gate that enforces a
    # bug is worse than no gate, because it makes the bug look like a
    # requirement.
    ("C-1: the resource manager stops calling the shared first-reader "
     "decision (it reimplements it inline, so the host test would prove a "
     "function the shipped code does not use)",
     "qnx/latch_fb_sink.c",
     [("        first_reader = latch_fb_reader_account(&g_fb.reader, rd, wr);",
       "        first_reader = (rd != 0u && wr == 0u && g_fb.reader.opens == 0u);")]),

    ("C-1: the first-reader decision stops rejecting non-readers (the "
     "`waitfor` probe and the refused read+write open would both consume the "
     "first-reader slot, and the real reader would get a stale verdict)",
     "qnx/latch_fb_reader.h",
     [("    if (rd == 0u || wr != 0u) {\n        return 0;\n    }",
       "    if (0) {\n        return 0;\n    }")]),

    ("C-1: the first-reader decision and the backlog discard are split into "
     "TWO critical sections (the channel runs two dispatch threads with "
     "DISPATCH_FLAG_NOLOCK, so two concurrent opens could both believe they "
     "were the first reader and neither would discard the backlog)",
     "qnx/latch_fb_sink.c",
     [("        first_reader = latch_fb_reader_account(&g_fb.reader, rd, wr);\n"
       "        if (first_reader) {",
       "        first_reader = latch_fb_reader_account(&g_fb.reader, rd, wr);\n"
       "        pthread_mutex_unlock(&g_fb.lock);\n"
       "        pthread_mutex_lock(&g_fb.lock);\n"
       "        if (first_reader) {")]),

    ("C-1: the host test is dropped from the regression suite (the "
     "first-reader decision would have no proof at all)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-fb-reader-check\n", "")]),

    ("C-1: the shipped header is no longer a prerequisite of the host test's "
     "build rule (`make` would not rebuild the test when the decision "
     "changes, so the test would prove a STALE decision)",
     "qnx/Makefile",
     [("$(BUILD_DIR)/host-sim/latch_fb_reader_test: latch_fb_reader.h "
       "latch_fb_reader_test.c | dirs",
       "$(BUILD_DIR)/host-sim/latch_fb_reader_test: latch_fb_reader_test.c "
       "| dirs")]),

    ("C-1: the old, broken first-reader rule comes back (it decides the "
     "first reader from the count of OPENS, and the `waitfor` probe is the "
     "first open, so the real reader's condition was false and the backlog "
     "was never discarded)",
     "qnx/latch_fb_sink.c",
     [("        first_reader = latch_fb_reader_account(&g_fb.reader, rd, wr);",
       "        first_reader = (rd != 0u && g_fb.read_opens == 1u);")]),

    # ===================== THE RESOURCE MANAGER'S ATTRIBUTE LOCK =====
    #
    # C-2.  The QNX iofunc library updates the device's SHARED attribute
    # (the file-use count, the reader and writer counts) with a
    # NON-ATOMIC 16-bit read-modify-write -- MEASURED by disassembling
    # the installed SDP 8.0 library: `iofunc_ocb_attach()` does a `ldrh`
    # and then a `strh` of the incremented value, and
    # `iofunc_ocb_detach()` decrements the same five counters the same
    # way.  LATCH's resource managers dispatch with
    # `DISPATCH_FLAG_NOLOCK` on more than one thread, so two opens of the
    # same node can be in flight at the same time and LOSE an increment.
    #
    # The fix: every iofunc entry point a resource manager calls goes
    # through a wrapper in `qnx/latch_rm_attr.h` that takes the device's
    # attribute lock around the call and FAILS CLOSED.
    #
    # The consistency gate derives the resource managers from the source,
    # so a new one is covered without being listed.
    ("C-2: a resource manager calls the iofunc library directly (the call "
     "updates the device's shared counters without the attribute lock, and "
     "two concurrent opens can lose an increment)",
     "qnx/latchd.c",
     [("    int status = latch_rm_write_verify(ctp, msg, io_ocb, NULL);",
       "    int status = iofunc_write_verify(ctp, msg, io_ocb, NULL);")]),

    ("C-2: the open wrapper takes the attribute lock AFTER the iofunc call "
     "(the shared counters are updated INSIDE the iofunc call, so the lock "
     "has to be held while it runs)",
     "qnx/latch_rm_attr.h",
     [("    int rc = latch_rm_attr_lock(attr);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    int status = iofunc_open_default(ctp, msg, attr, extra);\n"
       "    int urc = latch_rm_attr_unlock(attr);",
       "    int status = iofunc_open_default(ctp, msg, attr, extra);\n"
       "    int rc = latch_rm_attr_lock(attr);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    int urc = latch_rm_attr_unlock(attr);")]),

    ("C-2: the write wrapper IGNORES the lock's failure (the iofunc call "
     "would then run with the device's shared counters unlocked -- the "
     "operation has to be REFUSED, not performed unlocked)",
     "qnx/latch_rm_attr.h",
     [("    int rc = latch_rm_attr_lock(attr);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    int status = iofunc_write_verify(ctp, msg, io_ocb, nonblock);",
       "    int rc = latch_rm_attr_lock(attr);\n"
       "    if (rc != EOK) {\n"
       "        rc = EOK;\n"
       "    }\n"
       "    int status = iofunc_write_verify(ctp, msg, io_ocb, nonblock);")]),

    ("C-2: the devctl wrapper never releases the attribute lock (the node "
     "would deadlock on the next request)",
     "qnx/latch_rm_attr.h",
     [("    int status = iofunc_devctl_default(ctp, msg, io_ocb);\n"
       "    int urc = latch_rm_attr_unlock(attr);",
       "    int status = iofunc_devctl_default(ctp, msg, io_ocb);\n"
       "    int urc = EOK;")]),

    ("C-2: the lock primitive swallows the lock's error and reports "
     "success (a lock that failed and was reported as success would let the "
     "iofunc call run unlocked)",
     "qnx/latch_rm_attr.h",
     [("    int rc = iofunc_attr_lock(attr);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    return EOK;",
       "    int rc = iofunc_attr_lock(attr);\n"
       "    (void)rc;\n"
       "    return EOK;")]),

    ("C-2: a resource manager stops including the shared header (it would "
     "have no way to reach the iofunc library under the lock)",
     "qnx/latch_fb_sink.c",
     [("#include \"latch_rm_attr.h\"\n", "")]),

    ("C-2: a resource manager is built against the HOST STUB instead of "
     "QNX's <sys/iofunc.h> (a resource manager that ships with the stub is "
     "one that never touched the real library)",
     "qnx/latch_guestd.c",
     [("#include \"latch_rm_attr.h\"",
       "#define LATCH_RM_ATTR_HOSTED 1\n#include \"latch_rm_attr.h\"")]),

    ("C-2: the host test is dropped from the regression suite (the "
     "attribute-lock discipline would have no proof at all)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-rm-attr-check\n", "")]),

    ("C-2: the shipped header is no longer a prerequisite of the host test's "
     "build rule (`make` would not rebuild the test when the header changes, "
     "so the test would prove a STALE header)",
     "qnx/Makefile",
     [("$(BUILD_DIR)/host-sim/latch_rm_attr_test: latch_rm_attr.h "
       "latch_rm_attr_host.h latch_rm_attr_test.c | dirs",
       "$(BUILD_DIR)/host-sim/latch_rm_attr_test: latch_rm_attr_host.h "
       "latch_rm_attr_test.c | dirs")]),

    # ===================== THE NOTIFICATION-LIST LOCK ==================
    #
    # C-2b.  The QNX iofunc library's NOTIFICATION LIST is a singly-linked
    # list of armed events, and three library entry points change it:
    # `iofunc_notify()` ALLOCATES an event and LINKS it into the list,
    # `iofunc_notify_trigger()` walks the list, delivers a pulse and
    # UNLINKS the events it fires, and `iofunc_notify_remove()` walks the
    # SAME list and FREES the events.
    #
    # MEASURED by disassembling the installed SDP 8.0 library
    # (`target/qnx/aarch64le/lib/libc.so.6`):
    # `iofunc_notify_trigger_strict()` loads the list head with
    # `ldr x19, [x23, #8]` (the `list` member at offset 8), follows it
    # with `ldr x19, [x19]` (the event's `next` at offset 0), calls
    # `MsgDeliverEvent()` and unlinks the event; `iofunc_notify_remove_strict()`
    # follows the same chain and calls `free()`.  And NONE of the five
    # notify entry points takes a mutex -- there is NO call to
    # `pthread_mutex_lock`, `pthread_mutex_unlock` or `SyncMutexLock_r` in
    # any of them -- so the library provides NO lock of its own here and
    # the resource manager has to.
    #
    # `latch_fb_sink` runs TWO dispatch threads with `DISPATCH_FLAG_NOLOCK`,
    # and the WRITE handler that triggers a notification and the READ/close
    # handlers that arm and remove one run on DIFFERENT threads.  So the
    # trigger and the remove can walk the SAME list at the same time,
    # which is a USE-AFTER-FREE (the trigger walks into an event the remove
    # just freed) and list corruption -- not a lost count.
    #
    # The fix: every access to a notification list goes through a wrapper
    # in `qnx/latch_rm_notify.h` that takes the LIST'S OWN lock around the
    # call and FAILS CLOSED.
    #
    # The consistency gate derives the resource managers that touch a
    # notification list from the source, so a new one is covered without
    # being listed.
    ("C-2b: a resource manager calls the iofunc notify library directly "
     "(the library LINKS a new event into the shared list, and its trigger "
     "walks and UNLINKS the same list while its remove walks and FREES it "
     "-- with no mutex of its own, so two threads can walk the same list "
     "at the same time)",
     "qnx/latch_fb_sink.c",
     [("    rc = latch_rm_notify_arm(ctp, msg, &node->notify, trig);",
       "    rc = iofunc_notify(ctp, msg, node->notify.nop, trig, NULL, NULL);")]),

    ("C-2b: a resource manager uses the raw IOFUNC_NOTIFY_INPUT_CHECK() "
     "macro (that macro READS the shared armed count outside the list's "
     "lock, so a notification can be armed between the check and the "
     "trigger that follows it)",
     "qnx/latch_fb_sink.c",
     [("    rc = latch_rm_notify_input_fire(&g_fb.read_node.notify, (int)bytes,\n"
       "                                    &fired);",
       "    if (IOFUNC_NOTIFY_INPUT_CHECK(g_fb.read_node.notify.nop,\n"
       "                                   (int)bytes, 0)) {\n"
       "        (void)0;\n"
       "    }\n"
       "    rc = latch_rm_notify_input_fire(&g_fb.read_node.notify, (int)bytes,\n"
       "                                    &fired);")]),

    ("C-2b: the arm wrapper takes the notification lock AFTER the notify "
     "call (the library LINKS the new event into the shared list INSIDE "
     "that call, so the lock has to be held while it runs)",
     "qnx/latch_rm_notify.h",
     [("    int rc = latch_rm_notify_lock(n);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    int status = iofunc_notify(ctp, msg, n->nop, trig, NULL, NULL);\n"
       "    int urc = latch_rm_notify_unlock(n);",
       "    int status = iofunc_notify(ctp, msg, n->nop, trig, NULL, NULL);\n"
       "    int rc = latch_rm_notify_lock(n);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    int urc = latch_rm_notify_unlock(n);")]),

    ("C-2b: the arm wrapper IGNORES the lock's failure (the notify call "
     "would then LINK an event into the shared list with no lock held -- "
     "the operation has to be REFUSED, not performed unlocked)",
     "qnx/latch_rm_notify.h",
     [("    int rc = latch_rm_notify_lock(n);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    int status = iofunc_notify(ctp, msg, n->nop, trig, NULL, NULL);",
       "    int rc = latch_rm_notify_lock(n);\n"
       "    if (rc != EOK) {\n"
       "        rc = EOK;\n"
       "    }\n"
       "    int status = iofunc_notify(ctp, msg, n->nop, trig, NULL, NULL);")]),

    ("C-2b: the remove wrapper never releases the notification lock (the "
     "library FREES the armed events inside that call, so the lock has to "
     "be held while it runs -- and it has to be released afterwards, or "
     "the node deadlocks on the next request)",
     "qnx/latch_rm_notify.h",
     [("    iofunc_notify_remove(ctp, n->nop);\n"
       "    int urc = latch_rm_notify_unlock(n);",
       "    iofunc_notify_remove(ctp, n->nop);\n"
       "    int urc = EOK;")]),

    ("C-2b: the notification lock primitive swallows the lock's error and "
     "reports success (a lock that failed and was reported as success "
     "would let the notify call run unlocked)",
     "qnx/latch_rm_notify.h",
     [("    int rc = latch_rm_notify_lock_impl(&n->lock);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    return EOK;",
       "    int rc = latch_rm_notify_lock_impl(&n->lock);\n"
       "    (void)rc;\n"
       "    return EOK;")]),

    ("C-2b: a resource manager stops including the shared notify header "
     "(it would have no way to reach the notify library under the list's "
     "lock)",
     "qnx/latch_fb_sink.c",
     [("#include \"latch_rm_notify.h\"\n", "")]),

    ("C-2b: a resource manager is built against the HOST STUB instead of "
     "QNX's <sys/iofunc.h> (a resource manager that ships with the stub is "
     "one that never touched the real library)",
     "qnx/latch_fb_sink.c",
     [("#include \"latch_rm_notify.h\"",
       "#define LATCH_RM_NOTIFY_HOSTED 1\n#include \"latch_rm_notify.h\"")]),

    ("C-2b: the host test is dropped from the regression suite (the "
     "notification-lock discipline would have no proof at all)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-rm-notify-check\n", "")]),

    ("C-2b: the shipped header is no longer a prerequisite of the host "
     "test's build rule (`make` would not rebuild the test when the header "
     "changes, so the test would prove a STALE header)",
     "qnx/Makefile",
     [("$(BUILD_DIR)/host-sim/latch_rm_notify_test: latch_rm_notify.h "
       "latch_rm_notify_host.h latch_rm_attr_host.h latch_rm_notify_test.c "
       "| dirs",
       "$(BUILD_DIR)/host-sim/latch_rm_notify_test: latch_rm_notify_host.h "
       "latch_rm_attr_host.h latch_rm_notify_test.c | dirs")]),

    ("C-2b: the armed-count CHECK is moved OUTSIDE the locked region (the "
     "check reads the armed count and the trigger walks the armed list, so "
     "a notification armed between them would make the two disagree -- "
     "they have to be ONE critical section)",
     "qnx/latch_rm_notify.h",
     [("    int rc = latch_rm_notify_lock(n);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    if (IOFUNC_NOTIFY_INPUT_CHECK(n->nop, cnt, 0)) {\n"
       "        iofunc_notify_trigger(n->nop, cnt, IOFUNC_NOTIFY_INPUT);",
       "    int armed = IOFUNC_NOTIFY_INPUT_CHECK(n->nop, cnt, 0);\n"
       "    int rc = latch_rm_notify_lock(n);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    if (armed) {\n"
       "        iofunc_notify_trigger(n->nop, cnt, IOFUNC_NOTIFY_INPUT);")]),

    ("C-2b: the notification header reaches into the ATTRIBUTE lock (the "
     "two lock families protect different state, and a resource manager "
     "that holds both at once can deadlock against one that takes them in "
     "the other order)",
     "qnx/latch_rm_notify.h",
     [("    int rc = latch_rm_notify_lock_impl(&n->lock);\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    return EOK;",
       "    int rc = latch_rm_notify_lock_impl(&n->lock);\n"
       "#ifndef LATCH_RM_NOTIFY_HOSTED\n"
       "    (void)latch_rm_attr_lock;\n"
       "#endif\n"
       "    if (rc != EOK) {\n"
       "        return rc;\n"
       "    }\n"
       "    return EOK;")]),

    ("C-2b: a resource manager names the notification lock DIRECTLY (the "
     "lock is the wrapper's business, and a resource manager that takes it "
     "by hand can hold it across another lock, which is how two locks "
     "deadlock)",
     "qnx/latch_fb_sink.c",
     [("    rc = latch_rm_notify_arm(ctp, msg, &node->notify, trig);",
       "    (void)node->notify.lock;\n"
       "    rc = latch_rm_notify_arm(ctp, msg, &node->notify, trig);")]),

    ("C-2b: a SECOND resource manager starts touching a notification list "
     "(the list of resource managers is DERIVED from the source, so a new "
     "one is covered without anyone having to remember to add it -- a "
     "hardcoded list would miss it)",
     "qnx/latchd.c",
     [("#include \"latch_rm_attr.h\"\n",
       "#include \"latch_rm_attr.h\"\n"
       "\n"
       "/* A resource manager that starts reaching the notify library. */\n"
       "static void latch_notify_probe(iofunc_notify_t *nop)\n"
       "{\n"
       "    (void)iofunc_notify(NULL, NULL, nop, 0, NULL, NULL);\n"
       "}\n")]),

    # ===================== THE DOCUMENTATION CLAIMS ====================
    #
    # A DOCUMENT IS A CLAIM ABOUT THE CODE.  These five mutations are the
    # five measured drifts that `verify_documentation_claims()` closes:
    # the LFBK frame size, HOMEOSTAT's invisibility, the second video
    # storyboard, the codelab's dead CLI verb, and the quarantined
    # artefact that could be read as a live measurement.
    #
    # Each one is the kind of drift that costs nothing to make and
    # everything to a judge: the tree stays green, the CI stays green, and
    # the document is simply wrong.

    ("D-3: the README states the LFBK verdict frame's size as 24 bytes (the "
     "frame is 28; the 24 is the CRC COVERAGE, and a reader told the frame "
     "is 24 bytes rejects a valid 28-byte frame)",
     "README.md",
     [("    latch_feedback.h, .c         # 28-byte LFBK verdict codec",
       "    latch_feedback.h, .c         # 24-byte LFBK verdict codec")]),

    ("D-3: the Devpost submission stops mentioning HOMEOSTAT (the module, "
     "its signed contract, its unit test and its runtime proof all ship; a "
     "judge-facing document that never mentions it cannot score it)",
     "docs/DEVPOST_SUBMISSION.md",
     # The anchor counts are NOT pinned: the document names the module in a
     # heading, in the running text and beside every file name, and it is
     # rewritten from time to time.  Every occurrence has to go, or the
     # document still mentions the module and the gate stays green -- so
     # the count is "all" and the ANCHOR still has to be there.
     [("HOMEOSTAT", "the adaptive outer loop", "all"),
      ("homeostat", "adaptive", "all")]),

    ("D-3: the video script describes HOMEOSTAT as always-on (the loop is "
     "DEFAULT-OFF -- it runs only when the signed manifest carries a "
     "`homeostat` section, and the frozen host-sim evidence signature "
     "asserts the supervisor behaves bit-identically without it)",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("default-off", "always-on", "all")]),

    ("D-3: the video script's wire-conformance beat quotes a case count the "
     "sweep does not run (the count on screen is a CLAIM about the sweep, "
     "and it is derived from the canonical wire contract, so a transcribed "
     "number that has drifted is a lie the operator films)",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("224 re-sealed single-bit cases", "225 re-sealed single-bit cases",
       "all")]),

    ("D-3: the supervisor stops refusing to scale the velocity ceiling when "
     "the manifest disables HOMEOSTAT (the default-off property is what the "
     "frozen host-sim evidence signature asserts, and the gate derives the "
     "property from THIS source rather than from a document)",
     "qnx/latchd.c",
     [("    if (st == NULL || !g_manifest.homeostat_present ||\n"
       "        g_manifest.homeostat.enabled == 0u) {",
       "    if (st == NULL || !g_manifest.homeostat_present ||\n"
       "        g_manifest.homeostat.enabled == 99u) {")]),

    # ===================== THE GUEST DISK'S PROVENANCE ==================
    #
    # The guest asset disk is a BUILD OUTPUT, and a build output can be
    # STALE.  On 2026-12-03 the disk in `build/` embedded an inference
    # binary from 2026-11-26 while `guest/latch_infer.cpp` had changed on
    # 2026-11-30 -- and `check-guest-disk`, which asked only whether the
    # file EXISTED, was green.
    #
    # These four mutations take the freshness gate apart, one rule at a
    # time: the inference binary's digest, the SOURCES' digest (the case
    # a binary digest cannot see, because an unbuilt edit leaves the
    # binary's bytes unchanged), the Makefile's recipe, and the build
    # script's stamp install.

    ("PROV-1: the provenance check compares the inference binary's digest "
     "the WRONG WAY ROUND (a disk built from a different binary would be "
     "accepted, and a disk built from the current one would be refused)",
     "tools/guest_disk_provenance.py",
     [("        if stamp[\"infer_sha256\"] != now_sha:",
       "        if stamp[\"infer_sha256\"] == now_sha:")]),

    ("PROV-1: the provenance check stops comparing the inference program's "
     "SOURCES (the binary's own bytes are unchanged by an edit that has "
     "not been rebuilt, so the source digest is the only thing that sees "
     "the tree move ahead of the disk)",
     "tools/guest_disk_provenance.py",
     [("        if stamp[\"infer_source_sha256\"] != now_source:",
       "        if stamp[\"infer_source_sha256\"] == now_source:")]),

    ("PROV-1: the guest asset disk's check goes back to asking only whether "
     "the image FILE EXISTS (an existence check cannot tell a fresh disk "
     "from a stale one, and a stale disk is a silent lie)",
     "qnx/Makefile",
     [("\t@python3 ../tools/guest_disk_provenance.py check \\\n"
       "\t\t--image \"$(GUEST_DISK)\" --model \"$(MODEL)\" --infer \"$(INFER_BIN)\" \\\n"
       "\t\t|| exit 1\n",
       "")]),

    ("PROV-1: the disk build stops installing the provenance stamp INSIDE "
     "the image (a stamp that is not in the image cannot be read out of "
     "it, and the gate has nothing to compare)",
     "tools/build_guest_disk.sh",
     [("python3 \"$REPO_ROOT/tools/guest_disk_provenance.py\" stamp \\\n"
       "    --model \"$MODEL\" --infer \"$INFER\" --out \"$TMP/root/latch_provenance.txt\" \\\n"
       "    || die \"the provenance stamp could not be written\"\n"
       "chmod 0644 \"$TMP/root/latch_provenance.txt\"\n",
       "# (the provenance stamp is no longer installed in the image)\n")]),

    # ===================== GAP-1: THE DOCUMENTED GAPS =====================
    #
    # A gap that is written down is a limitation a reader can plan around; a
    # gap that only the team knows about is a defect waiting for a judge.
    # The register `tools/documented_gaps.tsv` is the authority, and the
    # gate `verify_documented_gaps_are_stated()` checks four things: the
    # REGISTER is well formed; the register, the implementation document
    # and the README name the SAME matrix rows; every declared gap CARRIES
    # its statement, with the numbers filled in from the shipped source;
    # and the CODE behaves the way the declaration says.
    #
    # Eleven mutations, one per rule:
    #
    #   * the declaration loses its required phrase -- once for a
    #     LIMITATION and once for a NO-GO's revisit criterion;
    #   * the declared NUMBER drifts away from the source it is derived
    #     from;
    #   * a shipped image starts `slogger2` with the physical-memory
    #     `-D`/`-d` backing;
    #   * the supervisor's fail-closed real-time path is removed;
    #   * cross-process shared memory appears on the supervisor's path;
    #   * an agent framework becomes a dependency;
    #   * the README stops pointing at the gap;
    #   * a register row is deleted;
    #   * the document's subsection is deleted;
    #   * a NO-GO row stops requiring a revisit criterion.

    ("GAP-1: the power-loss declaration loses the phrase the register "
     "requires, so the gap is reduced to a heading",
     "docs/LATCH-implementation.md",
     [("**What this does not cover.** **Power loss is not covered.**",
       "**What this does not cover.** **Power loss is out of scope.**")]),

    ("GAP-1: a NO-GO row's REVISIT CRITERION is removed from the document, so "
     "a decision that can never be reopened is indistinguishable from an "
     "omission",
     "docs/LATCH-implementation.md",
     [("**Revisit criterion.** `H-R12` reopens",
       "**Opening it again.** `H-R12` reopens")]),

    ("GAP-1: the declared buffer size drifts away from the source it is "
     "derived from, so the gap quotes a number the code no longer has",
     "qnx/latch_slog.c",
     [("#define LATCH_SLOG_BUFFER_PAGES 8",
       "#define LATCH_SLOG_BUFFER_PAGES 16")]),

    ("GAP-1: a shipped image starts slogger2 with the PHYSICAL-MEMORY "
     "backing, so the power-loss gap's warm-reset mechanism has quietly "
     "become a shipped configuration",
     "qnx/latch_qemu_governor.build",
     [("    on -T slogger2_t -C 1 /proc/boot/slogger2 &",
       "    on -T slogger2_t -D latchd -C 1 /proc/boot/slogger2 &")]),

    ("GAP-1: the supervisor's fail-closed real-time path is removed, so a "
     "refused SCHED_FIFO setup would no longer stop the control loop",
     "qnx/latchd.c",
     [("        fflush(stderr);\n        g_running = 0;\n        return NULL;\n    }",
       "        fflush(stderr);\n    }")]),

    ("GAP-1: cross-process shared memory appears on the supervisor's path, "
     "so the H-R12 gap is no longer true",
     "qnx/latch_slog.c",
     [("#include <sys/slog2.h>\n",
       "#include <sys/slog2.h>\n#include <sys/mman.h>\n#include <fcntl.h>\n"),
      ("    memset(&config, 0, sizeof(config));\n"
       "    memset(handles, 0, sizeof(handles));\n",
       "    memset(&config, 0, sizeof(config));\n"
       "    memset(handles, 0, sizeof(handles));\n\n"
       "    /* MUTATION: a cross-process shared-memory segment. */\n"
       "    int gap_probe_fd = shm_open(\"/latch_gap_probe\", O_RDWR, 0600);\n")]),

    ("GAP-1: an agent framework becomes a DEPENDENCY of the host-side agent "
     "loop, so the G-10 gap's claim that no framework is shipped is no "
     "longer true",
     "tools/agent_loop.py",
     [("import argparse\n", "import argparse\n" + _GAP_LANGGRAPH_IMPORT)]),

    ("GAP-1: the README stops pointing at the gap, so the limitation is "
     "documented somewhere a reader is not sent",
     "README.md",
     [("| The diagnostic tape and the hash chain do not survive power loss — "
       "the ring and the live `slog2` buffer set are RAM, and the chain is "
       "computed at dump time over what was in RAM | `H-R07` | Documented "
       "limitation (§8.1) |\n", "")]),

    ("GAP-1: a row is deleted from the documented-gaps register, so a gap "
     "the document still declares is no longer the register's business",
     "tools/documented_gaps.tsv",
     [(lambda t: _register_line(t, "G-10"), "")]),

    ("GAP-1: the document's subsection is deleted, so a gap the register "
     "still declares has nowhere left to be read",
     "docs/LATCH-implementation.md",
     [("### 8.4 The agent loop is an API fallback and a scripted replay "
       "(`G-10`)\n", "")]),

    ("GAP-1: a NO-GO row stops requiring a revisit criterion, so a decision "
     "that can never be reopened is indistinguishable from an omission",
     "tools/documented_gaps.tsv",
     [("NO-GO|mlockall|no-op|Revisit criterion|QNX SDP 8.0",
       "NO-GO|mlockall|no-op|QNX SDP 8.0")]),

    # ===================== EVD-1: THE EVIDENCE ARCHIVE =====================
    #
    # A capture that replaces an artefact takes the artefact's DETACHED
    # SIDECAR with it.
    #
    # THE DEFECT WAS REAL, AND IT WAS FOUND BY THE GATE.  On 2026-12-03
    # `make -C qnx evidence` pruned the previous host-sim capture and the
    # previous build listings, kept their sidecars, and then failed its own
    # consistency gate with FOUR detached sidecars -- "a sidecar that names
    # nothing is a promise the reader cannot check".  The bundle rebuild
    # would have healed them a step later, but the archive is read BETWEEN
    # the capture and the rebuild.
    #
    # Two mutations, one per rule: the sidecar is left behind, and the
    # NEWEST capture is deleted along with the old one.

    ("EVD-1: a capture that replaces an artefact leaves the artefact's "
     "detached sidecar behind, so the archive carries a sidecar that names "
     "nothing",
     "tools/capture_evidence.py",
     [("        sidecar = path + \".sha256\"\n"
       "        if os.path.isfile(sidecar):\n"
       "            os.remove(sidecar)\n",
       "        # MUTATION: the detached sidecar is left behind.\n")]),

    ("EVD-1: a capture that replaces an artefact deletes the NEWEST capture "
     "as well, so every run would delete the evidence it had just written",
     "tools/capture_evidence.py",
     [("    for f in files[:-1]:", "    for f in files:")]),

    # ===================== SLOG-1: THE WRITE OFF THE SAFETY CORE ===========
    #
    # THIS FAMILY IS THE PROOF THAT THE T1 FIX'S GATE CAN FAIL.
    #
    # The defect is MEASURED, not imagined.  On 2026-12-04, on the QEMU
    # AArch64 `virt` target, on ONE host, with ONE tree changed and nothing
    # else:
    #
    #   * the supervisor's slog2 diagnostic path PRESENT (the write on the
    #     decision thread): the session came back 84 / 8 / 74 -- a STARVED
    #     session -- with a worst decision latency of 2 194 704 ns against
    #     the SIGNED dead-man window of 2 000 000 ns;
    #   * the same tree with the diagnostic path ABSENT, minutes later on the
    #     same host: the session came back 84 / 12 / 7 -- the designed
    #     signature -- with a worst decision latency of 1 177 872 ns.
    #
    # So the supervisor missed its own deadline because it was writing a log
    # line.  **A BOUNDED WRITE ON THE SAFETY CORE IS STILL A WRITE ON THE
    # SAFETY CORE**: the bound is a bound on the NUMBER of retries, not on
    # their DURATION, and the duration is charged to the thread that is
    # doing the retry.
    #
    # The fix puts the write on a writer thread at SCHED_FIFO 40 -- strictly
    # below the signed contract's `decision.priority` (63) -- and hands the
    # event over through a lock-free ring.  ELEVEN mutations, one per rule
    # the gate checks:
    #
    #   * the safety core can reach the write again;
    #   * a second `slog2f()` call site appears;
    #   * the writer's priority is raised to the safety core's;
    #   * the writer's priority is zeroed (SCHED_OTHER);
    #   * the writer's priority is a LITERAL, so the named constant no
    #     longer binds it;
    #   * the writer stops READING ITS OWN PRIORITY BACK;
    #   * the writer's REFUSAL is removed, so it writes even when the
    #     readback does not match;
    #   * the hand-off's memory ordering is relaxed;
    #   * the hand-off takes a MUTEX (a priority-inversion hazard);
    #   * the drop counter's DECLARATION leaves the header;
    #   * the drop counter's DEFINITION leaves the module.

    ("SLOG-1: the safety core can reach the write again (the tick's thread "
     "writes the log line itself, which is the defect the measurement on "
     "2026-12-04 caught: the session came back 84 / 8 / 74 with a "
     "2 194 704 ns worst decision latency)",
     "qnx/latch_slog.c",
     [("        (void)sem_post(&g_slog_wake);",
       "        (void)sem_post(&g_slog_wake);\n"
       "        latch_slog_write(event, cur);")]),

    ("SLOG-1: a SECOND `slog2f()` call site appears (the write has to be ONE "
     "place, because the whole point of the module is that the place is OFF "
     "the safety core)",
     "qnx/latch_slog.c",
     [("                 (unsigned)cur->lease_expired);",
       "                 (unsigned)cur->lease_expired);\n"
       "    (void)slog2f(g_slog_buffer,\n"
       "                 latch_slog_code_for(event),\n"
       "                 latch_slog_severity_for(cur, event),\n"
       "                 \"tick=%llu event=%s (duplicate)\",\n"
       "                 (unsigned long long)cur->tick);")]),

    ("SLOG-1: the diagnostic writer's priority is raised to the safety core's "
     "(a writer at the safety core's priority can delay the safety core)",
     "qnx/latch_slog.h",
     [("#define LATCH_SLOG_WRITER_PRIO 40",
       "#define LATCH_SLOG_WRITER_PRIO 63")]),

    ("SLOG-1: the diagnostic writer's priority is zeroed (priority zero is "
     "SCHED_OTHER, and a diagnostic on a non-real-time thread is a "
     "diagnostic whose timing nobody can reason about)",
     "qnx/latch_slog.h",
     [("#define LATCH_SLOG_WRITER_PRIO 40",
       "#define LATCH_SLOG_WRITER_PRIO 0")]),

    ("SLOG-1: the diagnostic writer's priority is a LITERAL, so the NAMED "
     "constant no longer binds the priority that is in force",
     "qnx/latch_slog.c",
     [("    want.sched_priority = LATCH_SLOG_WRITER_PRIO;",
       "    want.sched_priority = 40;"),
      ("    sp.sched_priority = LATCH_SLOG_WRITER_PRIO;",
       "    sp.sched_priority = 40;")]),

    ("SLOG-1: the diagnostic writer stops READING ITS OWN PRIORITY BACK "
     "(setting a priority and assuming it took is not a measurement)",
     "qnx/latch_slog.c",
     [("    (void)pthread_getschedparam(pthread_self(), &policy, &got);\n"
       "    if (policy != SCHED_FIFO || got.sched_priority != "
       "LATCH_SLOG_WRITER_PRIO) {",
       "    policy = SCHED_FIFO;\n"
       "    got.sched_priority = LATCH_SLOG_WRITER_PRIO;\n"
       "    if (policy != SCHED_FIFO || got.sched_priority != "
       "LATCH_SLOG_WRITER_PRIO) {"),
      ("        memset(&got, 0, sizeof(got));\n"
       "        (void)pthread_getschedparam(pthread_self(), &policy, &got);",
       "        memset(&got, 0, sizeof(got));\n"
       "        got.sched_priority = LATCH_SLOG_WRITER_PRIO;")]),

    ("SLOG-1: the diagnostic writer's REFUSAL is removed, so it writes even "
     "when the priority it read back is not the one it asked for",
     "qnx/latch_slog.c",
     [("    if (policy != SCHED_FIFO || got.sched_priority != "
       "LATCH_SLOG_WRITER_PRIO) {\n"
       "        fprintf(stderr,",
       "    if (0) {\n"
       "        fprintf(stderr,")]),

    ("SLOG-1: the hand-off's memory ordering is relaxed (the writer can see "
     "the head advance and read a slot whose contents have not arrived yet)",
     "qnx/latch_slog.c",
     [("memory_order_release", "memory_order_relaxed", "all")]),

    ("SLOG-1: the hand-off from the safety core takes a MUTEX (a mutex on "
     "the safety core is a priority-inversion hazard: the platform promotes "
     "the writer to the safety core's priority while it holds the mutex)",
     "qnx/latch_slog.c",
     [("static atomic_ulong g_slog_dropped;",
       "static atomic_ulong g_slog_dropped;\n"
       "static pthread_mutex_t g_slog_lock = PTHREAD_MUTEX_INITIALIZER;"),
      ("    g_slog_handoff[head % LATCH_SLOG_HANDOFF_SLOTS].event = event;",
       "    pthread_mutex_lock(&g_slog_lock);\n"
       "    g_slog_handoff[head % LATCH_SLOG_HANDOFF_SLOTS].event = event;"),
      ("    atomic_store_explicit(&g_slog_head, head + 1ul, "
       "memory_order_release);\n"
       "    return true;",
       "    atomic_store_explicit(&g_slog_head, head + 1ul, "
       "memory_order_release);\n"
       "    pthread_mutex_unlock(&g_slog_lock);\n"
       "    return true;")]),

    ("SLOG-1: the drop counter's DECLARATION leaves the header (a dropped "
     "hand-off that cannot be COUNTED is a silent lie)",
     "qnx/latch_slog.h",
     [("unsigned long latch_slog_dropped_count(void);",
       "/* MUTATION: the drop counter's declaration is gone. */")]),

    ("SLOG-1: the drop counter's DEFINITION leaves the module (the header's "
     "declaration becomes a promise with no implementation)",
     "qnx/latch_slog.c",
     [("unsigned long latch_slog_dropped_count(void) {\n"
       "    return (unsigned long)atomic_load_explicit(&g_slog_dropped,\n"
       "                                                memory_order_relaxed);\n"
       "}",
       "/* MUTATION: the drop counter's definition is gone. */")]),

    # ===================== STARV-1: THE DIAGNOSIS NAMES THE CAUSE =========
    #
    # THIS FAMILY IS THE PROOF THAT THE DIAGNOSIS GATE CAN FAIL.
    #
    # The defect is MEASURED, not imagined.  On 2026-12-04, on this
    # workstation, with ONE tree changed and nothing else:
    #
    #   * the supervisor's worst decision latency was 1 453 696 ns -- INSIDE
    #     the SIGNED dead-man window of 2 000 000 ns -- and the session came
    #     back 84 / 8 / 74 instead of the designed 84 / 12 / 7;
    #   * the diagnosis had TWO cases, and the second one read "inside the
    #     window" as "the guest is at fault".
    #
    # The cause turned out to be the ENVIRONMENT -- the host's own timing --
    # and it was established by a CONTROL rather than by a diagnosis: the
    # known-good tree `dce5514` was built fresh and run through THIS tool
    # on this host, and it failed with the IDENTICAL signature, so neither
    # the guest policy nor the supervisor's tree was the cause.  The
    # original AGENTS.md 4x matrix blamed the supervisor's `slog2` write and
    # was WRONG; it was corrected on 2026-12-04 (see
    # `docs/evidence/resolution/07-slog2-blame-is-the-host.txt`).  The
    # reason the A/B took a whole day is that the diagnosis was not
    # trusted.  **A DIAGNOSIS THAT SENDS THE READER TO THE WRONG TREE COSTS
    # MORE THAN NO DIAGNOSIS AT ALL.**
    #
    # So the diagnosis has THREE cases now, and the archive proves all three
    # against REAL sessions: `04-run3-no-guest-pacing.txt` (a worst decision
    # latency of 3 487 616 ns -- above the window), `02-run1-51-envelope-
    # vetoes.txt` (712 528 ns -- inside it -- and the counters carry the
    # RETRACTION signature), and a session one frame short of the designed
    # count.
    #
    # NINE mutations, one per rule the gate checks:
    #
    #   * the retraction predicate's proposal clause is INVERTED;
    #   * the retraction predicate's proposal clause is DROPPED;
    #   * the retraction predicate's wire-fault clause is LOOSENED;
    #   * the retraction predicate's veto clause is LOOSENED;
    #   * the delivery branch's predicate is called with the WRONG argument;
    #   * the host branch's bound is DOUBLED;
    #   * the harness's delivery branch becomes UNREACHABLE;
    #   * the harness's delivery wording BLAMES THE GUEST;
    #   * the capture stops using the shared counter PARSER.

    ("STARV-1: the retraction predicate's proposal clause is INVERTED, so a "
     "session in which the guest did NOT send every frame is called a "
     "retraction and the guest is exonerated",
     "tools/capture_evidence.py",
     [('m["proposals"] == e["proposals"]',
       'm["proposals"] != e["proposals"]')]),

    ("STARV-1: the retraction predicate's proposal clause is DROPPED, so a "
     "session in which the guest withheld frames is called a retraction and "
     "the guest is exonerated",
     "tools/capture_evidence.py",
     [('    return (m["proposals"] == e["proposals"]\n'
       '            and m["wire_faults"] < e["wire_faults"]\n'
       '            and m["envelope_vetoes"] > e["envelope_vetoes"])',
       '    return (m["wire_faults"] < e["wire_faults"]\n'
       '            and m["envelope_vetoes"] > e["envelope_vetoes"])')]),

    ("STARV-1: the retraction predicate's wire-fault clause is LOOSENED, so a "
     "session in which NO frame was reclassified -- the guest simply asked "
     "for forbidden motion -- is called a retraction",
     "tools/capture_evidence.py",
     [('m["wire_faults"] < e["wire_faults"]',
       'm["wire_faults"] <= e["wire_faults"]')]),

    ("STARV-1: the retraction predicate's veto clause is LOOSENED, so a "
     "session in which NO spurious RATE veto appeared is called a retraction",
     "tools/capture_evidence.py",
     [('m["envelope_vetoes"] > e["envelope_vetoes"]',
       'm["envelope_vetoes"] >= e["envelope_vetoes"]')]),

    ("STARV-1: the delivery branch's predicate is called with the WRONG "
     "argument, so the retraction branch never fires and every late "
     "delivery is blamed on the guest",
     "tools/capture_evidence.py",
     [("if session_was_retracted(measured, expected):",
       "if session_was_retracted(measured, measured):")]),

    ("STARV-1: the host branch's bound is DOUBLED, so a session whose "
     "supervisor was descheduled for 3 487 616 ns is no longer called a "
     "host-starved one -- and the UPSTREAM cause is reported as the "
     "symptom",
     "tools/capture_evidence.py",
     [("if worst_ns > window_ns:", "if worst_ns > window_ns * 2:")]),

    ("STARV-1: the harness's delivery branch becomes UNREACHABLE, so a "
     "session whose frames arrived late is reported without any attribution "
     "at all",
     "tools/verify_qemu_aarch64.py",
     [('elif diagnosis.startswith("THE GUEST\'S FRAMES DID NOT REACH THE '
       'SUPERVISOR"):',
       'elif diagnosis.startswith("THE GUEST\'S FRAMES DID NOT REACH THE '
       'SUPERVISORX"):')]),

    ("STARV-1: the harness's delivery wording BLAMES THE GUEST, which is the "
     "defect the two-case diagnosis had: the guest sent every frame the "
     "policy designs",
     "tools/verify_qemu_aarch64.py",
     [("This is NOT a guest defect: the guest sent every frame the ",
       "This is a real defect in the GUEST's frame stream, and it must be "
       "fixed in the guest policy: the guest sent every frame the ")]),

    ("STARV-1: the capture stops using the shared counter PARSER and "
     "answers the question with a second one, so the capture's verdict and "
     "its diagnosis can disagree about what the session's counters were",
     "tools/capture_evidence.py",
     [("    got = measured_session_signature(status_text)",
       "    got = {}\n"
       "    for _key, _pattern in ((\"proposals\", r\"Proposals Received\\s*"
       ":\\s*(\\d+)\"),\n"
       "                         (\"wire_faults\", r\"Wire Faults Caught\\s*"
       ":\\s*(\\d+)\"),\n"
       "                         (\"envelope_vetoes\", r\"Envelope Vetoes\\s*"
       ":\\s*(\\d+)\")):\n"
       "        _m = re.search(_pattern, status_text)\n"
       "        got[_key] = int(_m.group(1)) if _m else None",
       # "all", BECAUSE THE GATE IS A SUBSTRING TEST OVER THE WHOLE FILE.
       # The shared parser is called at TWO sites -- the quarantine's
       # verdict and the on-target scenario's own comparison -- and the
       # gate asks whether the call text occurs ANYWHERE in this file, so
       # replacing one site would leave the other satisfying it.  The
       # mutation has to model its own label: the capture stops using the
       # parser AT ALL.  (Measured 2026-12-05: with the default count of 1
       # the battery reported SKIP -- the anchor occurs 2 times -- and a
       # SKIP is a hole in the proof, not a pass.)
       "all")]),

    # ---------------------------------------------------------------------
    # QUAR-1: THE QUARANTINE RULE, AND THE PRODUCER'S WITHDRAWAL BANNER
    # ---------------------------------------------------------------------
    #
    # THE DEFECT IS MEASURED, NOT IMAGINED.  The archive's rule used to
    # read "no file under docs/evidence/on-target/FAILED/ may report
    # VERIFY_RC=0", on the reasoning that a passing capture must not be
    # quarantined as a failure.  But it used the VERIFIER's verdict as a
    # proxy for the CAPTURE's verdict, and the capture tool says in its
    # own source that the proxy is invalid: "A PASSING VERIFICATION IS
    # NOT THE SAME AS A MEANINGFUL SESSION.  The verifier checks the
    # supervisor's invariants, and it passes on a session in which the
    # supervisor failed closed early and vetoed most of the guest's
    # frames."
    #
    # So the old rule fired on EVERY legitimate quarantine of a starved
    # session -- the five verifier invariants passed, the session's
    # signature did not -- and it turned the archive RED every time the
    # capture tool correctly REFUSED to publish.  A gate that fires on
    # the correct behaviour has to be turned off, and then it is not a
    # gate at all.
    #
    # THE CORRECTION IS DERIVED, NOT PARSED OUT OF A STRING.  The
    # capture's verdict is the family's own SESSION SIGNATURE -- the
    # guest's designed frame count, wire-fault count and envelope-veto
    # count -- read with the capture tool's OWN parser and compared with
    # the guest policy's OWN designed signature.  The `VERIFY_RC=0`
    # signal survives only as a FALLBACK, for a family whose signature
    # cannot be decided at all: there the capture's verdict is UNKNOWN,
    # and an unknown verdict cannot excuse a family that claims to have
    # passed.
    #
    # THE RULE IS PROVED NON-VACUOUS IN BOTH DIRECTIONS, because the old
    # rule's defect was exactly that it fired on the wrong side of the
    # DECIDED/UNDECIDED boundary:
    #
    #   * a DECIDED family (FAILED by signature) that ALSO carries
    #     `VERIFY_RC=0` -- which is what a starved session really looks
    #     like -- must NOT trip the fallback;
    #   * an UNDECIDED family that carries `VERIFY_RC=0` MUST trip it.
    #
    # AND THE PRODUCER-SIDE BANNER RULE IS PROVED THE SAME WAY, in the
    # direction each half points: an ARTEFACT must carry the marker in
    # its own first 12 lines, and a SIDECAR must NOT -- a sidecar is
    # METADATA about an artefact, and a withdrawal notice is not a
    # digest, so a stamped sidecar no longer hashes the artefact it
    # names.
    #
    # The mutations below take the rule apart in TEN places:
    #
    #   * the derived verdict's PASSED branch is INVERTED, so a good
    #     capture is called a failed one;
    #   * a MISSING counter is read as a measurement of zero, so a
    #     report that says nothing is called a FAILED capture;
    #   * the gate's UNDECIDED guard on the fallback is DROPPED, so the
    #     fallback fires on the decided families it exists not to fire on;
    #   * the fallback's `VERIFY_RC=0` search is BROKEN, so it cannot
    #     fire on the case it exists for;
    #   * the gate's own DECISION stops reporting a passing capture;
    #   * the banner rule stops requiring the marker on an ARTEFACT;
    #   * the banner rule stops forbidding the marker on a SIDECAR;
    #   * the PRODUCER stops stamping the banner;
    #   * the PRODUCER stamps the banner into the SIDECAR as well; and
    #   * the producer's marker drifts onto a SECOND spelling, so the
    #     two quarantine homes tell the reader two different things.

    ("QUAR-1: the derived capture verdict's PASSED branch is INVERTED, so a "
     "quarantined family that carries the guest policy's DESIGNED signature "
     "is judged a FAILED capture and the gate can no longer catch a good "
     "capture that was quarantined",
     "tools/capture_evidence.py",
     [("    if all(got[k] == expected[k] for k in expected):\n"
       "        return \"PASSED\"",
       "    if all(got[k] == expected[k] for k in expected):\n"
       "        return \"FAILED\"")]),

    ("QUAR-1: a status report that carries only SOME of the counters is read "
     "as a FAILED capture instead of an UNDECIDED one, so 'the report does "
     "not carry this counter' and 'the counter is zero' become the same fact",
     "tools/capture_evidence.py",
     [("    if any(got.get(k) is None for k in expected):\n"
       "        return \"UNDECIDED\"",
       "    if any(got.get(k) is None for k in expected):\n"
       "        return \"FAILED\"")]),

    ("QUAR-1: the `VERIFY_RC=0` fallback loses its UNDECIDED guard, so it "
     "fires on a DECIDED family -- which is exactly the old rule's defect: a "
     "starved session carries a PASSING VERIFIER verdict and a FAILING "
     "SESSION signature, and quarantining it is CORRECT",
     "tools/consistency_check.py",
     [("    if verdict != \"UNDECIDED\":\n"
       "        return None\n"
       "    return _quarantine_family_claims_passing_verification(failed_dir, ts, files)",
       "    return _quarantine_family_claims_passing_verification(failed_dir, ts, files)")]),

    ("QUAR-1: the fallback's `VERIFY_RC=0` search is BROKEN, so the fallback "
     "cannot fire on the UNDECIDED family it exists for -- and a family whose "
     "capture verdict cannot be decided is accepted as a failure",
     "tools/consistency_check.py",
     [("        if re.search(r\"VERIFY_RC=0\", txt):",
       "        if re.search(r\"VERIFY_RC=9\", txt):")]),

    ("QUAR-1: the gate's own DECISION stops reporting a PASSING capture as a "
     "problem, so the branch that catches a good capture that was quarantined "
     "becomes dead code",
     "tools/consistency_check.py",
     [("    if verdict == \"PASSED\":\n"
       "        return (\"is a PASSING capture",
       "    if verdict == \"FAILED\":\n"
       "        return (\"is a PASSING capture")]),

    ("QUAR-1: the withdrawal-banner rule stops requiring the marker in an "
     "ARTEFACT's own first lines, so a quarantined artefact that can be "
     "opened on its own reads like a live measurement",
     "tools/consistency_check.py",
     [("        if marker not in head:\n"
       "            problems.append(",
       "        if False:\n"
       "            problems.append(")]),

    ("QUAR-1: the withdrawal-banner rule stops forbidding the marker in a "
     "SIDECAR, so a sidecar that carries a withdrawal notice -- and so no "
     "longer hashes the artefact it names -- passes",
     "tools/consistency_check.py",
     [("            if marker in body:\n"
       "                problems.append(\n"
       "                    \"the SIDECAR %s carries",
       "            if False:\n"
       "                problems.append(\n"
       "                    \"the SIDECAR %s carries")]),

    ("QUAR-1: the producer stops stamping the withdrawal banner, so a "
     "quarantined capture is moved into FAILED/ and reads like a live "
     "measurement when it is opened on its own",
     "tools/capture_evidence.py",
     [("            f.write(\"\\n\".join(banner_lines) + body)",
       "            f.write(body)")]),

    ("QUAR-1: the producer stamps the withdrawal banner into the SIDECAR as "
     "well, so the sidecar no longer hashes the artefact it names and the "
     "archive's own integrity story breaks on the file that carries it",
     "tools/capture_evidence.py",
     [("        if fn.endswith(\".sha256\"):\n"
       "            continue\n"
       "        path = os.path.join(failed_dir, fn)",
       "        path = os.path.join(failed_dir, fn)")]),

    ("QUAR-1: the producer's withdrawal marker drifts onto a SECOND spelling, "
     "so the two quarantine homes -- the hand-retired one and the tool's own "
     "-- tell the reader two different things",
     "tools/capture_evidence.py",
     [("QUARANTINE_BANNER = \"WITHDRAWN -- NOT EVIDENCE\"",
       "QUARANTINE_BANNER = \"WITHDRAWN - NOT EVIDENCE\"")]),

    # ===================== P9-1: THE BEAT -> ARTEFACT MAP ==================
    #
    # THIS FAMILY IS THE PROOF THAT THE DEMO-MAP GATE CAN FAIL.
    #
    # THE DEFECT IS MEASURED, NOT IMAGINED.  When this gate was written, two
    # of the video's twelve beats -- the wire-conformance sweep and the
    # event-chain replay -- had NO archived transcript of their own.  Both
    # were run by `qnx/Makefile` (`latch-wire-conformance-check` and
    # `gov-replay-check`), and NEITHER was captured: the video showed output
    # the archive did not contain, and the archive did not contain the
    # output the video showed.  **A beat nobody can check is a beat that is
    # only asserted.**
    #
    # The fix has two halves.  The capture tool now writes the VERIFICATION
    # CHAIN -- `docs/evidence/governor/governor-verification-chain.txt` --
    # carrying both commands' transcripts, the HEAD commit and the SHA-256 of
    # every input that ran, with a "WHAT THIS DOES NOT PROVE" block.  And the
    # demo script now carries a BEAT -> ARTEFACT MAP whose anchors the
    # consistency checker verifies against the archive's own bytes.
    #
    # THE GATE HAS SEVEN RULES, AND THIS FAMILY TAKES EACH OF THEM APART:
    #
    #   R1  exactly one map row per storyboard segment;
    #   R2  the named artefact exists under `docs/evidence/`;
    #   R3  the named artefact -- AND, for a stable pointer, the transcript
    #       the pointer resolves to -- is named in the archive INDEX's file
    #       tree;
    #   R4  the row's anchor occurs in the artefact's BYTES;
    #   R5  an `output` beat's anchor also occurs in its own storyboard row;
    #   R6  a `claim` beat quotes no output line and no multi-word command;
    #   R7  every `[`-prefixed line the storyboard puts on screen occurs in
    #       the named artefact.
    #
    # THE MUTATIONS ARE TEN.  Seven of them break the DOCUMENT -- a deleted
    # row, a duplicated row, a row that names an artefact that is not there,
    # an anchor the artefact does not contain, an output row whose anchor its
    # own storyboard row does not carry, an output row relabelled a claim,
    # and a line the storyboard puts on screen that the archive does not
    # contain -- and three break the CHECKER, one of which is the EXACT bug
    # this gate was written against: a pointer's resolved path computed
    # against the REPOSITORY root instead of the ARCHIVE root, which
    # produced `../../on-target/...` and made a good pointer look unindexed.
    #
    # The map table's rows are deliberately NOT bolded: the storyboard parser
    # collects the `| **` rows, so a bolded map row would be counted as a
    # storyboard segment, and the narration gate would count its words.

    ("P9-1: a storyboard segment loses its map row, so one beat of the video "
     "names no archived artefact at all -- a beat nobody can check",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("| Event replay | 2:40 \u2013 2:59 | `governor/governor-verification-chain.txt` | output | `[GOV_REPLAY_TEST] ALL TESTS PASSED` |",
       "")]),

    ("P9-1: a storyboard segment is mapped TWICE, so the map names two "
     "artefacts for one beat and no decision about which one the video shows",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("| Attack A1 | 1:12 \u2013 1:27 | `governor/governor-host-sim.txt` | output | `[ATTACK A1 VERDICT] PASS` |",
       "| Attack A1 | 1:12 \u2013 1:27 | `governor/governor-host-sim.txt` | output | `[ATTACK A1 VERDICT] PASS` |\n"
       "| Attack A1 | 1:12 \u2013 1:27 | `governor/governor-host-sim.txt` | output | `[ATTACK A1 VERDICT] PASS` |")]),

    ("P9-1: a map row names an archived artefact that does not exist, so the "
     "beat shows output the archive does not contain",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("| Wire conformance | 0:48 \u2013 1:00 | `governor/governor-verification-chain.txt` | output | `make -C qnx latch-wire-conformance-check` |",
       "| Wire conformance | 0:48 \u2013 1:00 | `governor/governor-verification-chain-missing.txt` | output | `make -C qnx latch-wire-conformance-check` |")]),

    ("P9-1: the archive index's file tree stops naming the DIRECTORY a file "
     "lives in, so every nested artefact becomes unfindable and the map's "
     "artefacts are all reported as unindexed",
     "tools/consistency_check.py",
     [("        parent = stack[-1][1] if stack else \"\"",
       "        parent = \"\"")]),

    ("P9-1: the stable pointer's resolved transcript is computed against the "
     "REPOSITORY root instead of the ARCHIVE root -- the exact bug this gate "
     "was written against -- so the pointer's own target reads as unindexed",
     "tools/consistency_check.py",
     [("    resolved_rel = os.path.relpath(resolved, ev_root).replace(os.sep, \"/\")",
       "    resolved_rel = os.path.relpath(resolved, REPO_ROOT).replace(os.sep, \"/\")")]),

    ("P9-1: a map row's anchor is a string the artefact does not contain, so "
     "the video shows a line the archive does not have",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("| Title card | 0:00 \u2013 0:13 | `on-target/CURRENT-SESSION.txt` | claim | `Proposals Received` |",
       "| Title card | 0:00 \u2013 0:13 | `on-target/CURRENT-SESSION.txt` | claim | `Proposals Received (never printed)` |")]),

    ("P9-1: an `output` beat's anchor is not in its OWN storyboard row, so the "
     "script and the archive disagree about what is on screen",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("| Wire conformance | 0:48 \u2013 1:00 | `governor/governor-verification-chain.txt` | output | `make -C qnx latch-wire-conformance-check` |",
       "| Wire conformance | 0:48 \u2013 1:00 | `governor/governor-verification-chain.txt` | output | `python3 tools/gov_replay_hardening_test.py` |")]),

    ("P9-1: an `output` beat is relabelled a `claim`, which downgrades a real "
     "output check to a phrase match -- the row's own storyboard quotes the "
     "line the video puts on screen",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("| Attack A1 | 1:12 \u2013 1:27 | `governor/governor-host-sim.txt` | output | `[ATTACK A1 VERDICT] PASS` |",
       "| Attack A1 | 1:12 \u2013 1:27 | `governor/governor-host-sim.txt` | claim | `[ATTACK A1 VERDICT] PASS` |")]),

    ("P9-1: the storyboard puts a line on screen that the named artefact does "
     "not contain, so a judge looking for it in the archive finds nothing",
     "docs/DEMO_VIDEO_SCRIPT.md",
     [("The medical scenario prints: `[GOVERNOR_SCENARIO_7] PASS: medical DOSE fault holds the plant` |",
       "The medical scenario prints: `[GOVERNOR_SCENARIO_7] PASS: medical DOSE fault holds the plant` and `[the syringe stayed at zero]` |")]),

    ("P9-1: the anchor check compares the anchor against the artefact's NAME "
     "instead of the artefact's BYTES, so the check degenerates into a "
     "tautology about the file path",
     "tools/consistency_check.py",
     [("        if anchor not in text:",
       "        if anchor not in artefact:")]),

    # ===================== SLOG2-1: THE ARCHIVED LIVE CHANNEL ==================
    #
    # THIS FAMILY IS THE PROOF THAT THE SLOG2 ARCHIVE GATE CAN FAIL.
    #
    # THE DEFECT IS MEASURED, NOT IMAGINED.  The repository shipped
    # `slogger2`, `slog2info` and the security policy that allows the
    # channel, and the review of 2026-11-30 found that the claim "an
    # operator can attach to the supervisor's live diagnostic stream" had
    # NEVER been demonstrated on a target.  The module now exists and
    # `make -C qnx verify-slog2-qemu` proves the claim -- but its transcript
    # landed in the BUILD directory, which is gitignored, so the ARCHIVE held
    # no slog2 evidence at all: **a proof a judge cannot read is not a proof.**
    # The capture tool now writes the transcript and the report into
    # `docs/evidence/governor/`, and the consistency gate checks the pair
    # against the VERIFIER'S OWN SOURCE.
    #
    # WHY THIS FAMILY ATTACKS THE DERIVATIONS AND THE RULES, AND NOT THE
    # ARCHIVE'S BYTES.  The archive's own bytes are protected by the bundle
    # gate (A03 / EVD-1), which runs BEFORE this gate and fails on the first
    # byte that does not match its detached hash.  A mutation of an archived
    # file would therefore be caught there and would prove nothing about
    # gate 28.  What gate 28 owns is the DERIVATION -- the assertion set, the
    # sentinels, the needles and the marker all come out of the verifier's
    # source with `ast` -- and the RULES that read the archive against that
    # derivation.  So this family takes the derivation apart and takes the
    # rules apart, in the two producers and in the gate.
    #
    # THE MUTATIONS ARE SIXTEEN, and they fall into three groups:
    #
    #   * THREE break the CAPTURE's input binding: the capture stops naming
    #     the module, stops naming the verifier, or cuts the run's summary
    #     out at a marker the verifier does not print.  A capture that binds
    #     nothing, or that cuts the wrong block out of the shared stream,
    #     archives a THINNER record than it claims to be.
    #
    #   * FIVE break the VERIFIER's derived facts: the EPERM bit, the live
    #     event's token, one assertion's label, one sentinel's name, and the
    #     summary header.  The gate derives every one of them from the
    #     verifier's source, so a drift makes the archived bytes stop
    #     matching the run that produced them.
    #
    #   * EIGHT break the GATE's own rules: the whitespace squash that makes
    #     an 80-column console readable, the separation of the two windows,
    #     the digest binding, the PASS requirement, the assertion-set
    #     equality, the limits section, the commit provenance, and the
    #     summary marker.
    #
    # A NOTE ON WHAT THIS FAMILY DOES NOT PROVE.  The battery mutates ONE
    # file per mutation, so it cannot prove that gate 28 is still CALLED
    # from `main()` -- removing the call would leave the tree green and
    # there is no rule here that can catch it.  What the family does prove is
    # that every DERIVATION and every RULE inside the gate is load-bearing:
    # each mutation turns the good tree red, and the gate says WHICH part of
    # the proof broke.
    #
    # The gate ALSO carries its own non-vacuity proof
    # (`_verify_the_slog2_rule_is_non_vacuous()`), which exercises each rule
    # against synthetic text the gate itself built.  Three of the mutations
    # below are caught by THAT proof rather than by the rule they attack:
    # they stop a rule from RUNNING, and the proof notices that the rule can
    # no longer fail.  That is the intended behaviour -- a gate that can be
    # weakened without anybody noticing is not a gate.

    ("SLOG2-1: the capture stops binding the supervisor's diagnostic MODULE by "
     "digest, so the archived report claims to be about code it does not name",
     "tools/capture_evidence.py",
     [("    (\"qnx/latch_slog.c\", \"qnx/latch_slog.c\"),\n", "")]),

    ("SLOG2-1: the capture stops binding the VERIFIER by digest, so the report "
     "no longer names the run that produced it",
     "tools/capture_evidence.py",
     [("    (\"tools/verify_slog2_qemu.py\", \"tools/verify_slog2_qemu.py\"),\n",
       "")]),

    ("SLOG2-1: the capture cuts the verifier's summary out of the shared stream "
     "at a DIFFERENT marker, so it would cut the wrong block out of the run",
     "tools/capture_evidence.py",
     [("_SLOG2_SUMMARY_MARKER = \"=== QEMU AArch64 slog2 LIVE-FOLLOW Verification Summary ===\"",
       "_SLOG2_SUMMARY_MARKER = \"=== QEMU AArch64 slog2 LIVE FOLLOW Verification Summary ===\"")]),

    ("SLOG2-1: the verifier prints its summary under a DIFFERENT marker, so the "
     "capture's cut-point and the run's own header can no longer agree",
     "tools/verify_slog2_qemu.py",
     [("print(\"\\n=== QEMU AArch64 slog2 LIVE-FOLLOW Verification Summary ===\")",
       "print(\"\\n=== QEMU AArch64 slog2 LIVE FOLLOW Verification Summary ===\")")]),

    ("SLOG2-1: the verifier's EPERM BIT drifts, so the gate looks for a latch "
     "the supervisor never raises and the archived event stops matching",
     "tools/verify_slog2_qemu.py",
     [("NEEDLE_BIT = 0x0800", "NEEDLE_BIT = 0x0400")]),

    ("SLOG2-1: the verifier's live-event TOKEN drifts, so the gate cannot find "
     "the event the archived console actually carries",
     "tools/verify_slog2_qemu.py",
     [("NEEDLE_EVENT = \"event=fault-latched\"",
       "NEEDLE_EVENT = \"event=fault-observed\"")]),

    ("SLOG2-1: the verifier RENAMES one of its assertions, so the archived "
     "report asserts a check the source no longer makes",
     "tools/verify_slog2_qemu.py",
     [("            checks.append((\"the operator shell came up\", True))",
       "            checks.append((\"the operator shell responded\", True))")]),

    ("SLOG2-1: the verifier RENAMES one of its sentinels, so the console's two "
     "windows can no longer be located in the archived bytes",
     "tools/verify_slog2_qemu.py",
     [("\"LATCH_SLOG2_FOLLOWER_STARTED\", wait_s=10.0,",
       "\"LATCH_SLOG2_FOLLOWER_BEGUN\", wait_s=10.0,")]),

    ("SLOG2-1: the gate stops SQUASHING the console's whitespace, so the "
     "80-column wrap hides the refusal the proof is about",
     "tools/consistency_check.py",
     [("    squashed = re.sub(r\"\\s+\", \"\", console_text)",
       "    squashed = console_text")]),

    ("SLOG2-1: the negative control's window is the FIRST follower's window, so "
     "the 'no replay' check would be looking at the event's own delivery",
     "tools/consistency_check.py",
     [("    neg = (positions[\"negative_start\"], positions[\"negative_stop\"])",
       "    neg = (positions[\"positive_start\"], positions[\"positive_stop\"])")]),

    ("SLOG2-1: the gate stops requiring the report to bind an input by digest, "
     "so the archive's provenance becomes a decoration",
     "tools/consistency_check.py",
     [("    for rel in required:\n        if not re.search(re.escape(rel) +",
       "    for rel in required[:0]:\n        if not re.search(re.escape(rel) +")]),

    ("SLOG2-1: the gate stops requiring every archived verdict to be a PASS, so "
     "a report carrying a FAILING assertion would read as a proof",
     "tools/consistency_check.py",
     [("    failed = [label for verdict, label in verdicts if verdict == \"FAIL\"]",
       "    failed = []")]),

    ("SLOG2-1: the gate stops requiring the report to assert EVERY check the "
     "verifier makes, so a report that dropped an assertion would still pass",
     "tools/consistency_check.py",
     [("    missing = [l for l in labels if l not in asserted]",
       "    missing = []")]),

    ("SLOG2-1: the gate looks for a LIMITS section the producer does not write, "
     "so the archive's own statement of what it does not prove is not the one "
     "the gate reads",
     "tools/consistency_check.py",
     [("    if \"WHAT THIS DOES NOT PROVE\" not in verify_text:",
       "    if \"WHAT THIS DOES NOT PROVE (OR WHAT IT REALLY IS)\" not in verify_text:")]),

    ("SLOG2-1: the gate looks for a COMMIT line the producer does not write, so "
     "the capture's binding to this tree would stop being checked",
     "tools/consistency_check.py",
     [("    if not re.search(r\"Tree HEAD commit\\s*:\\s*[0-9a-fA-F]{40,64}\", verify_text):",
       "    if not re.search(r\"Tree HEAD (unrecorded)\\s*:\\s*[0-9a-fA-F]{40,64}\", verify_text):")]),

    ("SLOG2-1: the gate compares the archived summary marker against a "
     "SPELLING the producer does not use, so the report's own summary block "
     "stops matching the verifier's header",
     "tools/consistency_check.py",
     [("        \"summary_marker\": marker_v.strip(),",
       "        \"summary_marker\": marker_v.strip() + \" \",")]),

    ("SLOG2-1: the gate's own required-input derivation stops naming the "
     "VERIFIER, so the digest rule no longer binds the run that produced the "
     "archive",
     "tools/consistency_check.py",
     [("    required = [_SLOG2_VERIFIER_REL]\n",
       "    required = []\n")]),

    # ===================== PIN-1: THE HOST CPU SET ========================
    #
    # WHY THIS FAMILY EXISTS.  On 2026-12-05 the in-guest inference capture
    # failed TWICE, identically, because its verifier booted QEMU UNPINNED
    # while the on-target capture pinned its own.  An unpinned TCG emulator
    # lands its threads on the host's busiest cores; the guest policy's
    # heartbeat interval ramped from 13 supervisor ticks to 100, the signed
    # 100-tick lease expired, and the run failed.  Pinning the verifier's
    # QEMU to the SAME derived set made it pass.
    #
    # THE RULE: the host CPU set a TCG measurement is pinned to is ONE
    # derivation, and EVERY reader goes through ONE builder.  Two
    # derivations are two opinions nobody cross-checked, and the second one
    # is the one that is wrong when the host's core count changes.
    #
    # THE FAMILY HAS TWO HALVES, and the second half is the one that is
    # easy to forget.  The first half attacks the PRODUCER -- the shared
    # module and the readers -- and the gate's RULES catch them.  The
    # second half attacks the GATE ITSELF: a rule that has been weakened,
    # or a scan that has stopped RECOGNISING the defect it exists to find,
    # would leave a tree with no pinning at all looking green.  Those are
    # caught by the gate's own NON-VACUITY PROOF, which is called
    # UNCONDITIONALLY from the gate's body precisely so that a rule that
    # has stopped RUNNING is caught by the proof rather than by the rule.

    ("PIN-1: a reader defines its OWN COPY of the derivation, so the pin is "
     "two opinions and nobody cross-checked them",
     "tools/verify_governor_qemu.py",
     [("from host_cpus import qemu_command  # noqa: E402",
       "from host_cpus import qemu_command  # noqa: E402\n"
       "\n"
       "\n"
       "def capture_host_cpus():\n"
       "    \"\"\"A second opinion about the host's cores.\"\"\"\n"
       "    return \"0-3\"\n")]),

    ("PIN-1: a reader names the `taskset` command itself, so it builds a pin "
     "of its own instead of going through the one builder",
     "tools/verify_fb_qemu.py",
     [("from host_cpus import qemu_command  # noqa: E402",
       "from host_cpus import qemu_command  # noqa: E402\n"
       "\n"
       "# The pin, spelled out again:\n"
       "_TASKSET = \"taskset\"\n")]),

    ("PIN-1: the builder pins the QEMU to a LITERAL CPU list instead of the "
     "derived one, so the report names a set the measurement did not use",
     "tools/host_cpus.py",
     [("    return [\"taskset\", \"-c\", capture_host_cpus()] + [qemu] + [str(a) for a in args]",
       "    return [\"taskset\", \"-c\", \"0-3\"] + [qemu] + [str(a) for a in args]")]),

    ("PIN-1: the builder returns the bare QEMU command, so the emulator "
     "floats across the host's cores and the measurement depends on the "
     "host's scheduler",
     "tools/host_cpus.py",
     [("    return [\"taskset\", \"-c\", capture_host_cpus()] + [qemu] + [str(a) for a in args]",
       "    return [qemu] + [str(a) for a in args]")]),

    ("PIN-1: the module IGNORES the override, so a reader on a machine whose "
     "housekeeping cores matter cannot move the measurement at all",
     "tools/host_cpus.py",
     [("    override = os.environ.get(OVERRIDE_ENV, \"\").strip()\n"
       "    if override:\n"
       "        return override\n",
       "    override = os.environ.get(OVERRIDE_ENV, \"\").strip()\n"
       "    if override:\n"
       "        override = \"\"\n")]),

    ("PIN-1: the module stops dropping the TWO LOWEST host CPUs, so the "
     "emulator is pinned onto the cores that carry the kernel's own "
     "housekeeping",
     "tools/host_cpus.py",
     [("    if len(allowed) > 3:\n"
       "        allowed = allowed[2:]\n",
       "    if len(allowed) > 3:\n"
       "        allowed = allowed\n")]),

    ("PIN-1: the module stops REFUSING to build a command when `taskset` is "
     "missing, so a measurement whose QEMU silently ran unpinned looks like "
     "a measurement",
     "tools/host_cpus.py",
     [("    if shutil.which(\"taskset\") is None:\n",
       "    if False:\n")]),

    ("PIN-1: the module stops exporting the builder, so every reader's "
     "import is a lie -- and the tree's EARLIER gate, which imports the "
     "module to derive the guest policy's designed signature, notices it "
     "FIRST",
     "tools/host_cpus.py",
     [("def qemu_command(qemu, args):\n",
       "def qemu_command_v2(qemu, args):\n")]),

    ("PIN-1: a reader CALLS the builder without IMPORTING it, which fails at "
     "run time with a NameError in the middle of a five-minute capture",
     "tools/capture_evidence.py",
     [("from host_cpus import capture_host_cpus, qemu_command  # noqa: E402,F401",
       "from host_cpus import capture_host_cpus  # noqa: E402,F401")]),

    ("PIN-1: a reader stops going THROUGH the builder, so its QEMU is not "
     "pinned to the derived set",
     "tools/verify_latency_qemu.py",
     [("    cmd = qemu_command(qemu, [\"-M\", \"virt,virtualization=on,gic-version=2\",\n",
       "    cmd = [qemu, \"-M\", \"virt,virtualization=on,gic-version=2\",\n"),
      ("                              \"-serial\", \"mon:stdio\", \"-kernel\", str(ifs)])\n",
       "                              \"-serial\", \"mon:stdio\", \"-kernel\", str(ifs)]\n")]),

    # --- the GATE'S OWN RULES, weakened ----------------------------------
    #
    # These ten are caught by the gate's own NON-VACUITY PROOF, not by the
    # rule they attack: they stop a rule from RUNNING, and the proof is
    # what notices that the rule can no longer fail.

    ("PIN-1: the gate's own obligation derivation is neutered, so an EMPTY "
     "set of readers passes every rule below it",
     "tools/consistency_check.py",
     [("    rels.append(\"tools/capture_evidence.py\")\n"
       "    return rels\n",
       "    return []\n")]),

    ("PIN-1: the gate stops requiring every reader to IMPORT the builder, so "
     "a reader can call it unbound",
     "tools/consistency_check.py",
     [("        if _PIN_BUILDER not in imported:\n",
       "        if False:\n")]),

    ("PIN-1: the gate stops requiring every reader to CALL the builder, so a "
     "reader can stop pinning its QEMU",
     "tools/consistency_check.py",
     [("        calls = (facts.get(\"obligation_calls\") or {}).get(rel, 0)\n"
       "        if calls == 0:\n",
       "        calls = (facts.get(\"obligation_calls\") or {}).get(rel, 0)\n"
       "        if False:\n")]),

    ("PIN-1: the gate stops requiring a reader to build its pin through the "
     "shared builder",
     "tools/consistency_check.py",
     [("        own = (facts.get(\"obligation_own_taskset\") or {}).get(rel, 0)\n"
       "        if own:\n",
       "        own = (facts.get(\"obligation_own_taskset\") or {}).get(rel, 0)\n"
       "        if False:\n")]),

    ("PIN-1: the gate's SCAN stops recognising a module that implements a pin "
     "of its own, so the scan finds nothing and the rule never fires",
     "tools/consistency_check.py",
     [("    names_command = _pin_literal_taskset_literals(tree) > 0\n"
       "    defines_copy = _pin_defines_copy(tree)\n"
       "    return names_command, defines_copy\n",
       "    names_command = False\n"
       "    defines_copy = False\n"
       "    return names_command, defines_copy\n")]),

    ("PIN-1: the gate's literal-list PATTERN stops matching a literal host "
     "CPU list, so the rule that forbids one forbids nothing",
     "tools/consistency_check.py",
     [("_PIN_LITERAL_LIST_RE = re.compile(r\"taskset\\s+-c\\s+[\\d]+(?:[,-][\\d]+)*\")",
       "_PIN_LITERAL_LIST_RE = re.compile(r\"taskset\\s+-c\\s+[x]+(?:[,-][x]+)*\")")]),

    ("PIN-1: the gate's probe stops checking that the builder PREFIXES the "
     "pin, so an unpinned command looks correct",
     "tools/consistency_check.py",
     [("    pinned = (len(cmd) >= 4 and cmd[0] == \"taskset\" and cmd[1] == \"-c\")\n",
       "    pinned = True\n")]),

    ("PIN-1: the gate's probe stops checking that the builder REFUSES "
     "without `taskset`, so a measurement that silently ran unpinned looks "
     "correct",
     "tools/consistency_check.py",
     [("    if not probe.get(\"closed\"):\n",
       "    if False:\n")]),

    ("PIN-1: the gate's probe EXPECTATION for the dropped CPUs drifts, so the "
     "gate stops noticing that the two lowest cores were pinned",
     "tools/consistency_check.py",
     [("    if probe.get(\"dropped\") != \"2-4\":\n",
       "    if probe.get(\"dropped\") != \"0-4\":\n")]),

    ("PIN-1: the gate's ARCHIVE rule drifts, so the archived report stops "
     "having to name the CPU set its measurement ran on",
     "tools/consistency_check.py",
     [("    match = re.search(r\"^Host CPU set\\s*:\\s*(.*)$\", infer_text, re.M)\n",
       "    match = re.search(r\"^Host CPU Set\\s*:\\s*(.*)$\", infer_text, re.M)\n")]),

    # --- ONE MUTATION PER REMAINING RULE -------------------------------
    #
    # The rules above are the ones the family already covered.  These are
    # the rest, and they are here because the gate's own proof is now
    # SENSITIVE TO EACH RULE INDIVIDUALLY: every rule reports a stable
    # CODE, and the proof demands the SPECIFIC code for each synthetic
    # tree.  A rule that is neutered therefore loses its code, the proof
    # for that rule fails, and the gate says so -- which is the property
    # this batch exists to prove.
    #
    # The codes are what make this work.  Before the codes, the proof
    # asked "did the rule produce SOME problem?", and a rule swapped for
    # a DIFFERENT rule still produced a problem -- so the proof was
    # satisfied and the mutation survived.  The mutation battery found
    # that hole in the probe's prefix check; the codes close it for every
    # rule at once.

    ("PIN-1: the gate stops noticing that the shared module is MISSING, so a "
     "tree with no derivation at all passes every rule below it",
     "tools/consistency_check.py",
     [("    if not facts.get(\"module_exists\"):\n",
       "    if False:\n")]),

    ("PIN-1: the gate stops noticing that the shared module does not DEFINE "
     "the derivation, so the set a measurement is pinned to has no owner",
     "tools/consistency_check.py",
     [("        if \"def capture_host_cpus(\" not in module_text:\n",
       "        if False:\n")]),

    ("PIN-1: the gate stops noticing that a reader does not read the shared "
     "derivation AT ALL, so a QEMU that floats across the host's cores "
     "looks like a measurement",
     "tools/consistency_check.py",
     [("        if \"capture_host_cpus\" not in imported and \\\n"
       "                \"qemu_command\" not in imported:\n",
       "        if False:\n")]),

    ("PIN-1: the gate stops noticing a SECOND implementation that does BOTH, "
     "so the worst version of the defect slips through",
     "tools/consistency_check.py",
     [("        if names_command and defines_copy:\n",
       "        if False:\n")]),

    ("PIN-1: the gate stops noticing a SECOND implementation that names the "
     "`taskset` command, so a second pin of its own looks like no pin",
     "tools/consistency_check.py",
     [("        elif names_command:\n",
       "        elif False:\n")]),

    ("PIN-1: the gate stops noticing a SECOND implementation that defines its "
     "own COPY of the derivation, so the second opinion looks like no "
     "second opinion",
     "tools/consistency_check.py",
     [("        else:\n"
       "            problems.append(\n"
       "                (_PIN_CODE_COPY_DERIVATION,\n",
       "        elif False:\n"
       "            problems.append(\n"
       "                (_PIN_CODE_COPY_DERIVATION,\n")]),

    ("PIN-1: the gate stops noticing a LITERAL host CPU list recommended to a "
     "reader, so a list of one machine's cores looks portable",
     "tools/consistency_check.py",
     [("    for rel, hits in facts.get(\"literal_list_sites\") or []:\n",
       "    for rel, hits in ():\n")]),

    ("PIN-1: the gate's probe stops noticing that the PIN and the DERIVATION "
     "disagree, so the report can name a set the measurement did not use",
     "tools/consistency_check.py",
     [("        if len(cmd) > 2 and cmd[2] != probe.get(\"derived\"):\n",
       "        if False:\n")]),

    ("PIN-1: the gate's probe stops noticing that the QEMU BINARY is not "
     "after the pin, so a command that pins nothing looks pinned",
     "tools/consistency_check.py",
     [("        if len(cmd) > 3 and cmd[3] != \"qemu-system-aarch64\":\n",
       "        if False:\n")]),

    ("PIN-1: the gate's probe stops noticing that the refusal without "
     "`taskset` is not LOUD, so a silent refusal looks like a refusal",
     "tools/consistency_check.py",
     [("    elif probe.get(\"closed_error\") not in (\"RuntimeError\", \"OSError\"):\n",
       "    elif False:\n")]),

    ("PIN-1: the gate's probe reports a MISLEADING code for the case where "
     "the probe could not run at all, so the proof for that branch asks "
     "about a rule that is not the one being claimed",
     "tools/consistency_check.py",
     [("    if probe is None:\n"
       "        return [(_PIN_PROBE_CODE_MALFORMED,\n",
       "    if probe is None:\n"
       "        return [(_PIN_PROBE_CODE_QUIET,\n")]),

    ("D-4: a SECOND video storyboard appears (two storyboards are two "
     "scripts, one of them stale, and an operator filming from the wrong "
     "file films a storyboard the code contradicts)",
     "docs/VIDEO_SCRIPT_AND_SUBMISSION.md",
     [("## Where everything went",
       "| **0:00 – 0:13**<br>*(13 sec)* | Stale copy | Stale copy | Stale copy |\n"
       "\n"
       "## Where everything went")]),
    ("D-4: a superseded video plan loses its SUPERSEDED banner (the "
     "canonical storyboard is derived from the documents themselves, so a "
     "stale copy that no longer says it is stale reads like the live one)",
     "docs/06_video_and_submission_plan.md",
     [("> [!NOTE]\n"
       "> **SUPERSEDED:** This legacy document has been consolidated into the "
       "authoritative 3-minute video storyboard:\n"
       "> **[`docs/DEMO_VIDEO_SCRIPT.md`](DEMO_VIDEO_SCRIPT.md)**\n"
       ">\n"
       "> Please refer to `docs/DEMO_VIDEO_SCRIPT.md` for the complete "
       "time-coded storyboard, narration script, visual layout, recording "
       "specification, submission timeline and pre-flight checklist.\n"
       ">\n"
       "> The **written** Devpost answers live in exactly one place — "
       "[`docs/DEVPOST_SUBMISSION.md`](DEVPOST_SUBMISSION.md) — and are not "
       "duplicated in the video plan.\n",
       "")]),

    ("D-10: the codelab names a `latchctl` verb the CLI does not have (the "
     "reader follows it literally and gets 'Unknown command')",
     "codelab/dead-mans-handle.md",
     [("latchctl events       # queries devctl 0x44",
       "latchctl dump-gov     # queries devctl 0x44")]),

    ("D-11: a quarantined artefact loses its inline withdrawal banner (the "
     "notice used to live in a README BESIDE it, so the artefact itself -- "
     "opened on its own, pasted into a review -- read like a live "
     "measurement)",
     "docs/evidence/quarantine/REJECTED-governor-LATENCY.md",
     [("> **WITHDRAWN -- NOT EVIDENCE.** This artefact is retained for audit history\n"
       "> only. Its figures were produced by a generator that inserted fixed values,\n"
       "> and its conclusions are unsupported. **Do not quote it, do not cite it, and\n"
       "> do not present it as a measurement.** The current, reproducible measurements\n"
       "> are named by the index at [`docs/evidence/README.md`](../README.md), which\n"
       "> also records this withdrawal.\n"
       "\n",
       "")]),

    ("D-11: the archival tool stops writing the inline banner (a re-run of "
     "the tool would then strip the banner the archived artefact carries)",
     "tools/quarantine_secpol_audit.py",
     # The marker occurs TWICE in the tool: in the assignment that names
     # it and in the banner text the tool writes.  BOTH have to change,
     # because the gate looks for the marker in the tool's own text -- a
     # mutation that only renamed the constant would leave the string in
     # the banner block and the gate would stay green.
     [("WITHDRAWN -- NOT EVIDENCE", "WITHDRAWN", "all")]),

    # ===================== THE PUBLISHER'S LIFETIME (C-3) ==============
    #
    # The publisher's mutex and condvar are PROCESS-LIFETIME objects: every
    # public entry point uses them, including the ones that run BEFORE the
    # publisher was started and the ones that run AFTER it was stopped.
    # `stop()` must not destroy them, and they must be initialised exactly
    # once.
    #
    # These mutations exist because the defect is INVISIBLE when the code
    # is RUN: on glibc the destroy of a normal mutex is very nearly a
    # no-op, so the host test passes either way.  The rule has to be
    # checked in the SOURCE, and that is what these mutations prove.

    ("C-3: the publisher destroys its mutex again (a publish after a stop, "
     "a status snapshot after a stop and a restart all lock it again, and "
     "POSIX leaves the behaviour UNDEFINED after a destroy)",
     "qnx/latch_feedback_pub.c",
     [("    if (g_pub.thread_valid) {\n"
       "        (void)pthread_join(g_pub.tid, NULL);\n"
       "        g_pub.thread_valid = 0;\n"
       "    }\n",
       "    if (g_pub.thread_valid) {\n"
       "        (void)pthread_join(g_pub.tid, NULL);\n"
       "        g_pub.thread_valid = 0;\n"
       "    }\n"
       "    (void)pthread_mutex_destroy(&g_pub.lock);\n")]),

    ("C-3: the publisher destroys its condvar again (the writer thread's "
     "timed wait and the stop signal both use it, and POSIX leaves the "
     "behaviour UNDEFINED after a destroy)",
     "qnx/latch_feedback_pub.c",
     [("    if (g_pub.thread_valid) {\n"
       "        (void)pthread_join(g_pub.tid, NULL);\n"
       "        g_pub.thread_valid = 0;\n"
       "    }\n",
       "    if (g_pub.thread_valid) {\n"
       "        (void)pthread_join(g_pub.tid, NULL);\n"
       "        g_pub.thread_valid = 0;\n"
       "    }\n"
       "    (void)pthread_cond_destroy(&g_pub.cond);\n")]),

    ("C-3: the primitives lose their exactly-once initialiser (a mutex "
     "that is re-initialised on every start is undefined behaviour, and a "
     "publish before the first start locks a mutex that was never "
     "initialised at all)",
     "qnx/latch_feedback_pub.c",
     [("static pthread_once_t g_pub_prim_once = PTHREAD_ONCE_INIT;",
       "static pthread_once_t g_pub_prim_once;")]),

    ("C-3: start() stops bringing the primitives up (the first start "
     "would then run on a mutex that was never initialised)",
     "qnx/latch_feedback_pub.c",
     [("    /* The primitives are initialised EXACTLY ONCE, for the process\n"
       "     * lifetime, and are never destroyed.  See the block above. */\n"
       "    fb_pub_primitives_ready();\n",
       "")]),

    ("C-3: the host test stops publishing WHILE THE PUBLISHER IS STOPPED "
     "(that publish takes the very mutex `stop()` must not have "
     "destroyed, so it is the path the lifetime rule exists to keep "
     "defined)",
     "qnx/latch_feedback_pub_test.c",
     [("        /* A publish after the stop is still REFUSED (and still counts as\n"
       "         * a refusal, not as a crash): it takes the same mutex. */\n"
       "        memset(&f, 0, sizeof(f));\n"
       "        if (latch_feedback_pub_publish(&f) != -EPERM) {\n"
       "            FAIL(\"the publisher accepted a frame after it was stopped\");\n"
       "        }\n",
       "")]),

    ("C-3: the host test stops RESTARTING the publisher (a restart re-uses "
     "the same mutex and condvar, and it is the path that re-initialised "
     "an already-initialised mutex before the lifetime rule was written)",
     "qnx/latch_feedback_pub_test.c",
     [("        if (latch_feedback_pub_start(g_node_path_2) != 0) {",
       "        if (0) {")]),


    # ------------------------------------------------------------------------
    # NEW-4: THE OPERATOR-HOLD COMMAND'S ORDER OF OPERATIONS
    # ------------------------------------------------------------------------
    #
    # `DCMD_LATCH_FORCE_HOLD` releases the operator's hold on the plant, and
    # it needs a snapshot of the supervisor's own state.  The old code
    # stored `operator_hold_locked = 0` FIRST and only THEN took the
    # snapshot, so a torn snapshot returned EBUSY with the hold ALREADY
    # RELEASED -- a fail-open on the error path, in two copies (the QNX
    # resource manager and the host simulation each had their own).
    #
    # The fix is ONE shared decision whose ORDER is inside the function, so
    # these mutations attack the order, the duplication and the proof.

    ("NEW-4: the shared decision WRITES the hold before it takes the "
     "snapshot (the old fail-open: a torn snapshot returned EBUSY with the "
     "operator's hold already released)",
     "qnx/latch_hold.h",
     [("    if (!snapshot(ctx, &before)) {\n"
       "        return false;\n"
       "    }\n"
       "\n"
       "    atomic_store_explicit(st->hold_locked,\n"
       "                          cmd->lock_hold ? 1u : 0u,\n"
       "                          memory_order_release);",
       "    atomic_store_explicit(st->hold_locked,\n"
       "                          cmd->lock_hold ? 1u : 0u,\n"
       "                          memory_order_release);\n"
       "\n"
       "    if (!snapshot(ctx, &before)) {\n"
       "        return false;\n"
       "    }")]),

    ("NEW-4: the shared decision IGNORES the snapshot's failure (a torn "
     "snapshot would be treated as a good one, and the release would be "
     "recorded against a rung nobody saw)",
     "qnx/latch_hold.h",
     [("    if (!snapshot(ctx, &before)) {\n"
       "        return false;\n"
       "    }",
       "    (void)snapshot(ctx, &before);")]),

    ("NEW-4: the supervisor writes the hold state DIRECTLY again (the two "
     "copies of the logic are how the fail-open came to exist in two "
     "places)",
     "qnx/latchd.c",
     [("        latch_hold_state_t hold_state;\n"
       "        latch_hold_state_view(&hold_state);\n"
       "        if (!latch_hold_command(&hold_state, latch_hold_snapshot_cb, NULL,\n"
       "                                cmd)) {\n"
       "            return EBUSY;\n"
       "        }",
       "        atomic_store_explicit(&g_simplex.operator_hold_locked,\n"
       "                              cmd->lock_hold ? 1u : 0u,\n"
       "                              memory_order_release);\n"
       "        if (cmd->lock_hold) {\n"
       "            atomic_store_explicit(&g_simplex.operator_release_pending, 0u, memory_order_release);\n"
       "            atomic_store_explicit(&g_simplex.operator_release_armed, 0u, memory_order_release);\n"
       "            atomic_store_explicit(&g_simplex.operator_release_deferred_ticks, 0u, memory_order_release);\n"
       "        } else {\n"
       "            latch_hold_status_t before;\n"
       "            if (!latch_fill_hold_status(&before)) {\n"
       "                return EBUSY;\n"
       "            }\n"
       "            atomic_store_explicit(&g_simplex.operator_release_rung,\n"
       "                                  before.rung,\n"
       "                                  memory_order_release);\n"
       "            atomic_store_explicit(&g_simplex.operator_release_pending, 1u, memory_order_release);\n"
       "            atomic_store_explicit(&g_simplex.operator_release_deferred_ticks, 0u, memory_order_release);\n"
       "        }")]),

    ("NEW-4: the host test stops driving the FAILED-snapshot path (the one "
     "the defect makes impossible is the one that would not be tested)",
     "qnx/latch_hold_test.c",
     [("    const bool applied = latch_hold_command(&g_state, snapshot_torn, NULL, &cmd);\n"
       "\n"
       "    check(!applied,\n"
       "          \"a command whose snapshot FAILED is REFUSED\");",
       "    const bool applied = latch_hold_command(&g_state, snapshot_ok, NULL, &cmd);\n"
       "\n"
       "    check(applied,\n"
       "          \"a command whose snapshot FAILED is REFUSED\");")]),

    ("NEW-4: the host test is dropped from the regression suite (the "
     "operator-hold command's order of operations would have no proof)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-hold-check\n", "")]),

    # ------------------------------------------------------------------------
    # EVHEX: THE HEX RENDERING'S SIZING AND BOUNDS CHECK
    # ------------------------------------------------------------------------
    #
    # `latchctl` (which prints the governor event ring as JSON) and `latchd`
    # (which writes the same JSON into the evidence archive) both render
    # bytes as hex, and both used to declare their output buffer with a
    # LITERAL length -- `char ev_hex[125]` and `char sha_hex[65]`.
    #
    # The literals were RIGHT, and that was the problem: the buffer's size
    # is a fact about the event struct and about the digest length, and it
    # had been written down a third time.  Add a field to
    # `latch_gov_event_t`, update its `_Static_assert`, and the buffer is
    # one field too small -- a stack overflow.
    #
    # The fix is two-fold: the sizes are DERIVED, and the renderer CHECKS
    # ITS OWN CAPACITY.  These mutations attack each half, plus the
    # unchecked local renderer that let the coincidence survive.

    ("EVHEX: the hex buffer goes back to a LITERAL length (the size is a "
     "fact about the event struct, and a written-down size is right only "
     "until the struct grows -- then the rendering overflows the buffer)",
     "qnx/latchctl.c",
     [("            char ev_hex[LATCH_GOV_EVENT_HEX_CHARS];",
       "            char ev_hex[125];")]),

    ("EVHEX: the derived event hex size is written down instead (a literal "
     "stops describing the struct the moment the struct changes)",
     "qnx/latch_protocol.h",
     [("#define LATCH_GOV_EVENT_HEX_CHARS (sizeof(latch_gov_event_t) * 2u + 1u)",
       "#define LATCH_GOV_EVENT_HEX_CHARS 125u")]),

    ("EVHEX: the shared renderer STOPS checking its capacity (a caller that "
     "gets the size wrong then overflows the stack buffer instead of "
     "getting a refusal)",
     "qnx/latch_hex.h",
     [("    /* The overflow-safe form of `len * 2 + 1 > out_cap`. */\n"
       "    if (len > (out_cap - 1u) / 2u) {\n"
       "        return false;\n"
       "    }",
       "    /* The capacity check is gone. */")]),

    ("EVHEX: `latchctl` grows its own UNCHECKED hex renderer again (two "
     "renderers, one of them unchecked, is the shape that let the literal "
     "buffer size survive)",
     "qnx/latchctl.c",
     [("static const char *rung_str(uint8_t r) {",
       "static void bytes_to_hex(const uint8_t *bytes, size_t len, char *hex_out) {\n"
       "    for (size_t i = 0; i < len; ++i) {\n"
       "        sprintf(&hex_out[i * 2], \"%02x\", bytes[i]);\n"
       "    }\n"
       "    hex_out[len * 2] = '\\0';\n"
       "}\n"
       "\n"
       "static const char *rung_str(uint8_t r) {")]),

    ("EVHEX: the host test is dropped from the regression suite (the "
     "renderer's refusal of a too-small buffer would have no proof)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-hex-check\n", "")]),

    # ------------------------------------------------------------------------
    # NEW-DOC-4: THE LPR2 PROPOSAL'S SIZE, AND WHAT THE DOCUMENTS SAY
    # ------------------------------------------------------------------------
    #
    # `docs/DEVPOST_SUBMISSION.md` -- the submission a judge reads first --
    # called the LPR2 proposal an "LPR2 48-Byte IPC Proposal Subsystem",
    # while RT-02 had appended the session epoch and taken
    # `latch_ipc_proposal_v2_t` to 56 bytes.  The code was right, the
    # document was stale, and nothing in the tree compared a judge's
    # document with the ABI it describes.
    #
    # The gate DERIVES the size from the header's own
    # `_Static_assert(sizeof(latch_ipc_proposal_v2_t) == N u)`, so these
    # mutations cover both halves: the documents must agree with the
    # derived size, AND the derived size must actually MOVE when the ABI
    # moves (which is what a gate carrying a hard-coded 56 could never
    # notice).

    ("NEW-DOC-4: the Devpost submission calls the LPR2 proposal 48 bytes "
     "again (RT-02 took `latch_ipc_proposal_v2_t` to 56, and the submission "
     "is the document a judge reads FIRST)",
     "docs/DEVPOST_SUBMISSION.md",
     [("**LPR2 56-Byte IPC Proposal Subsystem**",
       "**LPR2 48-Byte IPC Proposal Subsystem**")]),

    ("NEW-DOC-4: the README's LPR2 field table stops at 48 bytes (the table "
     "is the ABI described to a judge, so its last row has to end where the "
     "struct does)",
     "README.md",
     [("| `[52..56)` | `uint32_t` | `reserved1` |",
       "| `[52..48)` | `uint32_t` | `reserved1` |")]),

    ("NEW-DOC-4: the README cites a stale size for the LPR2 assertion (the "
     "README quotes the assertion, so the two numbers must be the same)",
     "README.md",
     [("`_Static_assert(sizeof(latch_ipc_proposal_v2_t) == 56)`",
       "`_Static_assert(sizeof(latch_ipc_proposal_v2_t) == 48)`")]),

    ("NEW-DOC-4: THE ABI GROWS AND THE DOCUMENTS DO NOT (the struct gains a "
     "field and the compile-time declaration moves with it, so the tree "
     "still COMPILES -- and every document is now stale. A gate that "
     "carried a hard-coded 56 would keep passing here, which is exactly "
     "how the 48 -> 56 growth went unnoticed in the first place)",
     "qnx/latch_protocol.h",
     [("    uint32_t session_epoch;\n    uint32_t reserved1;\n} "
       "latch_ipc_proposal_v2_t;\n\n_Static_assert(sizeof("
       "latch_ipc_proposal_v2_t) == 56u,\n               \"latch_ipc_"
       "proposal_v2_t must be exactly 56 bytes\");",
       "    uint32_t session_epoch;\n    uint32_t reserved1;\n    uint32_t "
       "reserved2;\n} latch_ipc_proposal_v2_t;\n\n_Static_assert(sizeof("
       "latch_ipc_proposal_v2_t) == 60u,\n               \"latch_ipc_"
       "proposal_v2_t must be exactly 60 bytes\");")]),

    # ------------------------------------------------------------------------
    # NEW-DOC-7: THE SIDECARS ARE `sha256sum` FILES
    # ------------------------------------------------------------------------
    #
    # A `.sha256` sidecar is supposed to be a `sha256sum` output file, so
    # the judge can check it with the tool every Linux and macOS already
    # has.  Three of the five could not be checked at all: two carried the
    # digest ALONE, and the third carried a path RELATIVE TO `qnx/`.
    #
    # The failure mode is the worst kind: the digests were all CORRECT,
    # so every gate that reads the DIGEST stayed GREEN while the one
    # command a judge would type failed.  A digest-only sidecar has
    # nothing for `sha256sum -c` to look up.
    #
    # The anchors are CALLABLES, because the sidecar's text carries the
    # contract's digest -- and the digest changes every time a contract
    # changes, so a literal anchor would be stale the next time it was.

    ("NEW-DOC-7: a sidecar goes back to carrying the DIGEST ALONE (there is "
     "then nothing for `sha256sum -c` to look up, and the judge's own "
     "command fails on a file whose digest is perfectly correct)",
     "qnx/latch.manifest.sha256",
     [(lambda t: t.strip(),
       lambda t: t.strip().split()[0])]),

    ("NEW-DOC-7: a sidecar's path goes back to being RELATIVE TO `qnx/` (the "
     "judge's command runs from the repository root, so `contracts/...` "
     "names a file that does not exist there)",
     "qnx/contracts/governor_servo.manifest.sha256",
     [(lambda t: t.strip(),
       lambda t: t.strip().split()[0] + "  contracts/governor_servo.manifest")]),

    ("NEW-DOC-7: a sidecar's path names a DIFFERENT file (the sidecar would "
     "then attest something other than the contract it sits next to)",
     "qnx/contracts/homeostat_servo.manifest.sha256",
     [(lambda t: t.strip(),
       lambda t: t.strip().split()[0] + "  qnx/contracts/governor_servo.manifest")]),

    ("NEW-DOC-7: a sidecar is written with ONE space instead of the two "
     "`sha256sum` prints (GNU's `-c` accepts it, but the file is then not "
     "in the format the tool PRINTS, and a checker that accepts every "
     "dialect accepts a file no other tool wrote)",
     "qnx/contracts/syringe_pump_bolus.manifest.sha256",
     [(lambda t: t.strip(),
       lambda t: t.strip().replace("  ", " ", 1))]),

    # ------------------------------------------------------------------------
    # NEW-6: THE GUEST'S CROSS-CORE PUBLICATION PROTOCOL
    # ------------------------------------------------------------------------
    #
    # The guest has TWO vCPUs, and the code that used to order the
    # watcher's words against the main thread's was a COMPILER barrier:
    #
    #     static inline void fb_barrier(void) {
    #         __asm__ volatile("" ::: "memory");
    #     }
    #
    # That stops the COMPILER from reordering the accesses and does
    # NOTHING for the CPU, so on weakly ordered AArch64 the watcher could
    # still read the summary half-updated and still read the two sequence
    # numbers in the opposite order -- which is exactly the case the
    # guest's own documentation claims the fold's order prevents.
    #
    # The protocol now lives in `guest/latch_fb_publish.h`, and the gate
    # proves it two ways: STRUCTURALLY (the order inside the accessors,
    # and the DERIVED cross-core set -- every access to a word shared
    # between the two threads has to go through an accessor) and at the
    # INSTRUCTION level (the shipped header is compiled for AArch64, so
    # the fences have to be real `dmb` instructions and not claims).
    #
    # These mutations attack the fence's KIND, its POSITION, the
    # protocol's use, and the aggregate's publication -- one per way the
    # defect can come back.

    ("NEW-6: the release fence becomes a COMPILER barrier (the source still "
     "says 'fence', but the CPU is told nothing -- and the guest has two "
     "cores)",
     "guest/latch_fb_publish.h",
     [("static inline void latch_fb_publish_release_store32(volatile uint32_t *word,\n"
       "                                                    uint32_t value) {\n"
       "    __atomic_thread_fence(__ATOMIC_RELEASE);",
       "static inline void latch_fb_publish_release_store32(volatile uint32_t *word,\n"
       "                                                    uint32_t value) {\n"
       "    __asm__ volatile(\"\" ::: \"memory\");")]),

    ("NEW-6: the acquire fence becomes a COMPILER barrier (a reader can see "
     "the publication point before the payload it announces)",
     "guest/latch_fb_publish.h",
     [("static inline uint32_t latch_fb_publish_acquire_load32(\n"
       "    const volatile uint32_t *word) {\n"
       "    uint32_t value = __atomic_load_n(word, __ATOMIC_RELAXED);\n"
       "    __atomic_thread_fence(__ATOMIC_ACQUIRE);",
       "static inline uint32_t latch_fb_publish_acquire_load32(\n"
       "    const volatile uint32_t *word) {\n"
       "    uint32_t value = __atomic_load_n(word, __ATOMIC_RELAXED);\n"
       "    __asm__ volatile(\"\" ::: \"memory\");")]),

    ("NEW-6: the release fence moves AFTER the publishing store (a release "
     "fence placed after the store orders the store against what FOLLOWS "
     "it, not against the payload that PRECEDES it)",
     "guest/latch_fb_publish.h",
     [("static inline void latch_fb_publish_release_store32(volatile uint32_t *word,\n"
       "                                                    uint32_t value) {\n"
       "    __atomic_thread_fence(__ATOMIC_RELEASE);\n"
       "    __atomic_store_n(word, value, __ATOMIC_RELAXED);\n"
       "}",
       "static inline void latch_fb_publish_release_store32(volatile uint32_t *word,\n"
       "                                                    uint32_t value) {\n"
       "    __atomic_store_n(word, value, __ATOMIC_RELAXED);\n"
       "    __atomic_thread_fence(__ATOMIC_RELEASE);\n"
       "}")]),

    ("NEW-6: the sequence-number PAIR loses its fence (the two stores may "
     "become visible in either order, so the watcher can see cmd_seq = N "
     "together with seq_sent = N-1 -- the stale-verdict case)",
     "guest/latch_fb_publish.h",
     [("    __atomic_store_n(sent, seq, __ATOMIC_RELAXED);\n"
       "    __atomic_thread_fence(__ATOMIC_RELEASE);\n"
       "    if (is_cmd) {",
       "    __atomic_store_n(sent, seq, __ATOMIC_RELAXED);\n"
       "    if (is_cmd) {")]),

    ("NEW-6: the sequence-number PAIR's READ loses its fence (the two loads "
     "may be reordered, and the fold's guarantee is a claim about the "
     "source rather than about the hardware)",
     "guest/latch_fb_publish.h",
     [("    uint32_t c = __atomic_load_n(cmd, __ATOMIC_RELAXED);\n"
       "    __atomic_thread_fence(__ATOMIC_ACQUIRE);\n"
       "    uint32_t s = __atomic_load_n(sent, __ATOMIC_RELAXED);",
       "    uint32_t c = __atomic_load_n(cmd, __ATOMIC_RELAXED);\n"
       "    uint32_t s = __atomic_load_n(sent, __ATOMIC_RELAXED);")]),

    ("NEW-6: the guest reaches a cross-core word DIRECTLY again (the word "
     "is shared between the watcher thread and the main thread, and a "
     "plain access is ordered by nothing)",
     "guest/latch_guest_init.c",
     [("        latch_fb_publish_release_store32(&g_fb_watcher_state,\n"
       "                                         LATCH_FB_WATCHER_FAILED);",
       "        g_fb_watcher_state = LATCH_FB_WATCHER_FAILED;")]),

    ("NEW-6: the VERDICT WORD is published raw again (the watcher can make "
     "the verdict visible before the decision it carries is complete)",
     "guest/latch_guest_init.c",
     [("    latch_fb_publish_release_store64(&g_fb_verdict_word, w);",
       "    g_fb_verdict_word = w;")]),

    ("NEW-6: the SUMMARY is read BEFORE the publication point is consumed "
     "(the acquire-load is what makes the whole aggregate visible; a read "
     "before it can see a half-updated summary)",
     "guest/latch_guest_init.c",
     [("    (void)latch_fb_publish_acquire_load32(&g_fb_watcher_stopped);\n"
       "    s = &g_fb_summary;\n"
       "    w = latch_fb_publish_acquire_load64(&g_fb_verdict_word);",
       "    s = &g_fb_summary;\n"
       "    (void)latch_fb_publish_acquire_load32(&g_fb_watcher_stopped);\n"
       "    w = latch_fb_publish_acquire_load64(&g_fb_verdict_word);")]),

    ("NEW-6: the SUMMARY is published BETWEEN its own writes (a reader that "
     "acquires that publication can arrive while the summary is still "
     "half-written)",
     "guest/latch_guest_init.c",
     [("        g_fb_summary.torn = torn[best >= 0 ? best : 0];",
       "        latch_fb_publish_release_store32(&g_fb_watcher_stopped, 1u);\n"
       "        g_fb_summary.torn = torn[best >= 0 ? best : 0];")]),

    ("NEW-6: the SUMMARY's LAST write comes AFTER the publication point "
     "(the release-store is what makes the aggregate visible as a WHOLE, "
     "and a write after it can still be in flight when the reader "
     "arrives)",
     "guest/latch_guest_init.c",
     [("    latch_fb_publish_release_store32(&g_fb_watcher_stopped, 1u);\n"
       "}",
       "    latch_fb_publish_release_store32(&g_fb_watcher_stopped, 1u);\n"
       "    g_fb_summary.opens = opens;\n"
       "}")]),

    # The mutation that reaches the INSTRUCTION-level half of the gate.
    #
    # Every other NEW-6 mutation is caught by the STRUCTURAL half, because
    # each of them removes or misplaces the fence in the SOURCE.  That left
    # the instruction-level branch -- "this accessor compiles to NO `dmb`
    # instruction" -- with NO mutation of its own, which is a hole in the
    # proof: the branch could have been dead code and the battery would not
    # have said so.
    #
    # This mutation closes it.  The fence is still THERE, it is still a
    # RELEASE fence, and it is still BEFORE the publishing store -- so the
    # source-level half has nothing to complain about -- but it sits in a
    # branch the COMPILER proves unreachable, so no `dmb` is emitted.  The
    # source says "fence"; the assembly says nothing; the CPU is told
    # nothing.  Only reading the GENERATED assembly can catch this, and
    # that is exactly the claim AGENTS.md §4c makes about the difference
    # between a claim and the evidence for it.
    ("NEW-6: the release fence is DEAD CODE (the source still says 'fence' "
     "and the structural half still sees a release fence before the store, "
     "but the COMPILER proves the branch unreachable and emits NO `dmb` -- "
     "so only the instruction-level half can catch this)",
     "guest/latch_fb_publish.h",
     [("static inline void latch_fb_publish_release_store32(volatile uint32_t *word,\n"
       "                                                    uint32_t value) {\n"
       "    __atomic_thread_fence(__ATOMIC_RELEASE);",
       "static inline void latch_fb_publish_release_store32(volatile uint32_t *word,\n"
       "                                                    uint32_t value) {\n"
       "    if (0) { __atomic_thread_fence(__ATOMIC_RELEASE); }")]),

    # ------------------------------------------------------------------------
    # NEW-1: THE DECISION-LATENCY HISTOGRAM'S BUCKET SCHEME
    # ------------------------------------------------------------------------

    ("NEW-1: the bucket index subtracts the quarter index again (the "
     "unsigned subtraction WRAPS and puts every sample of 64 cycles or more "
     "FOUR buckets low, which understated the archived percentiles by about "
     "2.5x)",
     "qnx/latch_protocol.h",
     [("    unsigned q = (unsigned)((cycles >> (k - 2u)) & 3u);    /* 0..3 */\n"
       "    unsigned sub = (q >= 2u) ? 2u : q;                     /* 0, 1 or 2 */",
       "    unsigned sub = (unsigned)((cycles >> (k - 2u)) & 3u) - 4u;")]),

    ("NEW-1: the range function's LAST sub-bucket stops covering half the "
     "octave (the top quarter of every octave falls out of the table, so "
     "the index and the range describe two different tables)",
     "qnx/latch_protocol.h",
     [("        default:  *lo = octave + 2u * quarter; *hi = 2u * octave;  break;",
       "        default:  *lo = octave + 2u * quarter; "
       "*hi = octave + 3u * quarter;  break;")]),

    ("NEW-1: the octave count is written down instead of derived (a literal "
     "stops describing the histogram the moment the bucket count moves)",
     "qnx/latch_protocol.h",
     [("#define LATCH_LATENCY_OCTAVES \\\n"
       "    ((LATCH_LATENCY_BUCKETS - LATCH_LATENCY_EXACT) / 3u)",
       "#define LATCH_LATENCY_OCTAVES \\\n"
       "    16u")]),

    ("NEW-1: the host test stops sweeping the DERIVED domain (a narrow "
     "sweep would quietly stop covering the octaves above the exact range, "
     "which is where the defect lived)",
     "qnx/latch_latency_test.c",
     [("LATCH_LATENCY_DOMAIN_CYCLES", "32ULL", "all")]),

    ("NEW-1: the host test is dropped from the regression suite (the round "
     "trip over the whole domain would have no proof at all)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-latency-check\n", "")]),

    # ------------------------------------------------------------------------
    # C-7: THE GUEST-CONTROL GATE
    # ------------------------------------------------------------------------
    #
    # `/dev/latch/guestctl` can stop and start the guest VM -- the VM the
    # whole safety envelope is built around -- and it had NO access control
    # of its own.  The node was world read/write, the client opened it
    # read-only, and the mutating devctls checked NOTHING, so "may connect
    # to the channel" silently meant "may kill the guest".
    #
    # The fix is TWO INDEPENDENT checks -- the open must carry
    # `_IO_FLAG_WR`, and the client must hold the dedicated `latch/guestctl`
    # ability -- and of the four (write flag, ability) combinations, EXACTLY
    # ONE allows the mutation.  One check alone would allow three, so every
    # mutation below attacks ONE of the two gates, the grant, or the proof
    # that they are both there.
    #
    # The LAST one is the interesting one: it weakens the SHIPPED HEADER,
    # which is what the resource manager and the host test both run, so it
    # is the only mutation that the compiled half of the gate can catch.

    ("C-7: the guest-control node is world read/write again (0666 instead of "
     "0660 -- every process on the system could open it)",
     "qnx/latch_guestd.c",
     [("iofunc_attr_init(&g_guest_attr.attr, S_IFCHR | 0660, NULL, NULL);",
       "iofunc_attr_init(&g_guest_attr.attr, S_IFCHR | 0666, NULL, NULL);")]),

    ("C-7: the WRITE-FLAG check is removed (a client that opened the node "
     "READ-ONLY could still stop the guest -- one gate is not enough)",
     "qnx/latch_guestd.c",
     [("    bool has_write_flag = (io_ocb->ioflag & _IO_FLAG_WR) != 0;",
       "    bool has_write_flag = true;")]),

    ("C-7: the ABILITY verdict is ASSERTED instead of read out of the "
     "client information (the kernel's answer is overridden by a constant)",
     "qnx/latch_guestd.c",
     [("    has_ability = (info != NULL) && ((info->flags & _NTO_CI_UNABLE) == 0u);",
       "    has_ability = true;")]),

    ("C-7: the START verb stops calling the authority helper (the STOP verb "
     "is still checked, so the two mutating verbs drift apart)",
     "qnx/latch_guestd.c",
     [("        case (unsigned int)DCMD_LATCH_GUEST_START: {\n"
       "            /* THE AUTHORITY CHECK COMES FIRST, exactly as it does for the\n"
       "             * STOP verb: no request without the write flag and the\n"
       "             * `latch/guestctl` ability reaches the spawn path. */\n"
       "            int auth = guest_require_mutation_authority(ctp, io_ocb);\n"
       "            if (auth != EOK) {\n"
       "                return auth;\n"
       "            }\n",
       "        case (unsigned int)DCMD_LATCH_GUEST_START: {\n")]),

    ("C-7: the guest-control ability is granted to a type that may NOT "
     "connect to the guest-control channel (the grant and the connect rule "
     "have to be the SAME set)",
     "qnx/latch.secpol",
     [("allow latchd_t self:ability {\n"
       "    able_create\n"
       "    mem_lock\n"
       "    pathspace\n"
       "    priority\n"
       "    runstate\n"
       "    public_channel\n"
       "    latch/actuator\n"
       "};",
       "allow latchd_t self:ability {\n"
       "    able_create\n"
       "    mem_lock\n"
       "    pathspace\n"
       "    priority\n"
       "    runstate\n"
       "    public_channel\n"
       "    latch/actuator\n"
       "    latch/guestctl\n"
       "};")]),

    ("C-7: the guest-control gate's host test is dropped from the regression "
     "suite (the truth table is then a file nobody runs)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-guestctl-guard-check\n", "")]),

    ("C-7: the SHIPPED guard header stops checking the ability (the "
     "resource manager and the host test both run this header, so the "
     "compiled half of the gate is the only thing that can catch it)",
     "qnx/latch_guestctl_guard.h",
     [("    if (!has_ability) {\n"
       "        return LATCH_GUESTCTL_DENY_NO_ABILITY;\n"
       "    }\n",
       "    (void)has_ability;\n")]),

    # ------------------------------------------------------------------------
    # NEW-2 / M-10: THE HYPERVISOR HOST'S `settypeid` IS SCOPED
    # ------------------------------------------------------------------------
    #
    # `qvm_host_t` held a BARE `settypeid`, which permits a transition into
    # ANY type in the policy -- including `latchd_t`, the safety supervisor
    # itself.  A compromised hypervisor-host process could therefore
    # BECOME the supervisor and then hold `latch/actuator`.
    #
    # TWO mutations, because "the scoped form is present" and "the bare
    # form is ABSENT" are two different properties: a policy that held
    # BOTH would still permit the transition, because the scoped ability
    # is a RESTRICTION and not an addition.
    ("NEW-2: qvm_host_t regains the UNRESTRICTED settypeid (a bare "
     "`settypeid` permits a transition into ANY type in the policy -- "
     "including latchd_t, the safety supervisor itself)",
     "qnx/latch.secpol",
     [("    settypeid:latch_ingest_t\n", "    settypeid\n")]),

    ("NEW-2: qvm_host_t holds BOTH the scoped and the bare settypeid (the "
     "scoped ability is a RESTRICTION, not an addition -- holding both "
     "still permits the transition)",
     "qnx/latch.secpol",
     [("    settypeid:latch_ingest_t\n",
       "    settypeid:latch_ingest_t\n    settypeid\n")]),

    # ------------------------------------------------------------------------
    # NEW-2 / M-10: THE POST-AUDIT VALIDATION RECORD
    # ------------------------------------------------------------------------
    #
    # §8 of the audit review said the narrowing was "to be validated on the
    # enforced image in its own reviewed change".  A recommendation applied
    # without a validation record is a recommendation adopted on the
    # strength of one run -- the mistake the audit exists to prevent.
    ("NEW-2: the post-audit enforced-validation section is GONE (the "
     "narrowing was applied with no record of what was validated, and of "
     "what was NOT)",
     "docs/secpol-audit-review.md",
     [("## 9. Post-Audit Enforced Validation (`M-10`)\n", "")]),

    ("NEW-2: the post-audit validation OVERCLAIMS -- it says the negative "
     "transition was demonstrated on the target, which no shipped image "
     "ever attempts (a record that hides its own limit is worse than no "
     "record)",
     "docs/secpol-audit-review.md",
     [("| the **NEGATIVE** transition | **NOT demonstrated.** No shipped "
       "image attempts a transition into `latchd_t`, so the refusal is a "
       "property of the policy text, not an observed target event. |",
       "| the **NEGATIVE** transition | **Demonstrated.** The policy "
       "refused the transition into `latchd_t` on the target. |")]),

    # ------------------------------------------------------------------------
    # THE EVIDENCE CAPTURE'S BUILD PREREQUISITE
    # ------------------------------------------------------------------------
    #
    # `make -C qnx evidence` is a documented command, and the target did not
    # declare the host-sim build its own capture tool runs.  On a fresh
    # checkout the capture died with a FileNotFoundError -- AFTER writing a
    # partial archive file, which is the worse outcome: the tree was left
    # holding an incomplete archive.
    ("EVIDENCE: the `evidence` target stops declaring its `check` "
     "prerequisite, so the documented command fails on a fresh checkout and "
     "leaves a PARTIAL archive behind",
     "qnx/Makefile",
     [("evidence: check\n\tpython3 $(EVIDENCE_TOOL) --all",
       "evidence:\n\tpython3 $(EVIDENCE_TOOL) --all")]),

    # ------------------------------------------------------------------------
    # NEW-8: THE INGEST'S START-UP CONTRACT
    # ------------------------------------------------------------------------
    #
    # `latch-ingest` is the unprivileged bridge between the guest's byte
    # stream and the supervisor's proposal node.  THREE of its start-up
    # decisions failed OPEN:
    #
    #   1. the `-c` option was parsed and then silently overwritten by the
    #      signed manifest, so the option was a LIE;
    #   2. the CPU pin's return value was discarded, so an ingest that could
    #      not be placed started anyway -- UNPINNED, possibly on the
    #      supervisor's own CPU; and
    #   3. a failed `procmgr_ability_lookup()` was ignored, so the bridge
    #      kept HOLDING `latch/actuator` -- the ability to move the plant.
    #
    # The fix puts the decisions in the shipped header
    # `qnx/latch_ingest_start.h` and makes every one of them fail closed.
    # The mutations below come in TWO families, and the split matters:
    #
    #   * the STRUCTURAL ones attack the CALL SITE -- the bridge no longer
    #     consults the decision, decides on something else, or refuses with
    #     a condition that can never fire; and
    #   * the COMPILED ones attack the SHIPPED HEADER -- the bridge still
    #     consults it, but the header itself has stopped refusing.  Only
    #     the compiled half of the gate can catch those, because the
    #     call site is unchanged.
    #
    # A mutation that merely removes a refusal from the SOURCE would be
    # caught by the source-level half alone, so the header mutations below
    # are the ones that prove the compiled half is load-bearing.

    ("NEW-8: the CPU refusal is conditioned on the ALLOW CONSTANT (so it "
     "can never fire -- the `-c` contradiction is computed and then "
     "ignored, which is the original defect wearing a hat)",
     "qnx/latch_ingest.c",
     [("    if (!latch_ingest_start_allowed(cpu_choice.decision)) {",
       "    if (!latch_ingest_start_allowed(LATCH_INGEST_START_ALLOW)) {")]),

    ("NEW-8: the PIN refusal is conditioned on the ALLOW CONSTANT (so an "
     "ingest that could not be placed starts UNPINNED again)",
     "qnx/latch_ingest.c",
     [("    if (!latch_ingest_start_allowed(pin_decision)) {",
       "    if (!latch_ingest_start_allowed(LATCH_INGEST_START_ALLOW)) {")]),

    ("NEW-8: the ABILITY refusal is conditioned on the ALLOW CONSTANT (so a "
     "failed lookup is ignored and the bridge keeps latch/actuator)",
     "qnx/latch_ingest.c",
     [("        if (!latch_ingest_start_allowed(ability_decision)) {",
       "        if (!latch_ingest_start_allowed(LATCH_INGEST_START_ALLOW)) {")]),

    ("NEW-8: the CPU pin's result is DISCARDED again (the bridge's outcome "
     "is hard-wired to success, so an unplaceable ingest starts UNPINNED)",
     "qnx/latch_ingest.c",
     [("    const int pin_rc = latch_ingest_pin_cpu(target_cpu);\n",
       "    const int pin_rc = 0;\n"
       "    (void)latch_ingest_pin_cpu(target_cpu);\n")]),

    ("NEW-8: the pin SILENTLY SUBSTITUTES a different CPU for the signed one "
     "(the signed datum is replaced by a compiled-in default -- and the "
     "default is the CPU THE SAFETY SUPERVISOR RUNS ON)",
     "qnx/latch_ingest.c",
     [("    if (!latch_cpu_in_range(target_cpu, num_cpu)) {\n",
       "    if (target_cpu >= num_cpu) {\n"
       "        target_cpu = (num_cpu > 1u) ? 1u : 0u;\n"
       "    }\n"
       "    if (target_cpu >= num_cpu) {\n")]),

    ("NEW-8: the ability lookup's outcome is decided on a LITERAL instead of "
     "on the lookup's own result (a hard-wired 'it worked')",
     "qnx/latch_ingest.c",
     [("            latch_ingest_ability_decide(custom_aid);",
       "            latch_ingest_ability_decide(1);")]),

    ("NEW-8: the SHIPPED header's pin decision stops refusing (the bridge "
     "still consults it, but the header has stopped refusing -- only the "
     "COMPILED half of the gate can catch this)",
     "qnx/latch_ingest_start.h",
     [("    return (pin_rc == 0) ? LATCH_INGEST_START_ALLOW\n"
       "                         : LATCH_INGEST_START_REFUSE_PIN;",
       "    (void)pin_rc;\n"
       "    return LATCH_INGEST_START_ALLOW;")]),

    ("NEW-8: the SHIPPED header's ability decision stops refusing (a failed "
     "lookup is treated as a success -- only the COMPILED half of the gate "
     "can catch this)",
     "qnx/latch_ingest_start.h",
     [("    return (lookup_rc > 0) ? LATCH_INGEST_START_ALLOW\n"
       "                           : LATCH_INGEST_START_REFUSE_ABILITY;",
       "    (void)lookup_rc;\n"
       "    return LATCH_INGEST_START_ALLOW;")]),

    ("NEW-8: the SHIPPED header's CPU choice becomes an OVERRIDE (the `-c` "
     "option wins over the signed contract -- the original defect, moved "
     "into the header)",
     "qnx/latch_ingest_start.h",
     [("    if (option_cpu != signed_cpu) {\n"
       "        out.decision = LATCH_INGEST_START_REFUSE_CPU;\n"
       "        out.agrees = false;\n"
       "        return out;\n"
       "    }",
       "    if (option_cpu != signed_cpu) {\n"
       "        out.decision = LATCH_INGEST_START_ALLOW;\n"
       "        out.cpu = option_cpu;\n"
       "        out.agrees = false;\n"
       "        return out;\n"
       "    }")]),

    ("NEW-8: the ALLOW decision becomes the ZERO value (a decision variable "
     "that was never assigned would then START the bridge -- the opposite "
     "of failing closed)",
     "qnx/latch_ingest_start.h",
     [("    LATCH_INGEST_START_ALLOW          = 1,",
       "    LATCH_INGEST_START_ALLOW          = 0,")]),
    # ------------------------------------------------------------------------
    #
    # `latch_guestd` owns the guest hypervisor as a CHILD PROCESS, and THREE
    # of its decisions failed OPEN:
    #
    #   1. the reap's outcome was read WITHOUT its `errno`, so `EINTR` (the
    #      call was interrupted) was read as "there is no such child" -- and a
    #      stop that reports success without stopping the guest lets the
    #      caller start a SECOND guest;
    #   2. the SIGCHLD handler reaped ANY child with `waitpid(-1, ...)`, so
    #      the child's PID -- the handle `guest_stop()` sends `SIGKILL`
    #      through -- was released while the daemon still believed the guest
    #      was running; and
    #   3. `SIGTERM` only cleared the run flag, so the daemon exited and left
    #      the guest hypervisor running as an ORPHAN.
    #
    # The fix puts the decisions AND the masked kill-then-reap sequence in the
    # shipped header `qnx/latch_guest_child.h`, and the daemon CALLS them.
    # The mutations below come in TWO families, and the split matters for the
    # same reason it did for NEW-8:
    #
    #   * the STRUCTURAL ones attack the CALL SITE -- the daemon no longer
    #     consults the shipped sequence, ignores its outcome, or undoes one
    #     of the mask's windows; and
    #   * the COMPILED ones attack the SHIPPED HEADER -- the daemon still
    #     calls it, but the header itself has stopped holding the mask or
    #     stopped reading the `errno`.  Only the COMPILED half of the gate
    #     can catch those, because the call site is unchanged.
    #
    # The COMPILED family is not a formality here: the host test spawns REAL
    # child processes, so removing the mask makes the handler win the race
    # against the sequence -- which is observable, and which the test
    # reports by name.

    ("NEW-3: the daemon IGNORES the stop sequence's outcome (a refused stop "
     "is reported as a success -- the original defect wearing a hat)",
     "qnx/latch_guestd.c",
     [("    if (res.outcome == LATCH_GUEST_STOP_STOPPED) {",
       "    if (true) {")]),

    ("NEW-3: the daemon reports success for ANY outcome (a guest that is "
     "still running is reported as stopped)",
     "qnx/latch_guestd.c",
     [("    if (res.outcome == LATCH_GUEST_STOP_STOPPED) {",
       "    if (res.outcome != LATCH_GUEST_STOP_FAILED) {")]),

    ("NEW-3: the daemon re-implements the reap instead of calling the shipped "
     "one (a second implementation of the decision can drift away from the "
     "tested one, and the test of a copy proves nothing)",
     "qnx/latch_guestd.c",
     [("    latch_guest_reap_result_t res = latch_guest_reap_once(pid);",
       "    latch_guest_reap_result_t res;\n"
       "    res.outcome = LATCH_GUEST_REAP_UNKNOWN;\n"
       "    res.status = 0u;\n"
       "    res.wait_errno = 0;\n"
       "    {\n"
       "        int st = 0;\n"
       "        errno = 0;\n"
       "        pid_t rr = waitpid(pid, &st, WNOHANG);\n"
       "        res.wait_errno = errno;\n"
       "        res.outcome = latch_guest_reap_decide((int)rr, res.wait_errno);\n"
       "    }")]),

    ("NEW-3: the SIGCHLD handler reaps ANY child again (the child's PID is "
     "released while the daemon still believes the guest is running, and the "
     "kill() could then land on an unrelated process)",
     "qnx/latch_guestd.c",
     [("    pid_t r = waitpid(pid, &status, WNOHANG);",
       "    pid_t r = waitpid(-1, &status, WNOHANG);")]),

    ("NEW-3: the pending side-channel comes back (a SINGLE slot that could "
     "lose a reap and could match a REUSED pid)",
     "qnx/latch_guestd.c",
     [("static volatile sig_atomic_t g_guest_pid = -1;",
       "static volatile sig_atomic_t g_guest_pid = -1;\n"
       "static volatile sig_atomic_t g_pending_reaped = 0;")]),

    ("NEW-3: the spawn window is no longer masked (the SIGCHLD handler can "
     "reap the child between posix_spawn() returning the pid and the daemon "
     "recording it)",
     "qnx/latch_guestd.c",
     [("    if (!latch_guest_block_sigchld(&saved)) {\n"
       "        fprintf(stderr, \"latch_guestd: sigprocmask(SIG_BLOCK, SIGCHLD) failed: %s\\n\",\n"
       "                strerror(errno));\n"
       "        return errno;\n"
       "    }",
       "    if (!latch_guest_block_sigchld(&saved)) {\n"
       "        fprintf(stderr, \"latch_guestd: sigprocmask(SIG_BLOCK, SIGCHLD) failed: %s\\n\",\n"
       "                strerror(errno));\n"
       "        return errno;\n"
       "    }\n"
       "    latch_guest_restore_mask(&saved);")]),

    ("NEW-3: the pid is recorded AFTER the mask is restored (the handler can "
     "reap the child before the daemon knows its pid)",
     "qnx/latch_guestd.c",
     [("    if (rc == 0) {\n"
       "        /* The pid is RECORDED UNDER THE SAME MASK, so the handler cannot\n"
       "         * observe a half-published child. */\n"
       "        g_guest_pid = pid;\n"
       "    }\n"
       "    latch_guest_restore_mask(&saved);",
       "    if (rc == 0) {\n"
       "        /* The pid is recorded AFTER the mask is restored. */\n"
       "        latch_guest_restore_mask(&saved);\n"
       "        g_guest_pid = pid;\n"
       "        return EOK;\n"
       "    }\n"
       "    latch_guest_restore_mask(&saved);")]),

    ("NEW-3: the SIGCHLD handler stops preserving `errno` (it clobbers the "
     "`errno` of the code it interrupted)",
     "qnx/latch_guestd.c",
     [("    int saved_errno = errno;",
       "    int saved_errno = 0;")]),

    ("NEW-3: SIGTERM is installed with signal() again (the handler's lifetime "
     "is not spelled out, and a second SIGTERM would revert to the default "
     "action)",
     "qnx/latch_guestd.c",
     [("    if (sigaction(SIGTERM, &term_sa, NULL) != 0) {",
       "    if (signal(SIGTERM, guest_sig_handler) == SIG_ERR) {")]),

    ("NEW-3: the termination path no longer stops the guest (the daemon "
     "exits and leaves the guest hypervisor running as an ORPHAN)",
     "qnx/latch_guestd.c",
     [("        int stop_rc = guest_stop();",
       "        int stop_rc = EOK;")]),

    ("NEW-3: the termination handler does not set the termination flag (the "
     "ordinary code is never told that a termination happened)",
     "qnx/latch_guestd.c",
     [("    g_running = 0;\n    g_terminate = 1;",
       "    g_running = 0;")]),

    ("NEW-3: the SHIPPED header's mask is not actually HELD (the handler can "
     "run inside the stop sequence and reap the child first -- only the "
     "COMPILED half of the gate can catch this, and the host test sees it as "
     "the handler winning the race)",
     "qnx/latch_guest_child.h",
     [("    sigaddset(&block, SIGCHLD);\n"
       "    return sigprocmask(SIG_BLOCK, &block, saved) == 0;",
       "    sigaddset(&block, SIGCHLD);\n"
       "    (void)sigprocmask(SIG_BLOCK, &block, saved);\n"
       "    (void)sigprocmask(SIG_SETMASK, saved, NULL);\n"
       "    return true;")]),

    ("NEW-3: the SHIPPED header reads an INTERRUPTED waitpid as 'there is no "
     "such child' (the ORIGINAL defect, moved into the header -- only the "
     "COMPILED half of the gate can catch this)",
     "qnx/latch_guest_child.h",
     [("    if (wait_errno == EINTR) {\n"
       "        return LATCH_GUEST_REAP_INTERRUPTED;\n"
       "    }",
       "    if (wait_errno == EINTR) {\n"
       "        return LATCH_GUEST_REAP_NO_CHILD;\n"
       "    }")]),

    ("NEW-3: the SHIPPED header reports a child the reap says is STILL "
     "RUNNING as stopped (a stop that reports success without stopping the "
     "guest -- only the COMPILED half of the gate can catch this)",
     "qnx/latch_guest_child.h",
     [("    if (reap == LATCH_GUEST_REAP_RUNNING) {\n"
       "        return LATCH_GUEST_STOP_RUNNING;\n"
       "    }",
       "    if (reap == LATCH_GUEST_REAP_RUNNING) {\n"
       "        return LATCH_GUEST_STOP_STOPPED;\n"
       "    }")]),

    ("NEW-3: the SHIPPED header ignores the kill's failure (the daemon "
     "reports a stop it did not perform -- only the COMPILED half of the "
     "gate can catch this)",
     "qnx/latch_guest_child.h",
     [("    if (kill == LATCH_GUEST_STOP_FAILED) {\n"
       "        return LATCH_GUEST_STOP_FAILED;\n"
       "    }",
       "    if (kill == LATCH_GUEST_STOP_FAILED) {\n"
       "        return LATCH_GUEST_STOP_STOPPED;\n"
       "    }")]),

    ("NEW-3: the SHIPPED header stops READING the reap's errno (the -1 is "
     "read as 'the child is gone' again -- only the COMPILED half of the "
     "gate can catch this)",
     "qnx/latch_guest_child.h",
     [("    pid_t r = waitpid(pid, &status, WNOHANG);\n"
       "    res.wait_errno = errno;",
       "    pid_t r = waitpid(pid, &status, WNOHANG);\n"
       "    res.wait_errno = 0;")]),

    ("NEW-3: the SHIPPED header's reap outcome's ZERO value becomes the "
     "PERMISSIVE one (an unassigned decision would then establish that the "
     "child is gone -- the opposite of failing closed)",
     "qnx/latch_guest_child.h",
     [("    LATCH_GUEST_REAP_UNKNOWN     = 0,",
       "    LATCH_GUEST_REAP_UNKNOWN     = 1,")]),

    ("NEW-3: the immediate-exit detection is removed (the daemon reports a "
     "successful spawn for a guest that is ALREADY GONE -- e.g. a "
     "hypervisor that could not be exec'd -- and the client believes it "
     "started a guest that does not exist)",
     "qnx/latch_guestd.c",
     [("    if (guest_reap_if_exited() != 0) {\n"
       "        fprintf(stderr, \"latch_guestd: guest VM (pid %d) exited immediately \"\n"
       "                        \"(status 0x%X); the guest is NOT running.\\n\",\n"
       "                (int)pid, (unsigned int)g_last_exit);\n"
       "        return ECHILD;\n"
       "    }",
       "    if (0) {\n"
       "        fprintf(stderr, \"latch_guestd: guest VM (pid %d) exited immediately \"\n"
       "                        \"(status 0x%X); the guest is NOT running.\\n\",\n"
       "                (int)pid, (unsigned int)g_last_exit);\n"
       "        return ECHILD;\n"
       "    }")]),

    ("NEW-3: the last exit status is shared with the handler as a plain "
     "`uint32_t` again (POSIX says a signal handler may refer to NO object "
     "other than a `volatile sig_atomic_t` one, so the handler's write is "
     "undefined behaviour by the letter of the standard)",
     "qnx/latch_guestd.c",
     [("static volatile sig_atomic_t g_last_exit = 0;",
       "static volatile uint32_t g_last_exit = 0u;")]),
    # ------------------------------------------------------------------
    #
    # `latchctl console -f` mirrors the guest kernel console to the
    # operator's terminal.  It is the ONLY way to read what the guest
    # printed -- the minimal IFS ships no `cat`, no `tail` and no `grep`
    # -- and the old implementation was an endless `for (;;)` with FOUR
    # defects, all of them the same shape:
    #
    #   * it had NO EXIT CONDITION at all;
    #   * it DISCARDED the sleep's result -- and SDP 8.0 has no
    #     `SA_RESTART`, so a signal interrupted the sleep, the old code
    #     slept again, and the loop could not be woken by a signal AT
    #     ALL;
    #   * it read a NULL from `fgets()` as "end of file", which is also
    #     what an INTERRUPTED read looks like (`errno == EINTR`); and
    #   * it treated the end of the file as FINAL, which is wrong for the
    #     shipped source: the console is a REGULAR FILE under /dev/shmem
    #     that the hypervisor appends to, and the QNX 8.0 `read()`
    #     reference says a device special file's end of file is
    #     "transitory".
    #
    # The decisions AND the loop now live in the shipped
    # `qnx/latch_console_follow.h`, and `qnx/latchctl.c` CALLS them.

    ("C-15: the CLI keeps its OWN endless follow loop (the defect itself -- "
     "the command has no exit condition, so it can only be killed)",
     "qnx/latchctl.c",
     [("    latch_console_follow_result_t res = latch_console_follow_stream(&opt);\n"
       "    fclose(fp);",
       "    latch_console_follow_result_t res;\n"
       "    res.outcome = LATCH_CONSOLE_STEP_UNKNOWN;\n"
       "    res.err = 0;\n"
       "    res.lines = 0u;\n"
       "    for (;;) {\n"
       "        char buf[512];\n"
       "        if (fgets(buf, sizeof(buf), fp) != NULL) {\n"
       "            fputs(buf, stdout);\n"
       "            fflush(stdout);\n"
       "        }\n"
       "    }\n"
       "    fclose(fp);")]),

    ("C-15: the shipped loop does not install the signal handler (a follow "
     "with no handler can only end at a final end of file, so the "
     "operator's Ctrl-C does nothing at all)",
     "qnx/latch_console_follow.h",
     [("    if (opt->follow && !latch_console_install_handler()) {",
       "    if (0 && !latch_console_install_handler()) {")]),

    ("C-15: the CLI CALLS the shipped permanence rule and then IGNORES its "
     "answer (the shipped console is a growing regular file, and hard-coding "
     "'the end is final' takes the console away from the operator)",
     "qnx/latchctl.c",
     [("        eof_is_final = latch_console_source_eof_is_final(st.st_mode);",
       "        (void)latch_console_source_eof_is_final(st.st_mode);\n"
       "        eof_is_final = true;")]),

    ("C-15: the CLI reports success for an outcome it never established (an "
     "UNESTABLISHED outcome must fail closed -- a script would believe the "
     "follow completed normally when nothing established that)",
     "qnx/latchctl.c",
     [("    return latch_console_step_exit_status(res.outcome);",
       "    return 0;")]),

    ("C-15: the handler is installed with signal() again instead of "
     "sigaction() (signal()'s handler lifetime is not spelled out, and the "
     "follow depends on the handler staying installed)",
     "qnx/latch_console_follow.h",
     [("    if (sigaction(SIGTERM, &sa, NULL) != 0) {",
       "    if (signal(SIGTERM, sa.sa_handler) == SIG_ERR) {")]),

    ("C-15: the termination flag shared with the signal handler is a plain "
     "`volatile int` again (POSIX says a signal handler may refer to NO "
     "object other than a `volatile sig_atomic_t` one)",
     "qnx/latch_console_follow.h",
     [("static volatile sig_atomic_t latch_console_terminate_flag = 0;",
       "static volatile int latch_console_terminate_flag = 0;")]),

    ("C-15: the termination flag is never SET (the signal is swallowed and "
     "the loop can only be killed -- only the COMPILED half of the gate "
     "can catch this, and it catches it by the child's DEADLINE)",
     "qnx/latch_console_follow.h",
     [("static inline void latch_console_terminate_request(void) {\n"
       "    latch_console_terminate_flag = 1;\n"
       "}",
       "static inline void latch_console_terminate_request(void) {\n"
       "    latch_console_terminate_flag = 0;\n"
       "}")]),

    ("C-15: the termination flag is never READ (the signal is swallowed and "
     "the loop can only be killed -- only the COMPILED half of the gate "
     "can catch this, and it catches it by the child's DEADLINE)",
     "qnx/latch_console_follow.h",
     [("static inline bool latch_console_terminate_requested(void) {\n"
       "    return latch_console_terminate_flag != 0;\n"
       "}",
       "static inline bool latch_console_terminate_requested(void) {\n"
       "    return false;\n"
       "}")]),

    ("C-15: the sleep's result is DISCARDED again (SDP 8.0 has no "
     "SA_RESTART, so a signal interrupts the sleep, the old code slept "
     "again, and the loop could not be woken by a signal AT ALL)",
     "qnx/latch_console_follow.h",
     [("        int sleep_rc = nanosleep(&ts, NULL);\n"
       "        int sleep_errno = errno;",
       "        (void)nanosleep(&ts, NULL);\n"
       "        int sleep_rc = 0;\n"
       "        int sleep_errno = 0;")]),

    ("C-15: an INTERRUPTED sleep is read as an ERROR (it is a RETRY -- the "
     "signal arrived and the loop must wake up, not give up)",
     "qnx/latch_console_follow.h",
     [("    if (sleep_errno == EINTR) {\n"
       "        return LATCH_CONSOLE_STEP_RETRY;\n"
       "    }",
       "    if (sleep_errno == EINTR) {\n"
       "        return LATCH_CONSOLE_STEP_ERROR;\n"
       "    }")]),

    ("C-15: an INTERRUPTED read is read as the END OF FILE (an interrupted "
     "read is emphatically NOT an end of file -- it is a RETRY)",
     "qnx/latch_console_follow.h",
     [("        return (read_errno == EINTR) ? LATCH_CONSOLE_STEP_RETRY\n"
       "                                      : LATCH_CONSOLE_STEP_ERROR;",
       "        return (read_errno == EINTR) ? LATCH_CONSOLE_STEP_STOP_EOF\n"
       "                                      : LATCH_CONSOLE_STEP_ERROR;")]),

    ("C-15: a TRANSIENT end of file stops the follow (the shipped console "
     "is a growing regular file, so ending there loses the console)",
     "qnx/latch_console_follow.h",
     [("        return stop_at_eof ? LATCH_CONSOLE_STEP_STOP_EOF\n"
       "                           : LATCH_CONSOLE_STEP_CONTINUE;",
       "        (void)stop_at_eof;\n"
       "        return LATCH_CONSOLE_STEP_STOP_EOF;")]),

    ("C-15: the FINAL end of the source does not stop the follow (a FIFO "
     "whose writer closed is the end of the story, and the follow would "
     "wait for a byte that can never arrive)",
     "qnx/latch_console_follow.h",
     [("        if (step == LATCH_CONSOLE_STEP_STOP_EOF) {\n"
       "            res.outcome = step;\n"
       "            return res;\n"
       "        }\n"
       "        if (step == LATCH_CONSOLE_STEP_ERROR) {\n"
       "            res.outcome = step;\n"
       "            return res;\n"
       "        }\n"
       "        /* CONTINUE (a transient end-of-file) or RETRY (an interrupted",
       "        if (step == LATCH_CONSOLE_STEP_ERROR) {\n"
       "            res.outcome = step;\n"
       "            return res;\n"
       "        }\n"
       "        /* CONTINUE (a transient end-of-file) or RETRY (an interrupted")]),

    ("C-15: the follow loop does not return on a read ERROR (a failed read "
     "is swallowed, so the follow keeps polling a source that is broken "
     "and the operator never learns the console died -- the COMPILED half "
     "catches this with a REAL source that cannot be read)",
     "qnx/latch_console_follow.h",
     [("        if (step == LATCH_CONSOLE_STEP_ERROR) {\n"
       "            res.outcome = step;\n"
       "            return res;\n"
       "        }\n"
       "        /* CONTINUE (a transient end-of-file) or RETRY (an interrupted",
       "        if (0) {\n"
       "            res.outcome = step;\n"
       "            return res;\n"
       "        }\n"
       "        /* CONTINUE (a transient end-of-file) or RETRY (an interrupted")]),

    ("C-15: the outcome enum's ZERO value becomes the PERMISSIVE one (an "
     "unassigned decision would then establish that the follow may "
     "continue -- the opposite of failing closed)",
     "qnx/latch_console_follow.h",
     [("    LATCH_CONSOLE_STEP_UNKNOWN   = 0, /* never assigned: establishes nothing */",
       "    LATCH_CONSOLE_STEP_UNKNOWN   = 1, /* never assigned: establishes nothing */")]),

    ("C-15: the source's end-of-file is ALWAYS final (a regular file and a "
     "device have a TRANSIENT end, and the shipped console is a regular "
     "file the hypervisor appends to)",
     "qnx/latch_console_follow.h",
     [("    return S_ISFIFO(st_mode) || S_ISSOCK(st_mode);",
       "    (void)st_mode;\n"
       "    return true;")]),

    ("C-15: the shipped exit status reports SUCCESS for an outcome that "
     "was never established (an UNESTABLISHED outcome must fail closed)",
     "qnx/latch_console_follow.h",
     [("    if (step == LATCH_CONSOLE_STEP_STOP_EOF) {\n"
       "        return 0;\n"
       "    }\n"
       "    return 1;",
       "    if (step == LATCH_CONSOLE_STEP_STOP_EOF) {\n"
       "        return 0;\n"
       "    }\n"
       "    return 0;")]),
    # ===================== C-3: THE REAL-TIME SETUP'S HEALTH =============
    #
    # The safety supervisor's decision loop runs on a 1 ms tick, pinned to
    # one CPU, at SCHED_FIFO priority 63 -- and ALL THREE OF THOSE ARE
    # NAMED BY THE SIGNED CONTRACT (`decision.cpu`, `decision.priority`).
    #
    # The old code asked for that setup and then, on failure, printed a
    # diagnostic and CARRIED ON.  It was also the ONLY failure in
    # `latch_decision_thread()` that did not set `g_running = 0` and
    # return: `ChannelCreate`, `ConnectAttach`, `timer_create` and
    # `timer_settime` all did.  So the supervisor could control a plant
    # from a loop that was not running at the priority the contract names,
    # and NOTHING said so.
    #
    # These mutations take the fix apart, one decision at a time.

    ("RT-DEGRADE (C-3): the real-time requirement is ALWAYS TRUE (a contract that asks "
     "for no priority would still be treated as requiring real-time "
     "scheduling, so the requirement ignores the signed contract)",
     "qnx/latch_rt_health.h",
     [("    return contract_priority > 0u;", "    return true;")]),

    ("RT-DEGRADE (C-3): the real-time requirement IGNORES the contract's priority "
     "(`>=` instead of `>` -- every unsigned value satisfies it, so the "
     "requirement is a constant wearing a comparison's clothes)",
     "qnx/latch_rt_health.h",
     [("    return contract_priority > 0u;", "    return contract_priority >= 0u;")]),

    ("RT-DEGRADE (C-3): the daemon hands a CONSTANT to the shipped decision instead of "
     "the SIGNED CONTRACT's priority (the requirement would then be "
     "independent of the contract that names it)",
     "qnx/latchd.c",
     [("    latch_rt_health_observe(&g_rt_health,\n"
       "                            g_manifest.decision.priority,",
       "    latch_rt_health_observe(&g_rt_health,\n"
       "                            63u,")]),

    ("RT-DEGRADE (C-3): a `require_rt_sched` key appears in a SIGNED CONTRACT (a second "
     "source of truth that can disagree with the contract's own priority)",
     "qnx/latch.manifest",
     [("    \"max_backlog_ticks\": 256\n",
       "    \"max_backlog_ticks\": 256,\n"
       "    \"require_rt_sched\": true\n")]),

    ("RT-DEGRADE (C-3): a refused CPU pin is not REPORTED (the contract names the CPU, "
     "so a refused pin is a degradation -- and now it is not even a fact)",
     "qnx/latch_rt_health.h",
     [("    if (pin_rc != 0) {\n"
       "        flags |= LATCH_RT_HEALTH_PIN_FAILED;\n"
       "    }",
       "    if (pin_rc != 0) {\n"
       "        /* the pin's refusal is not reported */\n"
       "    }")]),

    ("RT-DEGRADE (C-3): a refused SCHED_FIFO is not REPORTED (the contract names the "
     "priority, so a refused set is a degradation -- and now it is not "
     "even a fact)",
     "qnx/latch_rt_health.h",
     [("    if (sched_rc != 0) {\n"
       "        flags |= LATCH_RT_HEALTH_SCHED_FAILED;\n"
       "    }",
       "    if (sched_rc != 0) {\n"
       "        /* the scheduling refusal is not reported */\n"
       "    }")]),

    ("RT-DEGRADE (C-3): a priority BELOW the contract's is not a shortfall (a set that "
     "is accepted but comes back lower has not obtained what the contract "
     "names)",
     "qnx/latch_rt_health.h",
     [("    if (latch_rt_health_required(contract_priority) &&\n"
       "        obtained_priority >= 0 &&\n"
       "        (int64_t)obtained_priority < (int64_t)contract_priority) {",
       "    if (0 &&\n"
       "        obtained_priority >= 0 &&\n"
       "        (int64_t)obtained_priority < (int64_t)contract_priority) {")]),

    ("RT-DEGRADE (C-3): an UNREADABLE priority is claimed as a shortfall (the readback "
     "is an `int` and an UNKNOWN is -1, so without the guard the unknown "
     "is read as a failure -- and an unknown is not a failure)",
     "qnx/latch_rt_health.h",
     [("        obtained_priority >= 0 &&\n"
       "        (int64_t)obtained_priority < (int64_t)contract_priority) {",
       "        (int64_t)obtained_priority < (int64_t)contract_priority) {")]),

    ("RT-DEGRADE (C-3): an UNREADABLE priority is REPORTED as the "
     "contract's priority (the reply would claim a priority the supervisor "
     "never obtained)",
     "qnx/latch_rt_health.h",
     [("? (uint32_t)obtained_priority : 0u,",
       "? (uint32_t)obtained_priority : contract_priority,")]),

    ("RT-DEGRADE (C-3): the daemon IGNORES the shipped degradation decision (the "
     "question is asked and its answer is thrown away -- the defect this "
     "gate is about, wearing a different hat)",
     "qnx/latchd.c",
     [("    if (latch_rt_health_degraded(&g_rt_health)) {",
       "    if (0) {")]),

    ("RT-DEGRADE (C-3): a degraded real-time setup does not STOP the decision thread "
     "(the refusal is asked for but the loop keeps running -- the old "
     "defect, back again)",
     "qnx/latchd.c",
     [("        fflush(stderr);\n"
       "        g_running = 0;\n"
       "        return NULL;\n"
       "    }\n"
       "\n"
       "    if (pin_rc != 0) {",
       "        fflush(stderr);\n"
       "        return NULL;\n"
       "    }\n"
       "\n"
       "    if (pin_rc != 0) {")]),

    ("RT-DEGRADE (C-3): a degraded real-time setup stops the decision thread but does "
     "not clear the run flag (the daemon's other threads would keep "
     "running while the decision loop is gone)",
     "qnx/latchd.c",
     [("        fflush(stderr);\n"
       "        g_running = 0;\n"
       "        return NULL;\n"
       "    }\n"
       "\n"
       "    if (pin_rc != 0) {",
       "        fflush(stderr);\n"
       "        (void)0;\n"
       "        return NULL;\n"
       "    }\n"
       "\n"
       "    if (pin_rc != 0) {")]),

    ("RT-DEGRADE (C-3): the daemon never READS the priority back (a set that is never "
     "verified is a set that was never checked: the contract names 63 and "
     "the thread could be running at 40)",
     "qnx/latchd.c",
     [("        int policy = 0;\n"
       "        if (pthread_getschedparam(pthread_self(), &policy, &got) == 0) {\n"
       "            obtained_priority = (int)got.sched_priority;\n"
       "        }",
       "        int policy = 0;\n"
       "        (void)policy;\n"
       "        (void)got;")]),

    ("RT-DEGRADE (C-3): the actuator thread's result is DISCARDED again (its priority "
     "is compiled in rather than signed, so a refusal is reported and "
     "never required -- but a discarded result is a result nobody can see)",
     "qnx/latchd.c",
     [("    const int actuator_sched_rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);\n"
       "    latch_rt_health_observe_actuator(&g_rt_health, actuator_sched_rc);",
       "    (void)pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);\n"
       "    latch_rt_health_observe_actuator(&g_rt_health, 0);")]),

    ("RT-DEGRADE (C-3): the actuator thread's flag is not COMBINED with the contract's "
     "(a compiled-in preference that was not met would be invisible)",
     "qnx/latch_rt_health.h",
     [("    out->flags = atomic_load_explicit(&st->flags, memory_order_acquire) |\n"
       "                 atomic_load_explicit(&st->actuator_flags, memory_order_acquire);",
       "    out->flags = atomic_load_explicit(&st->flags, memory_order_acquire);")]),

    ("RT-DEGRADE (C-3): the actuator thread's flag is written into the CONTRACT's word "
     "(one failure can then erase another, and the daemon creates the "
     "actuator thread FIRST -- so the decision thread's observation would "
     "wipe the actuator's finding)",
     "qnx/latch_rt_health.h",
     [("    flags = atomic_load_explicit(&st->actuator_flags, memory_order_relaxed);\n"
       "    flags |= LATCH_RT_HEALTH_ACTUATOR_SCHED_FAILED;\n"
       "    atomic_store_explicit(&st->actuator_flags, flags, memory_order_release);",
       "    flags = atomic_load_explicit(&st->flags, memory_order_relaxed);\n"
       "    flags |= LATCH_RT_HEALTH_ACTUATOR_SCHED_FAILED;\n"
       "    atomic_store_explicit(&st->flags, flags, memory_order_release);")]),

    ("RT-DEGRADE (C-3): the status reply does not CARRY the real-time flags (a health "
     "the operator cannot read is a health nobody has)",
     "qnx/latch_protocol.h",
     [("    uint32_t rt_flags;\n", "")]),

    ("RT-DEGRADE (C-3): the status reply does not FILL the degraded decision (the field "
     "would always be zero -- a reply that carries a field nobody sets)",
     "qnx/latchd.c",
     [("            out->rt_degraded = health.degraded;\n", "")]),

    ("RT-DEGRADE (C-3): the status reply's extension version is not 7 (the real-time "
     "health is new in version 7, so an old version number would tell the "
     "operator the reply does not carry it)",
     "qnx/latchd.c",
     [("        out->extension_version = 7u;", "        out->extension_version = 6u;")]),

    ("RT-DEGRADE (C-3): the operator CANNOT see the real-time health (the CLI stops "
     "printing it at all)",
     "qnx/latchctl.c",
     [("                printf(\"RT Scheduling        : not applicable (this build does \"",
       "                printf(\"                    : not applicable (this build does \""),
      ("                printf(\"RT Scheduling        : %s | contract=SCHED_FIFO %u | \"",
       "                printf(\"                    : %s | contract=SCHED_FIFO %u | \"")]),

    ("RT-DEGRADE (C-3): the real-time health is printed WITHOUT the version guard (an "
     "older daemon's reply does not carry the fields, so the CLI would "
     "read whatever was in the buffer)",
     "qnx/latchctl.c",
     [("        if (gov.extension_version >= 7u) {", "        if (1) {")]),

    ("RT-DEGRADE (C-3): the host test is GUTTED (it still exits 0, but it no longer "
     "counts the checks it makes -- so the gate's minimum-count rule is "
     "what catches it)",
     "qnx/latch_rt_health_test.c",
     [("    ++g_checks;\n", "")]),

    ("RT-DEGRADE (C-3): the suite is not RUN by `check-governor` (a target that exists "
     "but is never called is a file nobody runs)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-rt-health-check\n", "")]),

    ("RT-DEGRADE (C-3): the supervisor's build rule does not DEPEND on the shipped "
     "header (a change to the shipped decisions would not rebuild the "
     "daemon that runs them)",
     "qnx/Makefile",
     [("latchd.c latch_protocol.h latch_rt_health.h latch_ipc.h",
       "latchd.c latch_protocol.h latch_ipc.h")]),
    # ===================== NEW-7: THE TRACKED ANGLE =====================
    #
    # The guest's inference program keeps a running angle that it puts into
    # the PROMPT, so the model can plan from the plant's current state.  It
    # updated that number with
    #
    #     theta += d.action.u_mrad;
    #
    # and `u_mrad` is the PROPOSED POSITION, not a step: the supervisor
    # computes the step as the DIFFERENCE (`v_step = (int64_t)u_mrad -
    # (int64_t)theta_cur`), and the protocol calls the field "Proposed
    # joint angle in milliradians".
    #
    # So the guest was adding a POSITION to a POSITION.  After k proposals
    # the guest believed the arm was at s + p_1 + ... + p_k while the arm
    # was at p_k -- an error that grew by p_k at every step and never came
    # back, and the PROMPT (the only thing the model ever saw about the
    # plant) carried it back to the model on every iteration.
    #
    # These mutations take the fix apart, one decision at a time.

    ("NEW-7: the tracked angle is updated by the DEFECTIVE accumulator "
     "again (a position added to a position: the prompt's angle drifts "
     "without bound)",
     "guest/latch_infer.cpp",
     [("        theta = latch_infer_next_angle(theta, d.action.u_mrad);",
       "        theta += d.action.u_mrad;")]),

    ("NEW-7: the tracked angle is updated by a COMPOUND assignment (the "
     "shape of the defect, whatever the right-hand side says)",
     "guest/latch_infer.cpp",
     [("        theta = latch_infer_next_angle(theta, d.action.u_mrad);",
       "        theta -= latch_infer_next_angle(theta, d.action.u_mrad);")]),

    ("NEW-7: the shipped decision is BYPASSED (the program reads the "
     "proposal and assigns it itself, so the header's rule and the "
     "program's rule are two sources of truth)",
     "guest/latch_infer.cpp",
     [("        theta = latch_infer_next_angle(theta, d.action.u_mrad);",
       "        theta = d.action.u_mrad;")]),

    ("NEW-7: the proposal is NEGATED on the way into the decision (the "
     "angle the model is told about is the wrong way round)",
     "guest/latch_infer.cpp",
     [("        theta = latch_infer_next_angle(theta, d.action.u_mrad);",
       "        theta = latch_infer_next_angle(theta, -d.action.u_mrad);")]),

    ("NEW-7: the shipped header is not INCLUDED (the program cannot call "
     "the decision it is supposed to share with the host test)",
     "guest/latch_infer.cpp",
     [("#include \"latch_infer_angle.h\"\n", "")]),

    ("NEW-7: the tracked angle is not what goes into the PROMPT (the "
     "program keeps one number and shows the model another)",
     "guest/latch_infer.cpp",
     [("build_prompt(theta, user_body, example_u)",
       "build_prompt(0, user_body, example_u)")]),

    ("NEW-7: the NaN branch is REMOVED from the shipped decision (a NaN "
     "proposal would set the tracked angle to 'not a number', although "
     "the supervisor flags it and the PLANT DOES NOT MOVE)",
     "guest/latch_infer_angle.h",
     [("    if (latch_infer_angle_is_nan(proposed)) {\n"
       "        return current;\n"
       "    }\n"
       "    return proposed;",
       "    return proposed;")]),

    ("NEW-7: the NaN test is INVERTED (every REAL proposal is ignored and "
     "the sentinel is applied instead)",
     "guest/latch_infer_angle.h",
     [("    if (latch_infer_angle_is_nan(proposed)) {",
       "    if (!latch_infer_angle_is_nan(proposed)) {")]),

    ("NEW-7: the guest's NaN sentinel is OFF BY ONE (the guest would "
     "treat the most negative LEGAL angle as a fault, and the supervisor "
     "would treat the sentinel as a legal angle -- the two copies of one "
     "wire constant have drifted)",
     "guest/latch_infer_angle.h",
     [("#define LATCH_INFER_NAN_MRAD  ((int32_t)INT32_MIN)",
       "#define LATCH_INFER_NAN_MRAD  ((int32_t)(INT32_MIN + 1))")]),

    ("NEW-7: the shipped decision returns the CURRENT angle instead of "
     "the proposal (the tracked angle never moves, so the prompt is "
     "frozen at the start angle)",
     "guest/latch_infer_angle.h",
     [("    return proposed;\n}", "    return current;\n}")]),

    ("NEW-7: the sentinel is never RECOGNISED (the helper always says "
     "'this is a real angle')",
     "guest/latch_infer_angle.h",
     [("    return (proposed == LATCH_INFER_NAN_MRAD) ? 1 : 0;",
       "    return 0;")]),

    ("NEW-7: the host test stops COUNTING its checks (it still exits 0, "
     "but the gate's minimum-count rule is what catches it)",
     "qnx/latch_infer_angle_test.c",
     [("    ++g_checks;\n", "")]),

    ("NEW-7: the cross-boundary constant is no longer asserted at COMPILE "
     "TIME (the guest's copy of the sentinel and the supervisor's copy "
     "can drift apart again)",
     "qnx/latch_infer_angle_test.c",
     [("_Static_assert(LATCH_INFER_NAN_MRAD == LATCH_NAN_MRAD,\n"
       "               \"the guest's NaN sentinel must be the SUPERVISOR's NaN \"\n"
       "               \"sentinel: one wire constant, one value\");\n", "")]),

    ("NEW-7: the suite is not RUN by `check-governor` (a target that "
     "exists but is never called is a file nobody runs)",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-infer-angle-check\n", "")]),

    ("NEW-7: the host test's build rule does not DEPEND on the shipped "
     "header (a change to the shipped decision would not rebuild the "
     "test that runs it)",
     "qnx/Makefile",
     [("$(BUILD_DIR)/host-sim/latch_infer_angle_test: "
       "../guest/latch_infer_angle.h latch_infer_angle_test.c "
       "latch_protocol.h | dirs",
       "$(BUILD_DIR)/host-sim/latch_infer_angle_test: "
       "latch_infer_angle_test.c latch_protocol.h | dirs")]),

    ("NEW-7: the inference binary's build rule does not DEPEND on the "
     "shipped header (a change to the shipped decision would not rebuild "
     "the binary that runs it)",
     "guest/Makefile",
     [("latch_infer: latch_infer.cpp latch_action.c latch_action.h "
       "latch_infer_angle.h $(LLAMA_BUILD)/CMakeCache.txt",
       "latch_infer: latch_infer.cpp latch_action.c latch_action.h "
       "$(LLAMA_BUILD)/CMakeCache.txt")]),

    ("NEW-7: the protocol stops calling the field a POSITION (the two "
     "sides of the wire would then describe different quantities)",
     "qnx/latch_protocol.h",
     [("Proposed joint angle in milliradians",
       "Proposed joint DELTA in milliradians")]),

    ("NEW-7: the supervisor stops computing the step as the DIFFERENCE "
     "(the guest's inference program relies on the same reading of what "
     "`u_mrad` MEANS)",
     "qnx/latchd.c",
     [("(int64_t)u_mrad - (int64_t)theta_cur",
       "(int64_t)u_mrad + (int64_t)theta_cur")]),
    # ===================== NEW-DOC-6: THE BAKED HOME PATHS ================
    #
    # Nine shipped files used to carry a path under ONE person's home
    # directory: the three BUILD INPUTS (the llama.cpp checkout, the
    # language model, and the Linux guest kernel Image the capture tool
    # boots) and six DOCUMENTS.
    #
    # A build input that names one person's home directory is a build that
    # only works on that person's machine: a judge who clones the
    # repository gets a "file not found" and has no way to tell whether
    # the repository is broken or the path is stale.  A document that
    # names one is worse, because it is an INSTRUCTION -- the reader is
    # told to look in a directory that does not exist for them.
    #
    # These mutations take the fix apart, one site at a time.  They come in
    # THREE shapes, because the gate has THREE rules:
    #
    #   1. the SCAN -- no shipped file may name a home directory at all;
    #   2. the DERIVE rule -- the three build inputs' defaults must come
    #      from the USER'S OWN home directory, so they resolve per user;
    #   3. the OVERRIDE rule -- the defaults must use `?=`, so the
    #      ENVIRONMENT can move them without editing the repository.
    #
    # `docs/evidence/` is deliberately EXEMPT: it is the RECORD of where
    # the measurement happened, and rewriting it would falsify the record.
    #
    # THE DEFECTIVE PATH IS ASSEMBLED, NOT WRITTEN DOWN
    # --------------------------------------------------
    # The gate scans the WHOLE tree, and this battery is part of that
    # tree: if the defective path were written down here, the gate would
    # (correctly) fail on the BATTERY and the BASELINE would be red.  So
    # the prefix is built at RUN TIME out of `_BAD_HOME` above.  A test
    # harness is not an exception to the rule -- it is the one place where
    # the defective string has to exist, and it exists there only as a
    # value, never as shipped text.

    ("NEW-DOC-6: the llama.cpp build input names ONE person's home "
     "directory (the build only works on that machine)",
     "guest/Makefile",
     [("LLAMA_CPP_DIR ?= $(HOME)/tools/llama.cpp",
       "LLAMA_CPP_DIR ?= " + _BAD_HOME + "/tools/llama.cpp")]),

    ("NEW-DOC-6: the llama.cpp build input's default is NOT derived from "
     "the user's own home directory (it is a machine-specific root, so it "
     "is still wrong on every other machine)",
     "guest/Makefile",
     [("LLAMA_CPP_DIR ?= $(HOME)/tools/llama.cpp",
       "LLAMA_CPP_DIR ?= /opt/llama.cpp")]),

    ("NEW-DOC-6: the llama.cpp build input can no longer be OVERRIDDEN by "
     "the environment (`?=` became `=`, so a build machine that keeps "
     "llama.cpp somewhere else would have to edit the repository)",
     "guest/Makefile",
     [("LLAMA_CPP_DIR ?= $(HOME)/tools/llama.cpp",
       "LLAMA_CPP_DIR = $(HOME)/tools/llama.cpp")]),

    ("NEW-DOC-6: the language model names ONE person's home directory "
     "(the asset disk can only be rebuilt on that machine)",
     "qnx/Makefile",
     [("MODEL ?= $(HOME)/models/SmolLM2-135M-Instruct-Q8_0.gguf",
       "MODEL ?= " + _BAD_HOME + "/models/SmolLM2-135M-Instruct-Q8_0.gguf")]),

    ("NEW-DOC-6: the language model's default is NOT derived from the "
     "user's own home directory (it is a machine-specific root)",
     "qnx/Makefile",
     [("MODEL ?= $(HOME)/models/SmolLM2-135M-Instruct-Q8_0.gguf",
       "MODEL ?= /srv/models/SmolLM2-135M-Instruct-Q8_0.gguf")]),

    ("NEW-DOC-6: the language model's location can no longer be OVERRIDDEN "
     "by the environment (`?=` became `=`)",
     "qnx/Makefile",
     [("MODEL ?= $(HOME)/models/SmolLM2-135M-Instruct-Q8_0.gguf",
       "MODEL = $(HOME)/models/SmolLM2-135M-Instruct-Q8_0.gguf")]),

    ("NEW-DOC-6: the capture tool's guest kernel Image is written down "
     "instead of being DERIVED from the user's own home directory",
     "tools/capture_evidence.py",
     [("DEFAULT_GUEST_IMAGE = os.path.expanduser(\n"
       "    \"~/Downloads/linux-6.12/arch/arm64/boot/Image\")",
       "DEFAULT_GUEST_IMAGE = \"" + _BAD_HOME +
       "/Downloads/linux-6.12/arch/arm64/boot/Image\"")]),

    ("NEW-DOC-6: the capture tool's guest kernel Image default is NOT "
     "derived from the user's own home directory (it is a "
     "machine-specific root, so the capture only runs there)",
     "tools/capture_evidence.py",
     [("DEFAULT_GUEST_IMAGE = os.path.expanduser(\n"
       "    \"~/Downloads/linux-6.12/arch/arm64/boot/Image\")",
       "DEFAULT_GUEST_IMAGE = \"/opt/guest/linux/Image\"")]),

    ("NEW-DOC-6: AGENTS.md names ONE person's home directory for the "
     "QNX sysroot (a reader is told to look in a directory that does not "
     "exist for them)",
     "AGENTS.md",
     [("`~/qnx800/target/qnx/usr/include/pthread.h`",
       "`" + _BAD_HOME + "/qnx800/target/qnx/usr/include/pthread.h`")]),

    ("NEW-DOC-6: AGENTS.md names ONE person's home directory for the "
     "QNX signal header",
     "AGENTS.md",
     [("`~/qnx800/target/qnx/usr/include/signal.h`",
       "`" + _BAD_HOME + "/qnx800/target/qnx/usr/include/signal.h`")]),

    ("NEW-DOC-6: the judge's readiness document names ONE person's home "
     "directory for the installed SDP (a judge is told to look in a "
     "directory that does not exist for them)",
     "docs/GOVERNOR_JUDGE_READINESS.md",
     [("`~/qnx800/target/qnx/etc/qversion`",
       "`" + _BAD_HOME + "/qnx800/target/qnx/etc/qversion`")]),

    ("NEW-DOC-6: the gap ledger names ONE person's home directory for "
     "the v12 source documents (which are not in the repository at all)",
     "docs/V12_GAP_LEDGER.md",
     [("The source documents are the v12 audit files "
       "`12_CROSS_VERIFICATION_AND_LOOPHOLE_AUDIT_v12.md`",
       "The source documents are `" + _BAD_HOME + "/Downloads/"
       "12_CROSS_VERIFICATION_AND_LOOPHOLE_AUDIT_v12.md`")]),

    ("NEW-DOC-6: the workflow plan names ONE person's checkout directory "
     "(the document tells the reader which machine the plan was written "
     "on, and that machine is not theirs)",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("**Codebase HEAD:** `e1f4e6b` on branch `main` (this checkout)  ",
       "**Codebase HEAD:** `e1f4e6b` on branch `main` (`" + _BAD_HOME +
       "/Downloads/latch-qnx800/latch`)  ")]),

    ("NEW-DOC-6: the governor workflow plan names ONE person's home "
     "directory for the llama.cpp checkout",
     "docs/plan/02_GOVERNOR_WORKFLOW_AND_INTEGRATION.md",
     [("`llama.cpp` is checked out at `~/tools/llama.cpp`, revision "
       "`44d50873b`, and the host build produces "
       "`~/tools/llama.cpp/build/bin/llama-cli`",
       "`llama.cpp` is checked out at `" + _BAD_HOME +
       "/tools/llama.cpp`, revision `44d50873b`, and the host build "
       "produces `" + _BAD_HOME +
       "/tools/llama.cpp/build/bin/llama-cli`")]),

    ("NEW-DOC-6: the governor workflow plan names ONE person's home "
     "directory for the language model",
     "docs/plan/02_GOVERNOR_WORKFLOW_AND_INTEGRATION.md",
     [("The model is `~/models/SmolLM2-135M-Instruct-Q8_0.gguf`",
       "The model is `" + _BAD_HOME +
       "/models/SmolLM2-135M-Instruct-Q8_0.gguf`")]),
    # ===================== CI-EXPANSION: THE BLIND SPOTS ==================
    #
    # The v13 audit found SEVEN structural blind spots in the CI pipeline.
    # The dangerous shape of a blind spot is that it is INVISIBLE: CI is
    # green, every step passes, and a whole class of code is never
    # compiled, never checked and never measured.
    #
    # The gate `verify_ci_reaches_every_check_it_can_run()` asks the
    # question the blind spots are actually about: IS THERE A CHECK IN
    # THIS TREE THAT CI COULD RUN AND DOES NOT?  It DERIVES the answer
    # from `qnx/Makefile`, `.github/workflows/ci.yml` and the
    # documentation -- there is no hand-written list of "the targets CI
    # should run" -- so a NEW check that is not wired into CI fails the
    # build.
    #
    # These mutations take the gate apart, one RULE at a time:
    #
    #   1. a check the runner CAN run must be REACHED by CI;
    #   2. a check the runner CANNOT run must be EXEMPT, with a REASON;
    #   3. an exemption must name a class the target REALLY needs;
    #   4. an exemption must not be STALE (a target that no longer
    #      exists, or a class the runner has since acquired);
    #   5. a check that verifies a BUILD OUTPUT must BUILD it.
    #
    # The exemption register is a DATA file (`tools/ci_exemptions.tsv`),
    # not part of the checker, so the policy can be taken apart without
    # taking the gate apart.

    ("CI-EXPANSION: the CI image loses the AArch64 cross toolchain AND "
     "the guest-initramfs check is only MENTIONED in a comment, so the "
     "blind spot has no record at all",
     ".github/workflows/ci.yml",
     [("          sudo -n apt-get update || true\n"
       "          sudo -n apt-get install -y gcc-aarch64-linux-gnu || true\n"
       "          aarch64-linux-gnu-gcc --version\n",
       "          sudo -n apt-get update || true\n"),
      ("          make -C qnx check-guest-initrd\n",
       "          # make -C qnx check-guest-initrd\n")]),

    ("CI-EXPANSION: an exemption is DELETED instead of the check being "
     "wired into CI, so the blind spot is no longer even on the record",
     "tools/ci_exemptions.tsv",
     [("check-guest-image\tIMAGE\tthe Linux guest kernel Image is a 30 MiB "
       "binary delivered out of band; the CI runner has no way to obtain "
       "it, and the check exists so that an image is never silently "
       "substituted for another one\n",
       "")]),

    ("CI-EXPANSION: CI no longer checks the guest's plain initramfs, even "
     "though the runner has the cross compiler it needs",
     ".github/workflows/ci.yml",
     [("          make -C qnx check-guest-initrd\n", "")]),

    ("CI-EXPANSION: CI no longer measures the supervisor's static stack "
     "frames, even though the architecture notes tell a reader to run "
     "that measurement and the runner has every tool it needs",
     ".github/workflows/ci.yml",
     [("          make -C qnx stack-usage\n", "")]),

    ("CI-EXPANSION: an exemption carries NO REASON (a class name is a "
     "classification; a reason is an excuse, and the difference between "
     "a recorded limitation and a gap is exactly the reason)",
     "tools/ci_exemptions.tsv",
     [("check-guest-image\tIMAGE\tthe Linux guest kernel Image is a 30 MiB "
       "binary delivered out of band; the CI runner has no way to obtain "
       "it, and the check exists so that an image is never silently "
       "substituted for another one",
       "check-guest-image\tIMAGE\t")]),

    ("CI-EXPANSION: an exemption names a target that no longer exists (a "
     "stale exemption is a hole in the proof: it keeps a name that no "
     "longer means anything)",
     "tools/ci_exemptions.tsv",
     [("check-guest-image\tIMAGE\t",
       "check-guest-image-v2\tIMAGE\t")]),

    ("CI-EXPANSION: an exemption names a blocking class the target does "
     "NOT need, so it would survive a change that removed the real "
     "blocker",
     "tools/ci_exemptions.tsv",
     [("check-guest-image\tIMAGE\t",
       "check-guest-image\tQEMU\t")]),

    ("CI-EXPANSION: the register exempts a check the CI runner CAN now "
     "run (the exemption is stale: the check must be wired into CI "
     "instead)",
     "tools/ci_exemptions.tsv",
     [("evidence\tRECORD\tthe full capture REWRITES the committed archive",
       "evidence\tRECORD\tthe full capture REWRITES the committed archive\n"
       "check-guest-initrd\tCROSS\tthe cross compiler was assumed "
       "unavailable when this register was written")]),

    ("CI-EXPANSION: the tree gains a host-safe check target that the "
     "pipeline does not reach -- the blind spot comes straight back",
     "qnx/Makefile",
     [("\t@echo \"[STACK-USAGE] compiler-reported static frame estimate "
       "-- NOT a runtime high-water mark\"\n",
       "\t@echo \"[STACK-USAGE] compiler-reported static frame estimate "
       "-- NOT a runtime high-water mark\"\n"
       "\n"
       "# A NEW CHECK that the pipeline does not run.\n"
       "check-latch-stack-frame-check: stack-usage\n"
       "\t@grep -q \"latch_simplex_tick\" "
       "$(BUILD_DIR)/stack-usage/host-static-stack-usage.txt\n")]),

    ("CI-EXPANSION: the guest-initramfs check stops BUILDING the "
     "artefact it checks, so it inspects whatever happens to be lying "
     "around instead of the source",
     "qnx/Makefile",
     [("check-guest-initrd: guest-initrd",
       "check-guest-initrd:")]),

    # ------------------------------------------------------------------
    # The rule that says "a check must build what it checks" reads the
    # relation out of the FILES, not out of the recipe's PROSE.  The
    # mutation below removes BOTH the dependency AND the prose that
    # named the producer: a prose-only rule would find nothing to
    # complain about, and the check would inspect whatever happened to
    # be lying around.  So this mutation proves that the FILE relation
    # is what the rule is built on.
    # ------------------------------------------------------------------
    ("CI-EXPANSION: the guest-initramfs check stops BUILDING the "
     "artefact it checks, AND the error message no longer names the "
     "producer -- so only the FILE relation can catch it",
     "qnx/Makefile",
     [("check-guest-initrd: guest-initrd\n"
       "\t@if [ ! -f \"$(GUEST_INITRD)\" ]; then \\\n"
       "\t\techo \"ERROR: the SHIPPED guest initramfs is missing "
       "('$(GUEST_INITRD)').\"; \\\n"
       "\t\techo \"       It is a tracked artefact; restore it from git, or "
       "rebuild it\"; \\\n"
       "\t\techo \"       with 'make guest-initrd-ship'.\"; \\\n",
       "check-guest-initrd:\n"
       "\t@if [ ! -f \"$(GUEST_INITRD)\" ]; then \\\n"
       "\t\techo \"ERROR: the SHIPPED guest initramfs is missing "
       "('$(GUEST_INITRD)').\"; \\\n"
       "\t\techo \"       It is a tracked artefact; restore it from git.\"; "
       "\\\n")]),

    # ===================== CI-EXPANSION-B: THE SANITIZERS ==================
    #
    # The v13 audit's blind spot 4, in its remaining half: the unit
    # suites under ASan/UBSan never ran `latchd.c`, `latch_ingest.c`
    # or `latchctl.c` -- the files that parse untrusted frames, apply
    # the envelope and drive the plant.
    #
    # The gate `verify_sanitizers_cover_the_host_pipeline()` asks the
    # question the blind spot is actually about: DOES THE SANITIZER
    # CHAIN COVER THE WHOLE PIPELINE?  It derives the answer from
    # `qnx/Makefile` -- the binaries `make check` runs, the sources
    # their rules are made of (FOLLOWING THE OBJECT RULES they link),
    # and the sources the `check-asan` recipe compiles with the
    # sanitizer compiler -- so a NEW source file that joins the
    # supervisor and the sanitizer chain does not follow fails the
    # build.
    #
    # These mutations take the gate apart, one RULE at a time:
    #
    #   1. every source of the pipeline's binaries must be compiled by
    #      the sanitizer chain;
    #   2. the chain must RUN the pipeline with the INSTRUMENTED
    #      binaries, in the canonical mode flags;
    #   3. the plain run must use the CANONICAL binaries, so the
    #      comparison is against the canonical pipeline's tape;
    #   4. the chain must COMPARE the two tapes;
    #   5. the chain must depend on what BUILDS the canonical binaries,
    #      so the plain tape cannot be a stale one.

    ("CI-EXPANSION-B: the supervisor's own source is no longer compiled "
     "by the sanitizer chain, so a memory error in the file that parses "
     "untrusted frames and drives the plant is invisible to CI",
     "qnx/Makefile",
     [(_asan_line_for_output("latchd"),
       _asan_line_without("latchd", "latchd.c"))]),

    ("CI-EXPANSION-B: the ingest's own source is no longer compiled by "
     "the sanitizer chain, so the frame parser is never sanitized",
     "qnx/Makefile",
     [(_asan_line_for_output("latch-ingest"),
       _asan_line_without("latch-ingest", "latch_ingest.c"))]),

    ("CI-EXPANSION-B: the operator tool's own source is no longer "
     "compiled by the sanitizer chain",
     "qnx/Makefile",
     [(_asan_line_for_output("latchctl"),
       _asan_line_without("latchctl", "latchctl.c"))]),

    ("CI-EXPANSION-B: the IPC layer is no longer compiled by the "
     "sanitizer chain -- the source the supervisor LINKS is a different "
     "file from the ones it NAMES, so the derivation has to follow the "
     "object rules",
     "qnx/Makefile",
     [(_asan_line_for_output("latchd"),
       _asan_line_without("latchd", "latch_ipc.c"))]),

    ("CI-EXPANSION-B: a NEW source file joins the supervisor and the "
     "sanitizer chain does not follow it -- the blind spot comes "
     "straight back",
     "qnx/Makefile",
     [("$(LATCHD_BIN): latchd.c latch_protocol.h",
       "$(LATCHD_BIN): latchd.c latchlog.c latch_protocol.h")]),

    ("CI-EXPANSION-B: the sanitized pipeline runs the PLAIN supervisor, "
     "so the sanitizers never drive the pipeline at all",
     "qnx/Makefile",
     [("| ./$(BUILD_DIR)/asan/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/asan/suite_tape.csv",
       "| ./$(BUILD_DIR)/host-sim/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/asan/suite_tape.csv")]),

    ("CI-EXPANSION-B: the sanitized pipeline is run in a DIFFERENT mode "
     "from the canonical one, so it is a different pipeline",
     "qnx/Makefile",
     [("| ./$(BUILD_DIR)/asan/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/asan/suite_tape.csv",
       "| ./$(BUILD_DIR)/asan/latchd -m latch.manifest --csv $(BUILD_DIR)/asan/suite_tape.csv")]),

    ("CI-EXPANSION-B: the plain run no longer uses the PLAIN binaries, "
     "so the two tapes are the same tape and the comparison proves "
     "nothing at all",
     "qnx/Makefile",
     [("| ./$(BUILD_DIR)/host-sim/latch-ingest -m latch.manifest -o - | ./$(BUILD_DIR)/host-sim/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/asan/suite_tape_plain.csv",
       "| ./$(BUILD_DIR)/asan/latch-ingest -m latch.manifest -o - | ./$(BUILD_DIR)/asan/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/asan/suite_tape_plain.csv")]),

    ("CI-EXPANSION-B: the two tapes are no longer COMPARED, so "
     "\"it exited zero\" is the only claim left -- and that proves "
     "nothing about the instrumented binaries doing the same WORK",
     "qnx/Makefile",
     [("\tpython3 ../tools/compare_tape_semantics.py "
       "$(BUILD_DIR)/asan/suite_tape_plain.csv $(BUILD_DIR)/asan/suite_tape.csv "
       "--label \"the sanitized pipeline vs the plain pipeline\"\n",
       "")]),

    ("CI-EXPANSION-B: the sanitizer stage no longer depends on what "
     "BUILDS the canonical binaries, so the tape it compares against "
     "can be a stale one from an earlier build",
     "qnx/Makefile",
     [("check-asan: host-sim\n", "check-asan:\n")]),
    # ===================== CI-EXPANSION-C: THE SKIPS =====================
    #
    # The v13 audit's blind spot 2: a gate that could not run printed
    # "[CONSISTENCY PASS] ... skipping ..." -- a PASS that is really a
    # SKIP, indistinguishable from a check that ran and passed.
    #
    # A skip is now a THIRD OUTCOME: it is counted, it names the file
    # that declares it, it carries a REASON, and the summary prints
    # every one of them.  The reasons live in
    # `tools/consistency_skips.tsv` -- DATA, not code -- and these five
    # mutations take that policy apart, one RULE at a time:
    #
    #   1. the register must DECLARE every check that can skip;
    #   2. every entry must carry a reason;
    #   3. an entry must not name a check that does not exist;
    #   4. the reason must NAME THE BLOCKER; and
    #   5. one check must not be declared twice.

    ("CI-EXPANSION-C: a check that can skip is not declared in the "
     "register, so the blind spot is back in the gap it was supposed "
     "to have left",
     "tools/consistency_skips.tsv",
     [("qnx/latch_rpi4.build\tthe payload-existence check resolves every "
       "vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n", "")]),

    ("CI-EXPANSION-C: an entry carries NO REASON, so the limitation is "
     "recorded but not explained",
     "tools/consistency_skips.tsv",
     [("qnx/latch_qemu.build\tthe payload-existence check resolves every "
       "vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n",
       "qnx/latch_qemu.build\t\n")]),

    ("CI-EXPANSION-C: the register names a check this tree does not "
     "have, so it keeps a name that no longer means anything",
     "tools/consistency_skips.tsv",
     [("qnx/latch_rpi4.build\tthe payload-existence check resolves every "
       "vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n",
       "qnx/latch_rpi4.build\tthe payload-existence check resolves every "
       "vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n"
       "qnx/latch_nonexistent.build\tthe payload-existence check resolves "
       "every vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n")]),

    ("CI-EXPANSION-C: the reason does not name WHAT BLOCKS the check, so "
     "it is an assertion rather than an excuse",
     "tools/consistency_skips.tsv",
     [("qnx/latch_qemu_governor.build\tthe payload-existence check "
       "resolves every vdev and shared library this build file ships "
       "against $QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is "
       "a licensed product this machine has not sourced, so the check "
       "cannot run here\n",
       "qnx/latch_qemu_governor.build\tnot available here\n")]),

    ("CI-EXPANSION-C: one check is declared TWICE, so no reader can tell "
     "which reason the gate meant",
     "tools/consistency_skips.tsv",
     [("qnx/latch_rpi4.build\tthe payload-existence check resolves every "
       "vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n",
       "qnx/latch_rpi4.build\tthe payload-existence check resolves every "
       "vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n"
       "qnx/latch_rpi4.build\tthe payload-existence check resolves every "
       "vdev and shared library this build file ships against "
       "$QNX_TARGET/aarch64le, the QNX SDP's sysroot; the SDP is a "
       "licensed product this machine has not sourced, so the check "
       "cannot run here\n")]),

    # ===================== CI-EXPANSION-C: THE CODELAB ===================
    #
    # The v13 audit's blind spot 7: `codelab/dead-mans-handle.md` is the
    # document a judge FOLLOWS, and it was the one judge-facing document
    # no gate read.  Every number it quotes is now DERIVED -- from the
    # signed manifest, the governor contract, the shipped headers, the
    # code and the evidence archive -- so these mutations drift the
    # CODELAB away from the system and the build notices.
    #
    # The last three drift the SOURCE away from the CODELAB, which is
    # the other direction and the one that matters: a codelab that
    # quotes a number the system no longer has is a judge following
    # instructions that do not describe the machine in front of them.

    ("CI-EXPANSION-C: the codelab puts the ingest on the WRONG CPU, so a "
     "judge follows it and pins the wrong process",
     "codelab/dead-mans-handle.md",
     [("on `_cpu-1`", "on `_cpu-9`")]),

    ("CI-EXPANSION-C: the codelab quotes the WRONG lookahead horizon, so "
     "the envelope a judge measures is not the envelope the system "
     "applies",
     "codelab/dead-mans-handle.md",
     [("the 10-tick forward lookahead envelope",
       "the 12-tick forward lookahead envelope")]),

    ("CI-EXPANSION-C: the codelab's bring-up story quotes envelope-veto "
     "counts the evidence archive does not contain",
     "codelab/dead-mans-handle.md",
     [("`51 \u2192 48 \u2192 27 \u2192 7`", "`51 \u2192 48 \u2192 27 \u2192 6`")]),

    ("CI-EXPANSION-C: the codelab quotes a dead-man lease the contract "
     "does not have",
     "codelab/dead-mans-handle.md",
     [("100 ms countdown lease", "200 ms countdown lease")]),

    ("CI-EXPANSION-C: the codelab quotes a flight-recorder page size the "
     "shipped header does not have",
     "codelab/dead-mans-handle.md",
     [("`LATCH_GOV_EVENT_DUMP_MAX` (64) entries per call",
       "`LATCH_GOV_EVENT_DUMP_MAX` (32) entries per call")]),

    ("CI-EXPANSION-C: the SHIPPED HEADER's dump page size changes and "
     "the codelab keeps the old number -- the codelab and the ABI drift "
     "apart",
     "qnx/latch_protocol.h",
     [("#define LATCH_GOV_EVENT_DUMP_MAX 64u",
       "#define LATCH_GOV_EVENT_DUMP_MAX 32u")]),

    ("CI-EXPANSION-C: the SUPERVISOR's coherence mask changes and the "
     "codelab keeps the old modulus -- the codelab and the code drift "
     "apart",
     "qnx/latchd.c",
     [("& 0x00FFFFFFu;", "& 0x0FFFFFFFu;")]),

    ("CI-EXPANSION-C: the wire contract's frame size grows and the "
     "codelab keeps the old size -- the two sides of the trust boundary "
     "drift apart",
     # The codelab's v2 frame-size claim is DERIVED, and the derivation
     # runs through the ONE canonical header now: the guest's alias ->
     # the contract's LATCH_WIRE_FRAME_BYTES.  So the mutation has to
     # break the chain at its head.  (It used to change the guest's
     # literal; when the literal became an alias, the mutation went
     # STALE -- and a stale mutation is a hole in the proof, not a
     # historical curiosity.  It was re-pointed, not deleted.)
     "shared/latch_wire.h",
     [("#define LATCH_WIRE_FRAME_BYTES        32u",
       "#define LATCH_WIRE_FRAME_BYTES        36u")]),

    # ===================== JUDGE-COMMANDS: THE JUDGE'S PATH ================
    #
    # `README.md`, `docs/DEVPOST_SUBMISSION.md` and `docs/DEMO_VIDEO_SCRIPT.md`
    # carry the command blocks a judge is told to PASTE.  On 2026-11-30 those
    # blocks prefixed every repository path with `latch/` -- as if the
    # repository root directory were itself named `latch/` -- so 15 of the
    # documented commands failed with exit 2 on a clean clone.
    #
    # The repository's own consistency gate could not see it: the text is
    # well-formed, and a failure that only appears when the command is
    # EXECUTED is invisible to a gate that only READS.  So the gate now
    # RESOLVES the text instead, and this mutation puts the real defect
    # back: the stale prefix, in the real document, at the real place.
    #
    # It is the REAL defect rather than a synthetic one on purpose: the
    # gate exists because this exact text broke, and a mutation that
    # reproduced a different text would be testing a different rule.
    ("JUDGE-COMMANDS: the README prefixes a documented command with the "
     "repository directory's own name, so a judge's paste fails with "
     "exit 2 on a clean clone",
     "README.md",
     [("`python3 tools/consistency_check.py` (`qnx/Makefile` and",
       "`python3 latch/tools/consistency_check.py` (`qnx/Makefile` and")]),

    # ===================== SHIPPED-FILES: THE DOCUMENTATION SET ===========
    #
    # The CI blind-spot gate derives its obligations from the tree's own
    # documentation, and the documentation set is the SHIPPED set -- the
    # files git would publish -- and not the working directory's contents.
    #
    # The reason is a real, measured defect: the only file in the tree that
    # mentioned `make clean` was `.agents/skills/aports-patch-creation/
    # SKILL.md`, a file that is NOT in the repository at all (`.agents/` is
    # in `.gitignore`).  The gate therefore demanded that CI run `make
    # clean` -- green in CI, red on the author's workstation.  A gate whose
    # verdict depends on the working directory is not a gate.
    #
    # The mutation forces the gate back onto the plain walk, and the
    # CANARY that `make_scratch_copy` plants in a git-IGNORED path is the
    # witness: the walk finds the canary's `make clean`, `clean` becomes
    # an obligation, and the blind-spot gate fails.  The canary is PLANTED
    # rather than inherited so the witness is the same on every machine.
    #
    # WHY THE ANCHOR MOVED, AND WHY THAT IS THE THIRD TIME
    # ------------------------------------------------------
    # This mutation used to anchor on
    #
    #     if proc is not None and proc.returncode == 0 and proc.stdout:
    #
    # -- a line that belonged to the OLD `shipped_files()`, which ran
    # `git ls-files` inline and returned the walk's answer when that
    # condition was false.  The 2026-12-03 rewrite of `shipped_files()`
    # (commit `3d4e668`) moved the git query into its own module-level
    # `_git_shipped_set()` and DELETED that line, so the anchor stopped
    # existing and the battery reported the mutation as **STALE** -- and a
    # stale mutation is a FAILURE of the battery and of CI, not a warning.
    # It was found in CI, in the public artifact for run `47178451176`, on
    # the very commit whose rewrite caused it.
    #
    # **THIS IS THE THIRD TIME, AND THE RULE IS NOW STATED.**  The first
    # was the U-4 pointer mutation in `docs/LATCH-implementation.md` (§4z);
    # the second was the `_ignore_build_dirs()` docstring, which claimed
    # a fallback behaviour the code no longer had; the third is this one.
    # All three are the same shape: **a refactor of a function that a
    # mutation anchors on turns that mutation stale, and the battery
    # correctly screams.**  The battery is not the thing that is broken.
    # The remedy is to re-anchor the mutation onto the CURRENT code
    # shape -- and to re-run the battery after ANY refactor of
    # `tools/consistency_check.py` or `tools/capture_evidence.py`,
    # because those two files carry the anchors.
    #
    # THE NEW ANCHOR, AND WHY IT IS THE RIGHT ONE
    # --------------------------------------------
    # The rule this mutation attacks is the FIRST rule: **the tree's own
    # repository is asked for the answer.**  The new anchor is the call
    # that asks it:
    #
    #     names = _git_shipped_set(root)
    #
    # neutered to `names = None`, so `shipped_files()` never consults the
    # repository the tree carries.  In the battery's scratch copy -- which
    # carries `.git` on purpose (`_ignore_build_dirs()` says so) -- the
    # throwaway-repository branch is skipped as well, because that branch
    # is the one for a tree with NO repository, so the answer degrades to
    # the LAST RESORT: the plain walk.  And the plain walk sees the
    # canary, whose path `.gitignore` excludes, so the CI blind-spot gate
    # derives a `clean` obligation that no judge would ever see, and
    # fails.
    #
    # So the witness is the CANARY, exactly as before -- and the
    # behavioural gate `verify_the_shipped_set_is_the_git_set()` catches
    # it too, because its second half asks a tree WITH a repository and
    # finds the probe's git-IGNORED files in the answer.
    #
    # MEASURED, ON 2026-12-04, against the shipped tree with this
    # mutation applied: git's answer and the walk's answer differ, the
    # canary is in the walk's answer and NOT in git's, and the ONE CI
    # obligation the walk adds and git does not is `clean` -- the target
    # the shipped documentation never tells a reader to run.  So the
    # canary is a genuine SECOND witness, independent of the behavioural
    # gate: the CI blind-spot gate would fail with it too.
    #
    # **WHICH WITNESS FIRES FIRST, AND WHY A READER SHOULD KNOW.**  The
    # behavioural gate is registered earlier in `main()` than the
    # blind-spot gate, and `fail()` exits at the FIRST error -- so the
    # diagnostic the battery prints is the behavioural gate's ("the two
    # answers to \"what does this tree ship?\" DISAGREE"), and the
    # blind-spot gate's own message is never reached.  That is the
    # right order: the behavioural gate names the CAUSE, and the
    # blind-spot gate names the CONSEQUENCE.  A reader who goes looking
    # for the canary in the battery's transcript will not find it, and
    # should not conclude that the canary is dead.
    #
    # (The file counts are deliberately NOT written down here: the git
    # answer's size depends on what the author has untracked and
    # unignored, and the walk's size depends on the author's LOCAL
    # `.agents/` directory, so neither number is a property of the tree.)
    #
    # THIS IS DISTINCT FROM THE SHIPPED-SET FAMILY BELOW.  Those four
    # attack the FALLBACK (the throwaway repository) and the QUERY; this
    # one attacks the PRIMARY (the tree's own repository).  All five are
    # needed: a gate that reads the working directory is wrong in three
    # different ways, and each way has to be broken separately for the
    # proof to mean anything.
    ("SHIPPED-FILES: the documentation set becomes the working directory "
     "again, so a local, git-IGNORED file creates a CI obligation that no "
     "judge would ever see",
     "tools/consistency_check.py",
     [("    root = os.path.abspath(repo_root or REPO_ROOT)\n"
       "    names = _git_shipped_set(root)\n"
       "    if names is not None:\n"
       "        return names\n",
       "    root = os.path.abspath(repo_root or REPO_ROOT)\n"
       "    names = None\n"
       "    if names is not None:\n"
       "        return names\n")]),

    # ===================== FMEA: THE DERIVED DETECTION COLUMN ============
    #
    # `docs/FMEA-LITE.md` v1.0 rated EVERY failure mode as `D = 1`
    # ("immediately & deterministically intercepted"), which is what put
    # every RPN under 100 -- and which was not true of the system: a row
    # detected by an offline hash-chain check is detected AFTER the
    # incident, and a row detected by a deadline-overrun counter has no
    # established bound on WHEN the miss occurs.
    #
    # The consequence was not a wrong table.  The A-Z checklist in
    # `docs/plan/01_LATCH_WORKFLOW.md` reported **row L (Safety Engineering)
    # as `PASS`** on the strength of "ASIL D / SIL 3 / Class C architectural
    # alignment" and "all RPN < 100" -- a sentence a judge could quote as a
    # compliance claim, which is exactly what this repository's own rules
    # forbid.
    #
    # v2.0 DERIVES D from four detection classes and REPORTS the real
    # distribution: seven of nine rows under the project's RPN < 100 goal,
    # with FM-8 (180) and FM-9 (252) ABOVE it and their risk acceptance
    # explicitly OPEN.
    #
    # Six rules, one mutation each.  Every mutation puts back a REAL
    # defect -- the wrong bit number, the wrong arithmetic, the wrong
    # class, the stale count, the compliance claim, the clean PASS -- so
    # the gate is proved against the texts that actually broke.

    ("FMEA: the CRC fault bit goes back to the number version 1.0 used, so "
     "the document names a bit the shipped header does not define",
     "docs/FMEA-LITE.md",
     [("(`LATCH_FAULT_CRC`, **bit 1**)",
       "(`LATCH_FAULT_CRC`, **bit 0**)")]),

    ("FMEA: a row's RPN stops being the product of its own S, O and D, so "
     "the number in the table is one nobody can recompute",
     "docs/FMEA-LITE.md",
     [("no established bound on \"when\". | 4 | **252** |",
       "no established bound on \"when\". | 4 | **250** |"),
      ("**2 of 9** — **FM-8 (180)**, **FM-9 (252)**",
       "**2 of 9** — **FM-8 (180)**, **FM-9 (250)**")]),

    ("FMEA: a row's detection class no longer agrees with its D, so the "
     "Detection column is a rating again instead of a derivation",
     "docs/FMEA-LITE.md",
     [("| **O** — the detection is the **offline** hash-chain check",
       "| **P** — the detection is the **offline** hash-chain check")]),

    ("FMEA: the conclusion's denominator stops being the table's own row "
     "count, so the reported distribution is about some other table",
     "docs/FMEA-LITE.md",
     [("| RPN $\\ge 100$ | **2 of 9** — **FM-8 (180)**, **FM-9 (252)** |",
       "| RPN $\\ge 100$ | **2 of 7** — **FM-8 (180)**, **FM-9 (252)** |")]),

    ("FMEA: the A-Z checklist puts the compliance-class sentence back, so "
     "a judge reading the checklist row gets an ASIL/SIL/Class claim",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("**No ASIL, SIL or Class is claimed, assigned or implied.**",
       "**ASIL D / SIL 3 / Class C architectural alignment.**")]),

    ("FMEA: the A-Z checklist reports Safety Engineering as a clean PASS "
     "again, over a risk acceptance the FMEA itself leaves OPEN",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("| **PART** | `docs/FMEA-LITE.md` v2.0.",
       "| **PASS** | `docs/FMEA-LITE.md` v2.0.")]),

    ("FMEA: a document claims that all the RPNs are under the goal again, "
     "which is the sentence the old checklist quoted",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("**The achieved distribution is 7 of 9 rows under the project's "
       "RPN < 100 goal;",
       "**All RPN < 100 (all RPN < 100); the achieved distribution is 7 of "
       "9 rows under the project's RPN < 100 goal;")]),
    # ===================== PLAIN-CONSOLE: THE CONSOLE DISCIPLINE ==========
    #
    # The plain v1 profile shipped with its nine phase markers printed
    # BETWEEN the phases -- i.e. inside the window in which the
    # supervisor's dead-man is counting.  A console line costs ~30-40 ms
    # of guest time on this platform, the dead-man's lease is 2 ticks
    # (2 ms), and a console burst inside the window is indistinguishable
    # from a guest that stopped talking.
    #
    # MEASURED on the QEMU AArch64 target, 2026-11-29: the shipping tree
    # reproduced the archived bring-up's run 1 EXACTLY -- 84 proposals, 8
    # wire faults, 51 envelope vetoes, last proposal at seq 25 -- against
    # an archive whose canonical session says 84 / 12 / 7 with the last
    # proposal at seq 80.  With the plan moved in front of the first
    # frame, the same tree reported 84 / 12 / 7 and the backlog peak of 28
    # frames -- the archived canonical signature, exactly.
    #
    # Six rules, one mutation each.

    ("PLAIN-CONSOLE: a phase marker moves back inside the supervised "
     "window, so the dead-man expires while the guest is merely printing",
     "guest/latch_guest_init.c",
     [('    phase_marker("[guest] phase 7/9: valid frames\\n");\n'
       '    phase_marker("[guest] phase 8/9: sequence replay -> host SEQ fault\\n");\n',
       '    phase_marker("[guest] phase 8/9: sequence replay -> host SEQ fault\\n");\n'),
      ('    /* ---- Fault class 7: valid frames ---- */\n'
       '    uint32_t last_good_seq = seq;\n',
       '    /* ---- Fault class 7: valid frames ---- */\n'
       '    phase_marker("[guest] phase 7/9: valid frames\\n");\n'
       '    uint32_t last_good_seq = seq;\n')]),

    ("PLAIN-CONSOLE: the console-drain wait is removed, so the host is "
     "still serving the plan when the session opens",
     "guest/latch_guest_init.c",
     [('    sys_sleep_ms(LATCH_PLAIN_CONSOLE_DRAIN_MS);\n', '')]),

    ("PLAIN-CONSOLE: the console-drain wait is shorter than the measured "
     "cost of the plan it is supposed to drain",
     "guest/latch_guest_init.c",
     [('#define LATCH_PLAIN_CONSOLE_DRAIN_MS 2100u\n',
       '#define LATCH_PLAIN_CONSOLE_DRAIN_MS 1000u\n')]),

    ("PLAIN-CONSOLE: the console-drain wait moves BEFORE the plan, so the "
     "plan is still being printed while the wait runs",
     "guest/latch_guest_init.c",
     [('    phase_marker("[guest] phase 1/9: legal ramp (-10 mrad steps) -> host HP\\n");\n',
       '    sys_sleep_ms(LATCH_PLAIN_CONSOLE_DRAIN_MS);\n'
       '    phase_marker("[guest] phase 1/9: legal ramp (-10 mrad steps) -> host HP\\n");\n'),
      ('    sys_sleep_ms(LATCH_PLAIN_CONSOLE_DRAIN_MS);\n\n'
       '    /* ---- Fault class 1: legal ramp (host stays in HP) ---- */\n',
       '\n    /* ---- Fault class 1: legal ramp (host stays in HP) ---- */\n')]),

    ("PLAIN-CONSOLE: the console-drain wait moves AFTER the first frame, so "
     "the dead-man is already counting while the console drains",
     "guest/latch_guest_init.c",
     [('    sys_sleep_ms(LATCH_PLAIN_CONSOLE_DRAIN_MS);\n\n'
       '    /* ---- Fault class 1: legal ramp (host stays in HP) ---- */\n',
       '\n    /* ---- Fault class 1: legal ramp (host stays in HP) ---- */\n'),
      ('    for (int t = 1; t <= 25; ++t) {\n'
       '        if (theta > -150) theta -= 10;\n'
       '        pack_frame(&f, seq++, theta, LATCH_WIRE_FLAG_NONE, 0);\n'
       '        send_frame(hvc_fd, &f);\n'
       '    }\n'
       '    flush_frames(hvc_fd);\n',
       '    for (int t = 1; t <= 25; ++t) {\n'
       '        if (theta > -150) theta -= 10;\n'
       '        pack_frame(&f, seq++, theta, LATCH_WIRE_FLAG_NONE, 0);\n'
       '        send_frame(hvc_fd, &f);\n'
       '        sys_sleep_ms(LATCH_PLAIN_CONSOLE_DRAIN_MS);\n'
       '    }\n'
       '    flush_frames(hvc_fd);\n')]),

    ("PLAIN-CONSOLE: the suite's final silence is shorter than the signed "
     "watchdog, so a marker after the last frame is still inside the "
     "supervised window",
     "guest/latch_guest_init.c",
     [('    sys_sleep_ms(400);\n', '    sys_sleep_ms(1);\n')]),

    ("PLAIN-CONSOLE: a marker is printed after the last frame but BEFORE "
     "the silence, so it lands inside the dead-man's window",
     "guest/latch_guest_init.c",
     [('    flush_frames(hvc_fd);\n\n'
       '    /* ---- Fault class 9: REAL SILENCE ----\n',
       '    flush_frames(hvc_fd);\n'
       '    phase_marker("[guest] phase 9/9: REAL SILENCE\\n");\n\n'
       '    /* ---- Fault class 9: REAL SILENCE ----\n')]),

    ("PLAIN-CONSOLE: a start-up marker is moved back into the retry loop, "
     "so the console traffic before the first frame is larger than the "
     "drain the gate derives",
     "guest/latch_guest_init.c",
     [('        sys_sleep_ms(100);\n',
       '        phase_marker("[guest] waiting for /dev/hvc0...\\n");\n'
       '        sys_sleep_ms(100);\n')]),

    # ===================== TRANSPORT-COVER: THE TRANSPORT'S GAP ==========
    #
    # The supervisor's dead-man is TWO TICKS (2 ms on this target), and the
    # guest->host transport does NOT deliver frames at a steady rate: the
    # hypervisor's virtio-console vdev hands the host what the guest wrote
    # in BURSTS, and the gaps BETWEEN those bursts reach several
    # milliseconds.  MEASURED on the QEMU AArch64 `virt` target on
    # 2026-11-29, with the host side of the transport instrumented: the
    # worst inter-arrival gap was 6296 us -- THREE dead-man windows.
    #
    # A gap longer than the dead-man is indistinguishable from a guest that
    # stopped talking, so what saves the session is the supervisor's
    # PROPOSAL BACKLOG: the shipped producer deliberately OVERRUNS the
    # supervisor's 1 kHz consumption, and the backlog it builds is the
    # cover that absorbs the transport's gaps.
    #
    # The gate `verify_transport_cover_meets_the_deadman()` derives the
    # dead-man window from the signed manifest, the transport's key from
    # the shipped configuration, the required cover from the gap and the
    # tick period, the producer's offer rate from the guest source, and
    # the cover itself from the ARCHIVED session.  Every one of those legs
    # has a mutation here, because a cover that is only asserted is not a
    # cover.
    #
    # Eleven rules, one mutation each.

    ("TRANSPORT-COVER: the register has NO ROW for the transport the shipped "
     "configuration actually uses, so the transport's worst-case gap is not "
     "on the record at all",
     "tools/transport_requirements.tsv",
     [(_transport_row, "")]),

    ("TRANSPORT-COVER: the register's row carries NO REASON, so the gap is a "
     "number with no provenance -- a requirement with no measurement date "
     "is an assertion",
     "tools/transport_requirements.tsv",
     [(_transport_row, _transport_row_field(3, ""))]),

    ("TRANSPORT-COVER: the register's row carries NO CLASS, so nothing says "
     "what KIND of transport the gap belongs to",
     "tools/transport_requirements.tsv",
     [(_transport_row, _transport_row_field(2, ""))]),

    ("TRANSPORT-COVER: the register's reason carries NO DATE, so a reader "
     "cannot tell a measurement from a guess",
     "tools/transport_requirements.tsv",
     [("2026-11-29", "on an earlier session")]),

    ("TRANSPORT-COVER: the register names a DIFFERENT transport, so the "
     "requirement is checked against a transport the tree does not ship on",
     "tools/transport_requirements.tsv",
     [(_transport_row, _transport_row_field(0, "virtio-console:latch-other"))]),

    ("TRANSPORT-COVER: the register's gap is NOT A WHOLE NUMBER of "
     "microseconds, so it is a value nobody measured",
     "tools/transport_requirements.tsv",
     [(_transport_row, _transport_row_field(1, "6296.5"))]),

    ("TRANSPORT-COVER: the register declares the SAME transport TWICE, so no "
     "reader can tell which requirement the gate meant",
     "tools/transport_requirements.tsv",
     [(_transport_row, _transport_row_duplicated)]),

    ("TRANSPORT-COVER: the register's gap is LARGER than the cover the "
     "archived session actually holds, so the requirement is not met by the "
     "evidence the tree ships",
     "tools/transport_requirements.tsv",
     [(_transport_row, _transport_row_field(1, "45000"))]),

    ("TRANSPORT-COVER: the shipped producer no longer OVERRUNS the "
     "supervisor, so it can never build the backlog that covers the "
     "transport's gap",
     "guest/latch_guest_init.c",
     [("#define LATCH_GUEST_PACE_US      200u",
       "#define LATCH_GUEST_PACE_US      4000u")]),

    ("TRANSPORT-COVER: the send path stops USING the flush constant, so the "
     "offer rate the gate derives is not the rate the producer runs at",
     "guest/latch_guest_init.c",
     [("if (tx_frames >= LATCH_GUEST_FLUSH_FRAMES) {",
       "if (tx_frames >= 4) {")]),

    ("TRANSPORT-COVER: the shipped configuration's transport is REPLACED, so "
     "the register's requirement belongs to something the tree no longer "
     "ships on",
     "qnx/latch_qemu_virt.qvmconf",
     [("/proc/boot/latch-ingest -m /proc/boot/latch.manifest",
       "/proc/boot/latch-ingest-v2 -m /proc/boot/latch.manifest")]),

    # ===================== ON-TARGET-CAPTURE: THE CAPTURE'S HONESTY =====
    #
    # The on-target capture used to RUN THE VERIFIER FROM THE OPERATOR
    # SHELL (`latch_verify -m ...`), which the security policy refuses with
    # EPERM because the operator shell deliberately does not hold the
    # `latch/propose` ability -- so the capture could not succeed at all.
    # And a capture that succeeds can still be a WORTHLESS session: a
    # starved session (the dead-man firing because the host was swapping)
    # ends with the same 84 proposals and a PASSING verification, and it
    # says something completely different about the plant.
    #
    # The gate `verify_on_target_capture_is_honest()` therefore checks that
    # the capture boots the TYPED-LAUNCHER image, triggers the verifier
    # through the launcher the image starts as `latch_verify_t`, waits for
    # the handover to be OBSERVED rather than timed, derives the session's
    # signature from the guest policy and ACTS on it, does all of that
    # BEFORE it prunes the archived family or writes any derived file, and
    # records the guest binary's digest from the guest initramfs.
    #
    # One mutation per rule, and TWO for R5a -- the write moved above the
    # check, and the check removed altogether -- because a scoped find can
    # fail in both directions and each direction needs its own proof.  The
    # family's size is whatever `python3 tools/mutation_check.py --list`
    # reports; a number written here would rot the moment the next
    # mutation lands.

    ("ON-TARGET-CAPTURE: the capture boots the DEPLOYMENT image instead of "
     "the typed-launcher one, whose operator shell cannot run the "
     "verification at all",
     "tools/capture_evidence.py",
     [('"latch_qemu_legacy_verify.ifs"', '"latch_qemu.ifs"')]),

    ("ON-TARGET-CAPTURE: the verifier is run FROM THE OPERATOR SHELL, which "
     "the security policy refuses with EPERM -- and granting it would let "
     "an operator impersonate the guest",
     "tools/capture_evidence.py",
     [('send("echo start > /dev/shmem/latch_verify_trigger")',
       'send("latch_verify -m /proc/boot/latch.manifest; echo VERIFY_RC=$?")')]),

    ("ON-TARGET-CAPTURE: the typed launcher is NEVER TRIGGERED, so the "
     "verifier never runs under `latch_verify_t` and the capture has no "
     "verification to archive",
     "tools/capture_evidence.py",
     [('send("echo start > /dev/shmem/latch_verify_trigger")',
       'send("echo no-trigger > /dev/shmem/unused")')]),

    ("ON-TARGET-CAPTURE: the handover is TIMED rather than OBSERVED, so a "
     "timing accident is dressed up as a safety result",
     "tools/capture_evidence.py",
     [('re.search(r"Writer Held\\s*:\\s*([01])\\b", new)',
       're.search(r"NeverHeld\\s*:\\s*([01])\\b", new)')]),

    ("ON-TARGET-CAPTURE: the signature's verdict is NEUTERED, so the "
     "capture computes the right number and then ignores it",
     "tools/capture_evidence.py",
     [("    if wrong:\n", "    if False:\n")]),

    ("ON-TARGET-CAPTURE: the signature's COMPARISON is inverted, so a "
     "starved session is accepted as a healthy one",
     "tools/capture_evidence.py",
     [("got[k] != expected[k]", "got[k] == expected[k]")]),

    ("ON-TARGET-CAPTURE: the signature's QUARANTINE is removed, so a "
     "starved session is published under a healthy session's name",
     "tools/capture_evidence.py",
     [('        return _quarantine(\n'
       '            out, ts,\n'
       '            "the session\'s signature is %s, but the guest policy\'s DESIGNED "\n'
       '            "signature is %s. A session that does not match is a STARVED "\n'
       '            "session: the supervisor failed closed, retracted the plant to "\n'
       '            "home, and most of the guest\'s frames were vetoed for a reason "\n'
       '            "that has nothing to do with the guest. %s"\n'
       '            % (", ".join("%s=%s" % (k, got[k]) for k in expected),\n'
       '               ", ".join("%s=%s" % (k, expected[k]) for k in expected),\n'
       '               starvation_diagnosis(status_text)))\n',
       '        print("[ON-TARGET] the session\'s signature is %s, but the guest "\n'
       '              "policy\'s DESIGNED signature is %s."\n'
       '              % (", ".join("%s=%s" % (k, got[k]) for k in expected),\n'
       '                 ", ".join("%s=%s" % (k, expected[k]) for k in expected)))\n')]),

    ("ON-TARGET-CAPTURE: the quarantine compares the supervisor's decision "
     "latency against a HARD-CODED dead-man window instead of the SIGNED "
     "one, so a contract change would silently make the diagnosis wrong",
     "tools/capture_evidence.py",
     [("return period_us * watchdog_ticks * 1000", "return 2000000")]),

    ("ON-TARGET-CAPTURE: a derived file is written BEFORE the signature is "
     "checked, so a quarantined run leaves the archive's quotable numbers "
     "describing a session the archive does not contain",
     "tools/capture_evidence.py",
     # THE ANCHOR CARRIES THE PRECEDING LINE ON PURPOSE.  The bare
     # `expected = guest_expected_signature()` occurs THREE times in this
     # file (the diagnosis, the quarantine's default-argument path, and the
     # on-target scenario), so a mutation anchored on it alone cannot be
     # applied -- and applying it at the wrong site would move the write
     # into a function that never writes one.  The preceding
     # `status_text = section("status", "verify")` line occurs exactly
     # once, immediately before the scenario's own derivation, so the
     # two-line anchor pins the mutation to the site the gate watches.
     # (Measured 2026-12-05: the bare anchor reported SKIP -- occurs 3
     # times -- and a SKIP is a hole in the proof, not a pass.)
     [('    status_text = section("status", "verify")\n'
       '    expected = guest_expected_signature()\n',
       '    status_text = section("status", "verify")\n'
       '    write(os.path.join(args.out, "derived", "on-target-metrics.txt"),\n'
       '          "the session has not been checked yet")\n'
       '    expected = guest_expected_signature()\n')]),

    # AND THE OTHER DIRECTION: THE CHECK REMOVED FROM THE SCENARIO
    # ALTOGETHER.  R5a's scoped find now FAILS when the derivation is not
    # in `scenario_on_target` at all -- a find that comes back empty has
    # established nothing, so it must not read as "the order holds".  This
    # mutation is what proves that branch can fire: without it the branch
    # would be unexercised code in a gate that exists to be able to fail.
    ("ON-TARGET-CAPTURE: the on-target scenario stops deriving the guest "
     "policy's DESIGNED signature entirely, so nothing in the capture "
     "compares the session with what the guest was supposed to send",
     "tools/capture_evidence.py",
     [('    status_text = section("status", "verify")\n'
       '    expected = guest_expected_signature()\n',
       '    status_text = section("status", "verify")\n')]),

    ("ON-TARGET-CAPTURE: the capture's PROVENANCE digest is computed over "
     "the QNX image instead of the guest binary, so the archive's claim to "
     "name the code that ran is a claim about the wrong file",
     "tools/capture_evidence.py",
     [("sha256_file(guest_initrd)", "sha256_file(ifs)")]),

    ("ON-TARGET-CAPTURE: the capture target does not depend on the image's "
     "BUILD, so a capture silently records whatever image was lying around",
     "qnx/Makefile",
     [("evidence-on-target: ifs-qemu-legacy-verify",
       "evidence-on-target:")]),

    # ===================== FIGURE-PARSER: THE SCANNER READS NUMBERS ======
    #
    # A scanner that cannot read a CORRECT number is a scanner that will
    # excuse a wrong one: it reports the document as wrong when the
    # document is right, and the obvious "fix" -- editing the document --
    # is how a wrong figure gets laundered into a right-looking sentence.
    #
    # The time-figure scanner used to allow exactly ONE thousands-separator
    # group, so "1,313,904 ns" was cut in half and read as "313,904 ns".
    # The README quotes the on-target maximum decision latency, and that
    # maximum is a number in the millions -- so the scanner's own bug made
    # the faithful document look wrong.
    #
    # One rule, one mutation: the pattern lives in ONE place and BOTH
    # scanners use it, so a mutation here takes both of them down at once.
    # (A second mutation aimed at the U-4 percentile scanner alone was
    # written and then DELETED: that rule fires on the PRESENCE of a
    # percentile, not on its value, so the scanner's reading of the number
    # makes no difference to the verdict -- a mutation that cannot change
    # the outcome is a hole in the proof, not a proof.)

    ("FIGURE-PARSER: the figure scanner reads only ONE thousands-separator "
     "group, so a figure in the millions is cut in half and the document "
     "that quotes it faithfully is reported as wrong",
     "tools/consistency_check.py",
     [(r'_FIGURE_NUMBER = (r"(?:\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:[.,]\d+)?)")',
       r'_FIGURE_NUMBER = (r"(?:\d+(?:[.,]\d+)?)")')]),

    # ============= SHIPPED-ARTEFACT: A BUILD MUST NOT OVERWRITE IT =======
    #
    # The guest initramfs is a TRACKED binary, and a cross-compiled
    # binary is TOOLCHAIN-DEPENDENT: the compiler identifies itself in
    # the ELF's `.comment` section, so the hosted runner's GCC produces
    # different bytes from the author's even from identical sources.
    #
    # The build used to write the tracked path DIRECTLY.  On the hosted
    # runner that left the checkout holding a DIFFERENT binary than the
    # repository ships, and the on-target archive's provenance -- which
    # names the shipped binary by digest -- then looked STALE when it
    # was not.  The gate was right and the build was wrong.
    #
    # Four rules, four mutations: the build output is a different file;
    # the build does not touch the shipped path; exactly one target
    # refreshes the shipped artefact; and the check COMPARES the two.

    ("SHIPPED-ARTEFACT: the build output and the shipped initramfs are the "
     "SAME file, so a build overwrites the artefact the repository ships",
     "qnx/Makefile",
     [("GUEST_INITRD_BUILD ?= $(BUILD_DIR)/guest-linux-guest.initrd",
       "GUEST_INITRD_BUILD ?= $(GUEST_INITRD)")]),

    ("SHIPPED-ARTEFACT: the `guest-initrd` build writes the SHIPPED path "
     "directly, so the hosted runner's rebuild replaces the repository's "
     "binary with the builder's",
     "qnx/Makefile",
     [("gzip -n -9 > $(abspath $(GUEST_INITRD_BUILD))",
       "gzip -n -9 > $(abspath $(GUEST_INITRD))")]),

    ("SHIPPED-ARTEFACT: the `guest-initrd-ship` target is gone, so there "
     "is no way to refresh the shipped artefact as a deliberate ACT",
     "qnx/Makefile",
     [("guest-initrd-ship: guest-initrd\n", "")]),

    ("SHIPPED-ARTEFACT: the target that refreshes the shipped artefact is "
     "RENAMED, so the rule that names the one target allowed to write the "
     "tracked path no longer matches",
     "qnx/Makefile",
     [("guest-initrd-ship: guest-initrd\n", "guest-initrd-refresh: guest-initrd\n")]),

    ("SHIPPED-ARTEFACT: `check-guest-initrd` does not COMPARE the shipped "
     "initramfs with a fresh build, so nothing notices when the shipped "
     "artefact drifts away from the sources",
     "qnx/Makefile",
     [("python3 ../tools/verify_guest_initrd_freshness.py $(GUEST_INITRD) "
       "$(GUEST_INITRD_BUILD)", ":")]),

    ("SHIPPED-ARTEFACT: the freshness checker cannot tell a STALE "
     "artefact from a DIFFERENT TOOLCHAIN, so it would fail every run on "
     "a different compiler -- and be deleted",
     "tools/verify_guest_initrd_freshness.py",
     [("Investigate source, flags and toolchain differences",
       "Do not investigate differences"),
      ("this comparison cannot determine whether the shipped binary",
       "this comparison proves the shipped binary")]),

    ("SHIPPED-ARTEFACT: self-comparison is presented as a freshness pass",
     "tools/verify_guest_initrd_freshness.py",
     [("if shipped.samefile(built):", "if False:")]),

    ("SHIPPED-ARTEFACT: CI RUNS the target that refreshes the tracked "
     "initramfs, so the job leaves the checkout holding a DIFFERENT binary "
     "than the repository ships -- and the on-target archive's provenance, "
     "which names the shipped binary by digest, then looks stale when it "
     "is not",
     ".github/workflows/ci.yml",
     [("          make -C qnx check-guest-initrd\n",
       "          make -C qnx guest-initrd-ship\n"
       "          make -C qnx check-guest-initrd\n")]),

    ("SHIPPED-ARTEFACT: the exemption that keeps the artefact-refresh "
     "target off the CI runner is DELETED, so the target that rewrites a "
     "tracked artefact is no longer even on the record",
     "tools/ci_exemptions.tsv",
     [("guest-initrd-ship\tRECORD\t", "guest-initrd-refresh\tRECORD\t")]),

    # ===================== CI-EXPANSION-D: THE ON-TARGET RUNNER ==========
    #
    # The hosted runner has no QNX SDP, no QEMU and no guest Image, so every
    # check that needs one of them is a blind spot ON THAT RUNNER -- the
    # v13 audit's blind spot 1, which no amount of hosted CI can close.
    # The remedy is a SECOND runner, and a second runner creates six new
    # ways to be wrong.  Each rule has its own mutation here.
    #
    #   1. the on-target workflow asks for a HOSTED runner;
    #   2. a HOSTED job hides in the on-target workflow (or in any other
    #      workflow but ci.yml);
    #   3. the HOSTED pipeline claims the self-hosted runner;
    #   4. the self-hosted workflow is triggered by a PUSH;
    #   5. the on-target workflow stops reaching a check the HOSTED
    #      pipeline does not reach either -- the two runners are never
    #      credited to each other, so the on-target workflow has to reach
    #      it itself;
    #   6. the on-target EXEMPTION REGISTER loses a row, or names a class
    #      the target does not need, or carries no reason;
    #   7. the local CI mirror STOPS skipping the self-hosted job, so it
    #      would report a pipeline green that it never ran;
    #   8. the workflow parser cannot see the `runs-on` label, so the gate
    #      would not know which runner the job asks for.

    ("CI-EXPANSION-D: the on-target workflow asks for a HOSTED runner, so "
     "the checks that need the QNX SDP, QEMU and the guest Image have no "
     "runner at all -- the blind spot the second runner was meant to close",
     ".github/workflows/on-target.yml",
     [("    runs-on: [self-hosted, linux, qnx-sdp]\n",
       "    runs-on: [ubuntu-24.04]\n")]),

    ("CI-EXPANSION-D: a HOSTED job hides in the on-target workflow, where "
     "the blind-spot gate -- which reads ci.yml -- cannot see a check the "
     "hosted runner never reaches",
     ".github/workflows/on-target.yml",
     [("jobs:\n  on-target-verification:\n",
       "jobs:\n  hosted-sneak:\n"
       "    name: A Hosted Job In The On-Target Workflow\n"
       "    runs-on: ubuntu-24.04\n"
       "    steps:\n"
       "      - name: Nothing\n"
       "        run: echo \"this job runs on the hosted runner\"\n"
       "  on-target-verification:\n")]),

    ("CI-EXPANSION-D: the HOSTED pipeline claims the self-hosted runner, so "
     "a green hosted CI would be a claim about a machine that holds a QNX "
     "licence",
     ".github/workflows/ci.yml",
     [("    runs-on: ubuntu-24.04\n",
       "    runs-on: [self-hosted, linux, qnx-sdp]\n")]),

    ("CI-EXPANSION-D: the self-hosted workflow is triggered by a push, so "
     "every push of every branch runs on a licensed workstation",
     ".github/workflows/on-target.yml",
     [("on:\n  workflow_dispatch:\n",
       "on:\n  push:\n    branches: [ \"**\" ]\n  workflow_dispatch:\n")]),

    ("CI-EXPANSION-D: the on-target workflow stops reaching a check that "
     "the HOSTED pipeline does not reach either -- the two runners are "
     "never credited to each other, so the on-target workflow has to reach "
     "it itself",
     ".github/workflows/on-target.yml",
     [("          make -C qnx verify-qemu\n", "")]),

    ("CI-EXPANSION-D: the on-target EXEMPTION REGISTER loses a row instead "
     "of the check being reached, so the blind spot is no longer even on "
     "the record",
     "tools/ci_on_target_exemptions.tsv",
     [("check-guest-disk\tMODEL\tthe asset disk is built from the 138 MiB "
       "language model AND the AArch64 inference binary, neither of which "
       "is tracked in this repository; the disk is delivered to the guest "
       "out of band, so even a runner with the QNX SDP, QEMU and the guest "
       "Image cannot build it\n", "")]),

    ("CI-EXPANSION-D: an on-target exemption names a class the target does "
     "not need, so it would survive a change that removed the real blocker",
     "tools/ci_on_target_exemptions.tsv",
     [("guest-initrd-ship\tRECORD\t", "guest-initrd-ship\tQEMU\t")]),

    ("CI-EXPANSION-D: an on-target exemption carries NO REASON, so the "
     "limitation is recorded but not explained",
     "tools/ci_on_target_exemptions.tsv",
     [("guest-initrd-ship\tRECORD\tthis target REWRITES the tracked guest "
       "initramfs, which the archived on-target session's provenance names "
       "BY DIGEST; refreshing it invalidates that session, so it must be "
       "followed by a re-capture of the evidence and a commit. A runner "
       "must leave the checkout holding the artefact it is testing\n",
       "guest-initrd-ship\tRECORD\t\n")]),

    ("CI-EXPANSION-D: the local CI mirror STOPS skipping the self-hosted "
     "job, so it would report a pipeline green that it never ran",
     "tools/run_ci_locally.py",
     [("            skipped = \"self-hosted\" in job[\"runs_on\"]\n",
       "            skipped = False\n")]),

    ("CI-EXPANSION-D: the workflow parser cannot see the `runs-on` label, "
     "so the gate would not know which runner a job asks for -- and a "
     "self-hosted pipeline would look like a hosted one",
     "tools/workflow_jobs.py",
     [("                elif key == \"runs-on\":\n",
       "                elif key == \"runs-on-typo\":\n")]),

    # ===================== THE MUTATION COUNT IS DERIVED ==================
    #
    # The battery's size is a fact about the code, and a document that
    # copies it is out of date the moment the next mutation lands -- in
    # the worst way, because a stale number is not a failing build, it
    # is a confident sentence that is wrong.  These mutations take the
    # rule apart, one half at a time:
    #
    #   1. a live document writes the count down;
    #   2. the CHANGELOG's historical exemption is removed;
    #   3. the pointer to the listing command is removed.

    ("MUTATION-COUNT: a live document writes down the mutation battery's "
     "TOTAL count, so the sentence is out of date the moment the next "
     "mutation lands -- and a stale number is not a failing build, it is "
     "a confident sentence that is wrong",
     "AGENTS.md",
     [("**real measured defect** — and requires the checker to fail on "
       "every\none. The battery's **size is derived, not written down "
       "here**: run",
       "**real measured defect** — 363 mutations — and requires the "
       "checker to fail\non every one. The battery's **size is derived, "
       "not written down here**: run")]),

    ("MUTATION-COUNT: the CHANGELOG's exemption is removed, so a HISTORICAL "
     "record -- which says what was true at that release -- is judged by "
     "the live rule, and rewriting the history becomes the price of "
     "passing",
     "tools/consistency_check.py",
     [("    historical = {\"CHANGELOG.md\"}",
       "    historical = set()")]),

    ("MUTATION-COUNT: the document that describes the battery stops saying "
     "HOW to see it, so 'do not copy the number' forbids the answer "
     "without offering the question",
     "README.md",
     [("tools/mutation_check.py --list", "tools/mutation_check.py")]),

    # ===================== THE WIRE CONTRACT ============================
    #
    # The v2 frame is implemented TWICE -- the guest packs it, the host
    # parses it -- and the constants it is made of used to be written out
    # in each implementation, with NOTHING that compared them.  They now
    # live in ONE header (`shared/latch_wire.h`) that both sides include,
    # and the gate proves that no copy has crept back in and that the two
    # implementations still agree about every byte.
    #
    # The failures that duplication allows are not all loud.  A magic
    # that differs drops every frame and looks like a transport problem.
    # A CRC coverage that differs drops every frame and looks like noise.
    # A FIELD OFFSET that differs drops NOTHING at all: the supervisor
    # reads the wrong number and applies the wrong angle.
    #
    # Each mutation below takes one of those properties away.

    ("WIRE-CONTRACT: the contract's magic changes, so the guest's producer "
     "and the host's parser stop speaking the same protocol -- and the "
     "symptom would be 'the guest went quiet', not 'the magic is wrong'",
     "shared/latch_wire.h",
     [("#define LATCH_WIRE_MAGIC              0x4C415448u",
       "#define LATCH_WIRE_MAGIC              0x4C415449u")]),

    ("WIRE-CONTRACT: a field offset in the contract drifts away from the "
     "guest's own packed struct, so the host's parser reads a DIFFERENT "
     "NUMBER and applies the wrong angle -- which is not a failure at all",
     "shared/latch_wire.h",
     [("#define LATCH_WIRE_OFF_SEQ            8u",
       "#define LATCH_WIRE_OFF_SEQ            9u")]),

    ("WIRE-CONTRACT: the CRC's TAIL coverage no longer reaches the end of "
     "the frame, so the two sides cover different bytes and every frame is "
     "rejected",
     "shared/latch_wire.h",
     [("#define LATCH_CRC_TAIL_BYTES          12u",
       "#define LATCH_CRC_TAIL_BYTES          11u")]),

    ("WIRE-CONTRACT: the contract's TAIL offset is derived from the wrong "
     "quantity, so the coverage and the frame's size no longer line up",
     "shared/latch_wire.h",
     [("(LATCH_WIRE_FRAME_BYTES - LATCH_CRC_TAIL_BYTES)",
       "(LATCH_WIRE_FRAME_BYTES - LATCH_CRC_COVERED_BYTES)")]),

    ("WIRE-CONTRACT: the contract grows a libc dependency, so the guest's "
     "-nostdlib -ffreestanding build breaks -- and the guest is the side "
     "the host cannot fix",
     "shared/latch_wire.h",
     [("#include <stddef.h>\n",
       "#include <stddef.h>\n#include <stdio.h>\n")]),

    ("WIRE-CONTRACT: a literal copy of the magic creeps back into the "
     "guest's header, so there are two definitions again and the next "
     "edit can change only one of them",
     "guest/latch_action.h",
     [("#define LATCH_WIRE_V2_MAGIC      LATCH_WIRE_MAGIC",
       "#define LATCH_WIRE_V2_MAGIC      0x4C415448u")]),

    ("WIRE-CONTRACT: the guest's header stops including the contract, so "
     "the guest is back to a private copy of the format -- and the build "
     "breaks, because the aliases now point at nothing",
     "guest/latch_action.h",
     [('#include "../shared/latch_wire.h"\n', "")]),

    ("WIRE-CONTRACT: the guest's packed struct loses its `packed` "
     "attribute, so the compiler may INSERT PADDING and the struct's "
     "field offsets stop being the wire's field offsets",
     "guest/latch_action.h",
     [("typedef struct __attribute__((packed)) {",
       "typedef struct {")]),

    ("WIRE-CONTRACT: the host's parser reads the sequence number at the "
     "wrong offset, so it applies a stale sequence number to a frame that "
     "is otherwise perfect -- and nothing is dropped, so nothing complains",
     "qnx/governor_wire.c",
     [("uint32_t seq = load_le32(frame + LATCH_WIRE_OFF_SEQ);",
       "uint32_t seq = load_le32(frame + LATCH_WIRE_OFF_SEQ + 1u);")]),

    ("WIRE-CONTRACT: the host's CRC coverage changes, so the host rejects "
     "every frame the guest considers well formed -- and the symptom looks "
     "exactly like a noisy transport",
     "qnx/governor_wire.c",
     [("crc = crc32_update(crc, frame, LATCH_CRC_COVERED_BYTES);",
       "crc = crc32_update(crc, frame + 1u, LATCH_CRC_COVERED_BYTES);")]),

    ("WIRE-CONTRACT: the guest's CRC coverage SHIFTS by one byte, so the "
     "guest packs frames the host rejects -- and the guest goes quiet on "
     "the target with nothing in the log to say why",
     "guest/latch_action.c",
     [("crc_input[i] = p[i];", "crc_input[i] = p[i + 1u];")]),

    ("WIRE-CONTRACT: the Python producer's copy of the magic drifts, so "
     "the 200-tick suite's frames are no longer the frames the supervisor "
     "expects",
     "guest/liar.py",
     [("LATCH_WIRE_MAGIC = 0x4C415448", "LATCH_WIRE_MAGIC = 0x4C415449")]),

    ("WIRE-CONTRACT: the Python SDK's copy of the magic drifts, so the "
     "tools and the supervisor stop speaking the same protocol",
     "tools/governor_client.py",
     [("WIRE_MAGIC: int = 0x4C415448", "WIRE_MAGIC: int = 0x4C415449")]),

    ("WIRE-CONTRACT: the Python producer's copy of the NaN sentinel "
     "drifts, so 'no proposal' stops meaning the same thing on the two "
     "sides",
     "guest/liar.py",
     [("LATCH_NAN_MRAD = -2147483648", "LATCH_NAN_MRAD = -2147483647")]),

    ("WIRE-CONTRACT: the GUEST's own packed struct grows a byte the "
     "contract does not know about, so the guest's frame and the host's "
     "frame are different lengths -- and the codelab's size claim still "
     "matches the contract, because the contract is what the codelab is "
     "derived from",
     "guest/latch_action.h",
     [("    uint32_t unit_id;\n} latch_wire_v2_t;",
       "    uint32_t unit_id;\n    uint8_t  padding;\n} latch_wire_v2_t;")]),

    # ===================== FZ-01: THE AXIS SPAN ===========================
    #
    # The span is `max - min`, derived from the SIGNED bounds, and two
    # int32 bounds can be 2^32 - 1 counts apart.  Stored in an int32 and
    # computed in 32 bits, that subtraction OVERFLOWS a signed integer --
    # UNDEFINED behaviour, which UBSan traps:
    #
    #   runtime error: signed integer overflow:
    #     2147483647 - -2147483648 cannot be represented in type 'int32_t'
    #
    # and which a wrapping build turns into a span that is not the span.
    #
    # Three rules, three mutations: the field is 64 bits; the subtraction
    # is widened on BOTH operands; and an axis whose bounds run the wrong
    # way is INADMISSIBLE rather than carried as a negative span.

    ("FZ-01: the axis span goes back to 32 bits, so a full-range axis "
     "overflows a signed integer and the span that survives is not the span",
     "qnx/latch_manifest.h",
     [("    int64_t  fullscale_counts_span;", "    int32_t  fullscale_counts_span;")]),

    ("FZ-01: only ONE operand of the span subtraction is widened, so the "
     "arithmetic is still done in 32 bits -- a 64-bit FIELD alone does not "
     "fix an overflow in the EXPRESSION",
     "qnx/latch_manifest.c",
     [("                        (int64_t)out_m->axes[idx].max - (int64_t)out_m->axes[idx].min;",
       "                        (int64_t)out_m->axes[idx].max - out_m->axes[idx].min;")]),

    ("FZ-01: an axis with INVERTED bounds is accepted, so the span is "
     "negative and the actuator's counts-per-unit calibration is derived "
     "from a number that describes no plant",
     "qnx/latch_manifest.c",
     [("            if (m->axes[i].min > m->axes[i].max) {",
       "            if (0) {")]),

    # ===================== N-16: THE ZERO-SPAN AXIS =========================
    #
    # `min == max` is an ORDERED pair, so the old `min > max` test let it
    # through -- and the review's own Fix for this finding asks for
    # `max <= min` to be rejected.  An axis with NO TRAVEL does not describe
    # a plant, and because the supervisor derives the actuation scale from
    # the axis's two HALVES separately, a zero-span axis produces a scale
    # built from ONE half of the axis and ONE half of the envelope.
    #
    # Three rules, three mutations: the zero-span check is there; the
    # loader's diagnostic says WHICH refusal it is; and the shipped host
    # test exercises the case.

    ("N-16: an axis with a ZERO span is accepted, so a plant description "
     "with no travel at all is admitted -- and the supervisor derives its "
     "actuation scale from ONE half of the axis and ONE half of the "
     "envelope",
     "qnx/latch_manifest.c",
     [("            if (m->axes[i].min == m->axes[i].max) {",
       "            if (0) {")]),

    ("N-16: the loader refuses a zero-span axis but does not say SO, so the "
     "two refusals -- an INVERTED axis and an EMPTY one -- read as the "
     "same operational story",
     "qnx/latch_manifest.c",
     [("\"Axis %u has a zero span (min %d == max %d): an axis \"",
       "\"Axis %u has an empty range (min %d == max %d): an axis \"")]),

    ("N-16: the shipped host test stops exercising the ZERO-SPAN axis, so "
     "the new admissibility rule is not covered by the test that runs in "
     "CI",
     "qnx/latch_manifest_test.c",
     [("zero span", "empty range", "all"),
      ("ZERO span", "EMPTY range", "all")]),

    # ===================== N-07: THE PRODUCER TAG ===========================
    #
    # `-t` used to be parsed with a bare `(uint16_t)strtoul()`, so
    # `-t 65537` became tag 1 -- the DEFAULT, and the PRODUCTION tag --
    # and a caller that asked for a FOREIGN producer's tag silently became
    # the owner.  The rule lives in a shipped header now, because the rule
    # is about what the wire format can carry.
    #
    # Four rules, four mutations: the bridge does not narrow; the range is
    # the range the field can carry; the parse is digits-only; and the
    # bridge REFUSES on the decision rather than computing and ignoring it.

    ("N-07: the bridge narrows the producer tag again, so `-t 65537` becomes "
     "the PRODUCTION tag 1 and a caller that asked for a foreign producer's "
     "tag silently becomes the owner",
     "qnx/latch_ingest.c",
     [("            case 't':\n"
       "                producer_tag_text = optarg;\n"
       "                break;",
       "            case 't':\n"
       "                producer_tag_text = optarg;\n"
       "                producer_tag = (uint16_t)strtoul(optarg, NULL, 10);\n"
       "                break;")]),

    ("N-07: the admissible range admits a value the uint16_t field cannot "
     "carry, so the range is no longer the range the wire format has",
     "qnx/latch_ingest_start.h",
     [("#define LATCH_INGEST_TAG_MAX 0xFFFFu",
       "#define LATCH_INGEST_TAG_MAX 0x10000u")]),

    ("N-07: the parse stops being DIGITS-ONLY, so `strtoull()` interprets a "
     "sign, a leading space and a trailing word -- and `-t -1` becomes the "
     "top of the range instead of a refusal",
     "qnx/latch_ingest_start.h",
     [("    for (const char *p = text; *p != '\\0'; ++p) {\n"
       "        if (*p < '0' || *p > '9') {\n"
       "            return LATCH_INGEST_START_REFUSE_TAG_SYNTAX;\n"
       "        }\n"
       "    }",
       "    /* MUTATED: the digits-only pre-check is gone. */")]),

    ("N-07: the bridge computes the producer tag's decision and then IGNORES "
     "it, so a decision that says REFUSE starts the bridge anyway",
     "qnx/latch_ingest.c",
     [("    if (!latch_ingest_start_allowed(tag_decision)) {",
       "    if (latch_ingest_start_allowed(tag_decision)) {")]),

    ("N-07: the producer tag's refusal is conditioned on a LITERAL instead of "
     "the decision it just computed, so the decision is computed and then "
     "IGNORED",
     "qnx/latch_ingest.c",
     [("    if (!latch_ingest_start_allowed(tag_decision)) {",
       "    if (!latch_ingest_start_allowed((latch_ingest_start_decision_t)0)) {")]),

    # ===================== THE POLARITY OF A REFUSAL =========================
    #
    # A REFUSAL has to fire when the decision says REFUSE.  The shipped
    # spelling is the NEGATED allowed-test:
    #
    #     if (!latch_ingest_start_allowed(<decision>)) { ... return EXIT_FAILURE; }
    #
    # The INVERTED spelling -- `if (latch_ingest_start_allowed(<decision>))`
    # -- keeps every part of the SHAPE: the decision is still mentioned, the
    # body still returns a failure, and the structure is intact.  It just
    # points the wrong way: it fires when the decision says ALLOW and stays
    # SILENT when the decision says REFUSE, so a refused decision starts the
    # bridge anyway.
    #
    # MEASURED 2026-12-02: this is exactly what the N-07 producer-tag
    # mutation did, and the gate did NOT notice it -- because the gate
    # checked the SHAPE (the condition mentions the decision; the body
    # returns a failure) and not the POLARITY.  So the rule was
    # STRENGTHENED (`_is_a_negated_allowed_test()`), and these three
    # mutations cover the OTHER three decisions, whose refusals had the
    # same hole.

    ("NEW-8: the CPU refusal is INVERTED, so a `-c` that contradicts the "
     "signed contract starts the bridge anyway",
     "qnx/latch_ingest.c",
     [("    if (!latch_ingest_start_allowed(cpu_choice.decision)) {",
       "    if (latch_ingest_start_allowed(cpu_choice.decision)) {")]),

    ("NEW-8: the PIN refusal is INVERTED, so an ingest that could not be "
     "placed starts UNPINNED again",
     "qnx/latch_ingest.c",
     [("    if (!latch_ingest_start_allowed(pin_decision)) {",
       "    if (latch_ingest_start_allowed(pin_decision)) {")]),

    ("NEW-8: the ABILITY refusal is INVERTED, so a failed lookup is ignored "
     "and the bridge keeps latch/actuator",
     "qnx/latch_ingest.c",
     [("        if (!latch_ingest_start_allowed(ability_decision)) {",
       "        if (latch_ingest_start_allowed(ability_decision)) {")]),

    # ===================== N-17: THE BOUNDED, SCANNING CAMPAIGN =============
    #
    # The review's Fix for FZ-03 is *"Assert expected reject, scan stderr
    # for sanitizer/signals/timeouts."*  The first half was already there;
    # these three are the second half, and each one is a case the OLD
    # campaign could not see at all: a parser that HANGS, a sanitizer
    # diagnostic with a ZERO exit status, and a process that reported a
    # signal and then exited ZERO.
    #
    # Four rules, four mutations: the campaign is bounded; the classifier
    # reads the STDERR; the summary REPORTS the counts; and a stderr-
    # reported defect is a FAILURE rather than a statistic.

    ("N-17: the campaign loses its BOUND, so a mutant that hangs the parser "
     "hangs the CAMPAIGN, and the fail-closed guarantee does not cover "
     "liveness at all",
     "tools/fuzz_manifest.py",
     [("            timeout=FUZZ_RUN_TIMEOUT_SECONDS,",
       "            # MUTATED: the campaign has no bound.")]),

    ("N-17: the classifier stops reading the STDERR, so a run that printed "
     "'runtime error:' and then exited 0 is counted as an ACCEPT -- the "
     "exact hole the review's Fix asks to close",
     "tools/fuzz_manifest.py",
     [("    marker = stderr_says_defect(proc)\n"
       "    if marker is not None:\n"
       "        return \"sanitizer\" if marker in SANITIZER_MARKERS else \"signal\"",
       "    # MUTATED: the stderr scan is gone.")]),

    ("N-17: the summary stops REPORTING the timeout count, so a reader of "
     "the summary cannot see that the campaign had a hang in it",
     "tools/fuzz_manifest.py",
     [("f\"{timeouts} timeout(s), {sanitizer_reports} stderr-reported \"",
       "f\"{sanitizer_reports} stderr-reported \"")]),

    ("N-17: a stderr-reported defect is no longer a FAILURE, so a sanitizer "
     "diagnostic with a zero exit status is a statistic rather than a "
     "failure",
     "tools/fuzz_manifest.py",
     [("    if sanitizer_reports > 0:", "    if False:")]),

    # ===================== N-01: THE VERIFIER DIAGNOSES ITSELF ==============
    #
    # MEASURED 2026-12-02: `tools/verify_qemu_aarch64.py` failed on a
    # saturated host -- the supervisor's worst decision latency was
    # 3 159 488 ns against the signed 2 000 000 ns dead-man window -- and
    # reported it as a plain "FAILED assertions" with NO attribution.  The
    # tree's OWN `capture_evidence.starvation_diagnosis()` can tell that
    # case from a real guest defect, and the harness did not call it.
    #
    # Five rules, five mutations: the harness imports the tree's OWN
    # diagnosis; it prints the DIAGNOSIS; it prints what to DO with it; no
    # failure path that has a transcript is a bare `return 1`; and the
    # attribution is proved on BOTH sides of the signed window.

    ("N-01: the harness stops importing the tree's OWN diagnosis and keeps a "
     "LOCAL COPY, so the second implementation is the one nobody "
     "cross-checked",
     "tools/verify_qemu_aarch64.py",
     [("from capture_evidence import guest_suite_frames, starvation_diagnosis  # noqa: E402",
       "from capture_evidence import guest_suite_frames  # noqa: E402\n"
       "\n"
       "\n"
       "def starvation_diagnosis(text):\n"
       "    \"\"\"A LOCAL COPY of the tree's own diagnosis.\"\"\"\n"
       "    return \"THE HOST STARVED THE SUPERVISOR\"")]),

    ("N-01: the harness stops printing the DIAGNOSIS line, so a reader is "
     "left to work out the cause from the raw transcript",
     "tools/verify_qemu_aarch64.py",
     [("    print(\"DIAGNOSIS: %s\" % diagnosis)",
       "    print(\"DETAIL: %s\" % diagnosis)")]),

    ("N-01: the harness stops printing the \"WHAT TO DO WITH IT\" block, so a "
     "reader is told WHAT happened but not what it means for the code",
     "tools/verify_qemu_aarch64.py",
     [("    print(\"WHAT TO DO WITH IT:\", file=sys.stderr)",
       "    print(\"WHAT TO DO:\", file=sys.stderr)")]),

    ("N-01: one failure path is DELETED outright, so the harness no longer "
     "detects that condition at all -- which is how the writer handoff went "
     "unobserved before the OCB became observable",
     "tools/verify_qemu_aarch64.py",
     [("        if not handoff:\n"
       "            return report_failure(\n"
       "                buf.decode(\"utf-8\", errors=\"replace\"),\n"
       "                \"ERROR: the supervisor still holds the exclusive proposal \"\n"
       "                \"writer after the guest teardown; the handoff did not happen.\")\n"
       "\n",
       "")]),

    ("N-01: one failure path is reverted to a BARE `return 1`, so a "
     "host-starved run on that path is reported without any attribution "
     "again",
     "tools/verify_qemu_aarch64.py",
     [("        if not handoff:\n"
       "            return report_failure(\n"
       "                buf.decode(\"utf-8\", errors=\"replace\"),\n"
       "                \"ERROR: the supervisor still holds the exclusive proposal \"\n"
       "                \"writer after the guest teardown; the handoff did not happen.\")",
       "        if not handoff:\n"
       "            return 1")]),

    ("N-01: the harness attributes EVERY failure to the GUEST, so the "
     "diagnosis always blames the guest -- which is as useless as one that "
     "always blames the host, and sends the reader hunting for a defect in a "
     "supervisor that was correct",
     "tools/verify_qemu_aarch64.py",
     [("    if diagnosis.startswith(\"THE HOST STARVED THE SUPERVISOR\"):",
       "    if False:")]),

    # ===================== N-06: THE DOC MATCHES THE TOOL ==================
    #
    # The workflow plan's verification row used to claim `fuzz` (300/300
    # fail-closed), which the tool's OWN output contradicts: a byte
    # corruption can land on whitespace and leave a perfectly admissible
    # document, so an accept is a legitimate outcome.  The counts in that
    # row are DERIVED from `qnx/Makefile`, so the document cannot drift
    # away from the build.
    #
    # Four rules, four mutations: the false split is gone; the row states
    # the property the campaign really has; the step counts are the
    # Makefile's; and the mutation count is the Makefile's.

    ("N-06: the verification row claims a \"300/300 fail-closed\" split the "
     "tool's OWN output contradicts -- and the claim is what made the fuzz "
     "result look stronger than it is",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("`fuzz` (300 mutants, 0 crashes, 0 must-reject violations",
       "`fuzz` (300/300 fail-closed")]),

    ("N-06: the verification row stops stating the campaign's CRASH count, "
     "so the row no longer says what was actually proved",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("0 crashes, 0 must-reject violations",
       "no crashes, 0 must-reject violations")]),

    ("N-06: the verification row quotes a STALE step count for `make check`, "
     "so the document states a number the build does not have",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("`make check` (5 recipe steps", "`make check` (9 recipe steps")]),

    ("N-06: the verification row quotes a MUTANT count the Makefile does not "
     "run, so the document states a campaign that was never executed",
     "docs/plan/01_LATCH_WORKFLOW.md",
     [("`fuzz` (300 mutants,", "`fuzz` (400 mutants,")]),

    # ===================== N-20: THE ARCHIVED FUZZ SUMMARY ==================
    #
    # `docs/evidence/derived/fuzz-summary-20261128.txt` was a HAND-WRITTEN
    # file: no generator anywhere in the tree, a claim the current fuzzer
    # does not make ("300/300 fail-closed rejects"), and a DETACHED SHA-256
    # SIDECAR -- so the stale claim was **attested**.  A checksum over a
    # stale claim makes the staleness look like integrity.
    #
    # The fix is the arrangement `governor/LATENCY.md` already uses: the
    # summary carries its own INPUT (the campaign log) and is a PURE
    # FUNCTION of it, so it can be re-derived in milliseconds and DIFFed.
    #
    # SIX rules, SIX mutations.  Note the PATHS are CALLABLES: the archive
    # stamps its artefacts with the capture's date, so a typed-in path
    # would go STALE the moment the campaign is refreshed -- and a stale
    # mutation is a hole in the proof.
    #
    #   1. the summary is BYTE-FOR-BYTE what the generator produces;
    #   2. the log's SUITE LIST is the Makefile's own;
    #   3. the log carries the campaign's own PASS markers;
    #   4. the summary carries NO "N/N fail-closed" claim;
    #   5. the dates agree (the filename, the summary's title, the log's
    #      header);
    #   6. the summary states its own INPUT.

    ("N-20: the archived fuzz summary is HAND-EDITED, so the archive states a "
     "campaign result the campaign log does not carry",
     _archived_fuzz_summary,
     [("Result: 0 crashes,", "Result: 1 crashes,")]),

    ("N-20: the archived fuzz summary is HAND-EDITED in a claim the evidence "
     "INDEX does not read -- so the ONLY gate that can see it is the "
     "re-derivation, and the re-derivation is what has to see it",
     _archived_fuzz_summary,
     [("Controls: the base manifest was ACCEPTED, and the same manifest",
       "Controls: the base manifest was REJECTED, and the same manifest")]),

    ("N-20: the Makefile's `check-asan` recipe DROPS a suite, so the "
     "archived log describes a campaign the build no longer runs -- the "
     "re-derivation cannot see this (the summary IS what the generator "
     "produces from the untouched log), so the suite-list rule is what has "
     "to see it",
     "qnx/Makefile",
     [(_asan_first_suite_block, "")]),

    ("N-20: the archived campaign log's SUITE LIST is changed, so the log "
     "describes a campaign the Makefile does not run",
     _archived_fuzz_log,
     [("Suites: governor_policy_test,", "Suites: some_other_test,")]),

    ("N-20: the archived campaign log loses the campaign's own PASS marker, so "
     "the summary's PASS is not backed by the campaign's words",
     _archived_fuzz_log,
     [("[FUZZ PASS]", "[FUZZ DONE]")]),

    ("N-20: the archived fuzz summary claims a \"300/300 fail-closed\" split "
     "again -- the false claim that started this",
     _archived_fuzz_summary,
     [("Verdict: PASS — no mutant crashed the parser",
       "Verdict: 300/300 fail-closed rejects. PASS — no mutant crashed the parser")]),

    ("N-20: the archived campaign log's DATE is changed, so the file name, the "
     "summary's title and the log's own header no longer agree",
     _archived_fuzz_log,
     [("Campaign date :", "Campaign date : MUTATED-")]),

    ("N-20: the archived fuzz summary stops naming its own INPUT, so a reader "
     "cannot tell which campaign it describes",
     _archived_fuzz_summary,
     [("Input         :", "Input file    :")]),

    # --- THE JOIN: THE INDEX AGAINST THE SUMMARY --------------------------
    #
    # The index is GENERATED and checked against its generator; the
    # summary is GENERATED and checked against its generator.  Nothing
    # compared the two files to EACH OTHER, so a row that bound the
    # wrong number was faithfully generated and WRONG -- and the row DID:
    # it bound its "N mutants" to the CRASH count, so the index read
    # "0 mutants" while the campaign had run 300.
    #
    # The two mutations below are the two halves of that hole.
    #
    # (1) The INDEX carries a number the SUMMARY does not.  The index is
    #     also checked against its generator, so the index-diff gate
    #     would catch this too -- but the JOIN rule is registered EARLIER
    #     precisely so that the failure is NAMED: the index and the
    #     summary disagree about what the campaign did.
    ("N-20: the evidence INDEX's fuzz row states a mutant count the archived "
     "SUMMARY does not -- the index and the summary must describe the SAME "
     "campaign run",
     "docs/evidence/README.md",
     [("**300 mutants** through the manifest parser",
       "**0 mutants** through the manifest parser")]),

    # (2) The GENERATOR binds the row's mutant count to the CRASH count
    #     again -- the ORIGINAL bug.  The committed index no longer
    #     matches what the generator produces, so the index-diff gate
    #     fires; the join rule would fire as well if the wrong row had
    #     been committed with the wrong generator.
    ("N-20: the index GENERATOR binds the row's mutant count to the CRASH "
     "count again -- the original bug -- so the index states a number the "
     "campaign did not run",
     "tools/capture_evidence.py",
     [("                     % (fuzz_iters.group(1), fuzz_counts.group(1),\n"
       "                        fuzz_counts.group(2), fuzz_counts.group(3),",
       "                     % (fuzz_counts.group(1), fuzz_counts.group(1),\n"
       "                        fuzz_counts.group(2), fuzz_counts.group(3),")]),


    # ================ THE ARCHIVED MUTATION-BATTERY RECORD ================
    #
    # `tools/mutation_summary.py` archives the battery's own transcript as
    # `mutation-campaign-<YYYYMMDD>.log` and derives the summary beside it
    # as a PURE FUNCTION of that log; the consistency gate re-derives and
    # DIFFs, and separately requires the battery's own verdict markers to
    # be in the log.  This is the fuzz record's arrangement applied to the
    # battery -- the gate ON the gate, archived the same way.
    #
    # FIVE rules, FIVE mutations.  Note the PATHS are CALLABLES for the
    # same reason the fuzz record's are: the archive stamps its artefacts
    # with the capture's date, so a typed-in path would go STALE the
    # moment the record is refreshed -- and a stale mutation is a hole in
    # the proof.
    #
    #   1. the summary is BYTE-FOR-BYTE what the generator produces;
    #   2. the log carries the battery's own PASS and tree-intact markers;
    #   3. the dates agree (the header, the `Campaign date` line, and both
    #      file names);
    #   4. the log declares the file names it is written beside;
    #   5. the log records a PASSING exit status.

    ("MUTATION-RECORD: the archived battery summary is HAND-EDITED, so the "
     "archive states a battery result the battery log does not carry",
     _archived_mutation_summary,
     [("Verdict: PASS — the battery's own verdict line is in the log, and",
       "Verdict: PASS — this line was hand-edited after generation, and")]),

    ("MUTATION-RECORD: the archived battery log loses the battery's own "
     "PASS marker, so the record's PASS is not backed by the battery's "
     "words",
     _archived_mutation_log,
     [("[MUTATION BATTERY PASSED]", "[MUTATION BATTERY FINISHED]")]),

    ("MUTATION-RECORD: the archived battery log's `Campaign date` line is "
     "changed, so it disagrees with the log's own header and with both "
     "file names -- two dates in one record, and the reader cannot tell "
     "which is the run's",
     _archived_mutation_log,
     [("Campaign date : ", "Campaign date : 2000-01-01 (was ")]),

    ("MUTATION-RECORD: the archived battery log declares a DIFFERENT log "
     "file name than the one it is written beside, so the record's "
     "provenance points at a file that is not there",
     _archived_mutation_log,
     [("Log file      : derived/",
       "Log file      : derived/MUTATED-")]),

    ("MUTATION-RECORD: the archived battery log records a FAILING exit "
     "status, so the record is a record of a run that did not pass",
     _archived_mutation_log,
     [("Exit status: 0\n--- mutation-check output begin ---",
       "Exit status: 1\n--- mutation-check output begin ---")]),

    # ===================== PM-01: THE CPU THE CONTRACT NAMES ===============
    #
    # The safety supervisor pins its decision loop to the CPU the SIGNED
    # contract names.  When that CPU did not exist, the pin answered by
    # MOVING the supervisor to CPU 0 -- the CPU the safety supervisor runs
    # on -- and reported SUCCESS.  The unprivileged bridge had the same
    # shape with a different fallback: CPU 1, or CPU 0 on a single-CPU
    # platform.
    #
    # The rule now lives in ONE shipped header (`qnx/latch_cpu.h`) that
    # BOTH callers use, because two copies of one rule are two sources of
    # truth -- and the supervisor's copy had the worse fallback.
    #
    # Four rules, four mutations: the supervisor refuses; the bridge calls
    # the shared rule; there is only ONE copy of the rule; and the rule is
    # in the regression suite.

    ("PM-01: the supervisor's pin substitutes CPU 0 for the CPU the signed "
     "contract names, and reports SUCCESS -- and CPU 0 is the CPU the "
     "safety supervisor runs on",
     "qnx/latchd.c",
     [("    if (!latch_cpu_in_range(cpu_index, num_cpu)) {\n        return -EINVAL;\n    }",
       "    if (!latch_cpu_in_range(cpu_index, num_cpu)) {\n        cpu_index = 0u;\n    }")]),

    ("PM-01: the bridge stops using the SHARED CPU rule and answers the "
     "question itself, so the two callers can disagree about whether the "
     "signed CPU exists",
     "qnx/latch_ingest.c",
     [("    if (!latch_cpu_in_range(target_cpu, num_cpu)) {",
       "    if (target_cpu >= num_cpu) {")]),

    ("PM-01: the ingest's header grows its OWN copy of the CPU rule, so "
     "there are two rules and the supervisor's copy can drift away from "
     "the bridge's",
     "qnx/latch_ingest_start.h",
     [('#include "latch_cpu.h"',
       '#include "latch_cpu.h"\n\n'
       'static inline bool latch_ingest_cpu_in_range(unsigned int cpu,\n'
       '                                             unsigned int num_cpu) {\n'
       '    return (num_cpu > 0u) && (cpu < num_cpu);\n'
       '}')]),

    ("PM-01: the CPU rule's host test is out of the regression suite, so "
     "the rule that decides whether the signed CPU exists is nobody's "
     "business",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-cpu-check\n", "")]),

    # ===================== PM-02: THE CLOCK RATE ==========================
    #
    # The supervisor converts a cycle delta into nanoseconds with the
    # platform's cycle rate.  When the platform reported a rate of ZERO,
    # the code answered by ASSUMING 1 GHz -- and every latency reported
    # afterwards was converted with a rate the platform never claimed.  The
    # error was in the direction that HIDES the miss: a 1 GHz assumption on
    # a 100 MHz part reports a latency 10x SMALLER than the real one.
    #
    # Four rules, four mutations: the zero rate is REFUSED; the decision's
    # zero value is the refusal; every call site ACTS on the decision; and
    # the rule is in the regression suite.

    ("PM-02: the platform's zero cycle rate is answered with a 1 GHz "
     "DEFAULT, so every latency is converted with a rate the platform "
     "never claimed -- and the error HIDES the miss",
     "qnx/latchd.c",
     [("        g_cycles_per_sec = 0;\n        return latch_clock_rate_errno(decision);",
       "        g_cycles_per_sec = 1000000000ULL;\n        return 0;")]),

    ("PM-02: the decision enum's ZERO value becomes the ALLOW, so a "
     "decision variable that was never assigned starts the supervisor",
     "qnx/latch_clock.h",
     [("    LATCH_CLOCK_RATE_REFUSE_UNKNOWN = 0,\n"
       "    /* The platform reported a usable cycle rate. */\n"
       "    LATCH_CLOCK_RATE_OK             = 1,",
       "    LATCH_CLOCK_RATE_OK             = 0,\n"
       "    /* The platform reported a usable cycle rate. */\n"
       "    LATCH_CLOCK_RATE_REFUSE_UNKNOWN = 1,")]),

    ("PM-02: a call site DISCARDS the clock-rate decision, so the daemon "
     "asks the platform for a rate and ignores the answer",
     "qnx/latchd.c",
     [("        const int clock_rc = latch_time_init();\n"
       "        if (clock_rc != 0) {\n"
       "            fprintf(stderr,\n"
       "                    \"latchd: FATAL: the platform did not report a usable \"\n"
       "                    \"cycle rate (%d), so the supervisor cannot report a \"\n"
       "                    \"decision latency; refusing to run (Fail-Closed)\\n\",\n"
       "                    clock_rc);\n"
       "            return EXIT_FAILURE;\n"
       "        }",
       "        (void)latch_time_init();")]),

    ("PM-02: the clock-rate rule's host test is out of the regression "
     "suite, so the rule that decides whether the platform's rate is "
     "usable is nobody's business",
     "qnx/Makefile",
     [("\t$(MAKE) --no-print-directory latch-clock-check\n", "")]),

    # ===================== FZ-02/FZ-03: THE FUZZ HARNESS ==================
    #
    # The old harness counted every non-zero exit as a "fail-closed reject"
    # -- so an ACCEPT of a manifest that had to be rejected was counted as
    # a SUCCESS -- and it wrote its mutants WITHOUT the sidecar the loader
    # requires, so every mutant died at the sidecar gate and the campaign
    # measured the sidecar gate instead of the parser.
    #
    # Six rules, six mutations: the matching sidecar; the positive
    # control; the wrong-sidecar negative control; the separate counters;
    # the must-reject refusal; and the MUST_REJECT set's membership.

    ("FZ-02: the harness stops writing the MATCHING sidecar, so every "
     "mutant dies at the sidecar gate and the campaign measures the "
     "sidecar gate instead of the parser",
     "tools/fuzz_manifest.py",
     [("            # THE SIDECAR MATCHES THE MUTANT, so the parser is reached.\n"
       "            write_sidecar(tmp_path, hashlib.sha256(fuzzed_bytes).hexdigest())\n",
       "")]),

    ("FZ-03: the POSITIVE control's verdict is no longer REQUIRED to be an "
     "accept, so the harness cannot tell an accept from a reject and every "
     "count it reports is meaningless",
     "tools/fuzz_manifest.py",
     [('        if positive_verdict != "accept":', '        if False:')]),

    ("FZ-02: the WRONG-SIDECAR negative control's verdict is no longer "
     "REQUIRED to be a reject, so the harness cannot prove that the "
     "sidecar gate is live and the campaign's rejects prove nothing",
     "tools/fuzz_manifest.py",
     [('        if negative_verdict != "reject":', '        if False:')]),

    ("FZ-03: the must-reject ACCOUNTING stops consulting the MUST_REJECT "
     "set, so an ACCEPT of a mutant that had to be rejected is counted as a "
     "PASS -- which is exactly the confusion the old harness had",
     "tools/fuzz_manifest.py",
     [("    if strategy not in MUST_REJECT:\n"
       "        return None\n",
       "    if False:\n"
       "        return None\n")]),

    ("FZ-03: the must-reject ACCOUNTING reports a violation for EVERY "
     "verdict, so a mutant that was correctly REJECTED is counted as a "
     "violation -- the harness would fail on CORRECT behaviour",
     "tools/fuzz_manifest.py",
     [("    if verdict != \"accept\":\n"
       "        return None\n",
       "    if False:\n"
       "        return None\n")]),

    ("FZ-03: the must-reject ACCOUNTING never reports anything, so an "
     "ACCEPT of a mutant that had to be rejected is counted as a PASS",
     "tools/fuzz_manifest.py",
     [("    if strategy not in MUST_REJECT:\n"
       "        return None\n",
       "    if True:\n"
       "        return None\n")]),

    ("FZ-03: the CAMPAIGN stops calling the must-reject accounting, so the "
     "function still refuses but nothing ever asks it -- a wired check and "
     "a dead one look the same in the source",
     "tools/fuzz_manifest.py",
     [("                violation = fuzz_must_reject_violation(strategy, verdict)\n"
       "                if violation is not None:\n",
       "                violation = None\n"
       "                if violation is not None:\n")]),

    ("FZ-02: the sidecar is written with the BASE manifest's digest instead "
     "of the MUTANT's, so the mutant is refused at the sidecar gate and "
     "the campaign measures the sidecar gate instead of the parser",
     "tools/fuzz_manifest.py",
     [("            write_sidecar(tmp_path, hashlib.sha256(fuzzed_bytes).hexdigest())\n"
       "\n"
       "            proc = run_verify(latchctl, tmp_path)\n",
       "            write_sidecar(tmp_path, hashlib.sha256(base_text.encode(\"utf-8\")).hexdigest())\n"
       "\n"
       "            proc = run_verify(latchctl, tmp_path)\n")]),

    ("FZ-03: the crash counter stops failing the campaign, so a mutant "
     "that KILLS the parser is counted as a rejection",
     "tools/fuzz_manifest.py",
     [("    if crashes > 0:", "    if False:")]),

    ("FZ-03: `byte_corruption` joins the MUST_REJECT set, so the harness "
     "fails on a legitimately admissible mutant -- a flipped byte can land "
     "on whitespace and leave the document perfectly valid",
     "tools/fuzz_manifest.py",
     [('    "boundary_values",\n})', '    "boundary_values",\n    "byte_corruption",\n})')]),

    # ===================== A06: THE PRIORITY-CLAIM LINTER =================
    #
    # The review's banned-term list includes `first`, and it ALSO says the
    # list is "not mechanically enforceable" as written: a blanket lint for
    # the bare token matches 114 shipped occurrences -- "first frame",
    # "first guest boot" -- and none of them is a priority claim.  So the
    # linter matches the CLAIM-BEARING shape, and the shapes that are
    # legitimate carry an exempt marker.
    #
    # Eight mutations, one per rule: the naive `first` rule comes back; a
    # shipped document makes the banned claim; the exemption is looked for
    # in the MATCH instead of the SENTENCE; the required row is deleted;
    # the required row's pattern stops matching; a row loses its reason; a
    # row duplicates another row's id; and a row's pattern stops compiling.

    ("A06: the `first` pattern goes back to the BARE TOKEN, so the linter "
     "matches 114 ordinary uses of the word and the rule gets switched off "
     "within a day",
     "tools/claim_lint.tsv",
     [("CLM-FIRST-PRIORITY\t\\bfirst\\s+(?:ever\\b|to\\s+(?:be|move|actuate|claim(?:ing)?|ship(?:ping)?|deliver(?:ing)?|offer(?:ing)?|deploy(?:ing)?|bring(?:ing)?)\\b)",
       "CLM-FIRST-PRIORITY\t\\bfirst\\b")]),

    ("A06: a shipped document makes the over-claiming tagline -- the exact "
     "defect the linter was written for, and the one that survived the "
     "first four edits to the tagline",
     "docs/DEVPOST_SUBMISSION.md",
     [("## What It Does: \"The AI may propose. Only QNX decides.\"",
       "## What It Does: \"The AI May Propose. Only QNX May Move.\"")]),

    ("A06: the exemption is looked for in the MATCHED TEXT instead of in "
     "the SENTENCE that carries it, so a denial can no longer excuse the "
     "claim it shares a sentence with",
     "tools/consistency_check.py",
     [("                sent = _sentence_at(text, m.start()).lower()",
       "                sent = m.group(0).lower()")]),

    ("A06: the REQUIRED row is deleted from the register, so the project's "
     "core claim can be satisfied by DELETING it",
     "tools/claim_lint.tsv",
     [("CLM-TAGLINE-APPROVED\tThe AI may propose\\. Only QNX decides\\.",
       "CLM-TAGLINE-DROPPED\tThe AI may propose\\. Only QNX decides\\.")]),

    ("A06: the REQUIRED row's pattern stops matching the approved tagline, "
     "so the tagline can be reworded into an over-claim without the gate "
     "noticing",
     "tools/claim_lint.tsv",
     [("CLM-TAGLINE-APPROVED\tThe AI may propose\\. Only QNX decides\\.",
       "CLM-TAGLINE-APPROVED\tThe AI proposes\\. Only QNX acts\\.")]),

    ("A06: a row carries NO PROSE REASON, so a banned claim becomes a "
     "policy nobody can audit",
     "tools/claim_lint.tsv",
     [("# claim_id\tpattern\texempt-markers\treason",
       "# claim_id\tpattern\texempt-markers\treason\n"
       "CLM-EMPTY-REASON\t\\bempty\\b\t\t")]),

    ("A06: a row takes another row's id, so two claims are governed by one "
     "policy and one of them is no longer governed at all",
     "tools/claim_lint.tsv",
     [("CLM-NEVER-MISSES\t", "CLM-FIRST-PRIORITY\t")]),

    ("A06: a row's pattern stops compiling, so the claim it governs is "
     "silently no longer checked",
     "tools/claim_lint.tsv",
     [("CLM-NEVER-MISSES\t\\bnever\\s+miss(?:es)?\\b",
       "CLM-NEVER-MISSES\t\\bnever\\s+miss(?:es)?\\b(")]),

    # The review's three banned-term rows (H-R22 / G-12) have one mutation
    # each, and each one attacks the row's SHAPE -- because the shape is
    # what makes the row qualifier-sensitive.  A row whose scope is
    # dropped matches the bare phrase in every sentence, including the
    # ones that merely quote it, and a linter with that many false
    # positives is switched off within a day.  A row whose standard list is
    # narrowed stops governing the standards it was written for.  A row
    # whose verb anchor is dropped reads a QUOTATION of the phrase as a
    # claim.  Each of these is caught by the PROBES, which is the point:
    # the probes are what make the new rows non-vacuous.
    ("A06: the readiness row loses its project scope, so the linter "
     "matches the bare phrase in EVERY sentence -- including the ones that "
     "merely quote it, which is what gets the linter switched off",
     "tools/claim_lint.tsv",
     [("CLM-READINESS-CLAIM\t\\b(?:LATCH|GOVERNOR|this\\s+(?:project|prototype|design|system|architecture|tree|product|approach|stack)|the\\s+(?:project|prototype|design|system|architecture|tree|product|approach|stack|supervisor))\\b[^.\\n]{0,80}\\bcertification[-\\s]ready\\b",
       "CLM-READINESS-CLAIM\t\\bcertification[-\\s]ready\\b")]),

    ("A06: the safety-standard row's standard list is narrowed to UL 4600 "
     "alone, so a conformity claim against ISO 26262 or IEC 62304 stops "
     "being checked at all",
     "tools/claim_lint.tsv",
     [("|the\\s+(?:project|prototype|design|system|architecture|tree|product|approach|stack|supervisor))\\b[^.\\n]{0,80}\\b(?:ISO\\s*26262|IEC\\s*62304|UL\\s*4600)\\b",
       "|the\\s+(?:project|prototype|design|system|architecture|tree|product|approach|stack|supervisor))\\b[^.\\n]{0,80}\\bUL\\s*4600\\b")]),

    ("A06: the QNX-exclusivity row loses its verb anchor, so a sentence "
     "that merely QUOTES the phrase -- the sprint ledger quotes it inside "
     "a removal instruction -- is read as a claim",
     "tools/claim_lint.tsv",
     [("\\b(?:is|are|was|were|be|being|been|remains?|requires?|needs?)\\s+(?:only\\s+possible|possible\\s+only)\\s+on\\s+QNX\\b",
       "\\bonly\\s+possible\\s+on\\s+QNX\\b")]),

    # --- N-22: THE UNSCOPED AND THE UNNUMBERED CLAIM SHAPES -------------
    #
    # The three banned-term rows (H-R22 / G-12) shipped with a PROJECT
    # SCOPE, and the WCET rule shipped with a NUMBER.  Both limits were
    # holes in the guard, and both were found by MEASURING the rule
    # against the claim the proposal actually makes:
    #
    #   * "Certification-ready by construction" names no project, so the
    #     SCOPED alternative could never reach it;
    #   * "the safety domain's code is the kind that PASSES ISO 26262 /
    #     IEC 62304 review" names no project either, so the SCOPED
    #     alternative could never reach it;
    #   * "WCET-measured" carries NO NUMBER, so every one of the five
    #     NUMBERED WCET families missed it; and
    #   * "certification path" is a THIRD claim -- neither "this is
    #     ready" nor "this is certified" -- and it had no row at all.
    #
    # Each mutation below removes one of those shapes.  Each one is
    # caught by the PROBES, which is the point: the probes are what make
    # the extended rows non-vacuous, and a shape with no probe of its
    # own is a shape nobody measured.
    ("N-22: the readiness row loses its unscoped `by construction` "
     "alternative, so the claim the proposal actually makes -- "
     "\"Certification-ready by construction\" -- is no longer checked",
     "tools/claim_lint.tsv",
     [("\\b[^.\\n]{0,80}\\bcertification[-\\s]ready\\b|"
       "\\bcertification[-\\s]ready\\s+by\\s+construction\\b\t"
       "not certification-ready",
       "\\b[^.\\n]{0,80}\\bcertification[-\\s]ready\\b\t"
       "not certification-ready")]),

    ("N-22: the safety-standard row loses its unscoped, VERB-ANCHORED "
     "alternative, so a conformity claim that names no project -- "
     "\"the kind of code that passes ISO 26262 review\" -- is no longer "
     "checked",
     "tools/claim_lint.tsv",
     [("\\b(?:ISO\\s*26262|IEC\\s*62304|UL\\s*4600)\\b|"
       "\\b(?:pass(?:es|ed|ing)?|satisf(?:ies|ied)|meet(?:s|ing)?"
       "|compl(?:y|ies|iant)\\b|conform(?:s|ant)?\\b"
       "|qualif(?:y|ied|iable)\\b)[^.\\n]{0,40}?"
       "\\b(?:ISO\\s*26262|IEC\\s*62304|UL\\s*4600)\\b\tnot certified",
       "\\b(?:ISO\\s*26262|IEC\\s*62304|UL\\s*4600)\\b\tnot certified")]),

    ("N-22: the certification-path row loses the `certification path` "
     "phrase, so the shape a pitch actually uses is no longer checked",
     "tools/claim_lint.tsv",
     [("CLM-CERTIFICATION-PATH\t"
       "\\bcertification[-\\s]path\\b|"
       "\\bpath\\s+to\\s+(?:a\\s+)?certification\\b|"
       "\\bcertification\\s+(?:roadmap|route)\\b\tno certification",
       "CLM-CERTIFICATION-PATH\t"
       "\\bpath\\s+to\\s+(?:a\\s+)?certification\\b|"
       "\\bcertification\\s+(?:roadmap|route)\\b\tno certification")]),

    ("N-22: the certification-path row is RENAMED, so the claim it "
     "governs is no longer governed by anything -- a path to a "
     "certification is neither readiness nor certification, and losing "
     "the row loses the third claim entirely",
     "tools/claim_lint.tsv",
     [("CLM-CERTIFICATION-PATH\t\\bcertification",
       "CLM-CERTIFICATION-ROADMAP\t\\bcertification")]),

    ("N-22: the WCET rule loses its UNNUMBERED `WCET-measured` shape, so "
     "the claim the review found -- a WCET with no figure attached -- is "
     "no longer checked at all",
     "tools/consistency_check.py",
     [("        r\"|\\bwcet[-\\s]measured\\b\"                              "
       "# \"WCET-measured\"\n"
       "        r\"|\\bmeasured\\s+wcet\\b\"                                "
       "# \"measured WCET\"\n"
       "        r\"|\\bwcet\\b[^.|\\n]{0,30}?\\b(?:has\\s+been|have\\s+been"
       "|is|are|was|were)\\s+measured\\b\"\n", "")]),

    ("N-22: the WCET rule loses its `WCET analysis` shape, so a document "
     "can claim that the analysis was PERFORMED -- which is the claim a "
     "proposal makes when it says the design is \"WCET-measured\" -- "
     "without naming a single bound",
     "tools/consistency_check.py",
     [("        r\"|\\bwcet\\s+(?:analysis|analyses|characterisation"
       "|characterization)\\b\",",
       "        r\"|\\bwcet\\s+(?:never\\s+analysed)\\b\",")]),

    # --- THE BATTERY'S OWN FALSE-PASS DEFECT (B-07) ---------------------
    #
    # A non-zero exit used to be counted as a catch.  That is a FALSE PASS:
    # a checker that CRASHED on a mutated tree was reported as having
    # "noticed" the mutation, so the battery's own proof was missing and
    # the transcript looked green.  The defect was found for real on
    # 2026-12-03, when the battery crashed at mutation 278 and the non-zero
    # exit was read as a catch.
    #
    # The fix keeps THREE outcomes apart (`caught` / `not-caught` /
    # `crashed`), and each mutation below removes one of the three ways the
    # distinction can be lost.
    ("B-07: the battery's classifier stops recognising the gate's OWN "
     "diagnostic, so a checker that DID detect the defect is classified "
     "as a crash -- the catch is thrown away and the proof is reported as "
     "missing",
     "tools/mutation_check.py",
     [("    if \"[CONSISTENCY ERROR]\" in out:\n"
       "        return \"caught\"\n", "")]),

    ("B-07: the battery's classifier treats ANY non-zero exit as a catch, "
     "so the false pass is back and a crashed checker still looks like a "
     "proof",
     "tools/mutation_check.py",
     [("    if \"[CONSISTENCY ERROR]\" in out:\n"
       "        return \"caught\"\n"
       "    # A non-zero exit with NEITHER a diagnostic NOR a traceback: the\n"
       "    # checker said nothing that can be read as a detection, so it is a\n"
       "    # crash.  A Python traceback is the commonest way to get here, but\n"
       "    # it is not the only one.\n"
       "    return \"crashed\"\n",
       "    return \"caught\"\n")]),

    ("B-07: the battery's decision reports a CRASH as caught, so a missing "
     "proof is printed as a proof",
     "tools/mutation_check.py",
     [("    tail = \"\\n\".join(out.splitlines()[-8:])[:400]\n"
       "    return False, (\"[MUTATION][FAIL] the gate CRASHED instead of "
       "noticing: %s\"\n"
       "                   % label), (\"%s\\n             checker output "
       "tail:\\n%s\"\n"
       "                              % (CRASH_EXPLANATION, tail))\n",
       "    tail = \"\\n\".join(out.splitlines()[-8:])[:400]\n"
       "    return True, (\"[MUTATION][ok] the gate noticed: %s\"\n"
       "                  % label), (\"%s\\n             checker output "
       "tail:\\n%s\"\n"
       "                             % (CRASH_EXPLANATION, tail))\n")]),

    ("B-07: the battery's decision reports a MISS as caught, so a mutation "
     "the gate did not notice is printed as a proof",
     "tools/mutation_check.py",
     [("    if kind == \"not-caught\":\n"
       "        return False, \"[MUTATION][FAIL] the gate did NOT notice: "
       "%s\" % label, \"\"\n",
       "    if kind == \"not-caught\":\n"
       "        return True, \"[MUTATION][ok] the gate noticed: %s\" % label, \"\"\n")]),

    ("B-07: the battery's crash report loses its EXPLANATION, so a reader "
     "of a red battery is told that the proof is missing but not why",
     "tools/mutation_check.py",
     [("CRASH_EXPLANATION = (\n"
       "    \"A non-zero exit is NOT a catch.  The checker must DETECT the "
       "defect \"\n"
       "    \"and say so in a [CONSISTENCY ERROR] line; a traceback is a "
       "crash, and \"\n"
       "    \"a crash proves nothing about the mutation -- it proves only "
       "that the \"\n"
       "    \"checker cannot survive it.  A mutation whose proof is missing "
       "is a \"\n"
       "    \"hole in the proof.\")\n",
       "CRASH_EXPLANATION = (\n"
       "    \"the checker failed\")\n")]),

    # ===================== A07: THE SUPERVISOR'S DIAGNOSTICS ================
    #
    # The supervisor runs at SCHED_FIFO 63, at 1 kHz, on the CPU the SIGNED
    # contract names.  Two things about a diagnostic on that thread are
    # safety facts, and neither was enforced anywhere before this:
    #
    #   1. THE WRITE MUST BE BOUNDED.  The installed QNX SDP 8.0
    #      `sys/slog2.h` says of `slog2_register()`: "A maximum number of
    #      retries when writing to the buffer can be specified via
    #      slog2_register() by passing the SLOG2_LIMIT_RETRIES flag and
    #      setting the number of retries desired ... By default, there is
    #      no limit."  So the DEFAULT is an unbounded retry -- an unbounded
    #      spin inside a safety-critical decision loop -- and the bounded
    #      behaviour has to be ASKED FOR.
    #
    #   2. THE DIAGNOSTIC MUST NOT BECOME A FLOOD.  A line per tick is
    #      1000 lines a second, which drowns the buffer and hides the
    #      event that matters.
    #
    # FOURTEEN mutations, one per rule of the gate
    # `verify_slog_diagnostics_are_bounded()`:
    #
    #   1. the `SLOG2_LIMIT_RETRIES` flag is dropped;
    #   2. the registration uses the TWO-argument form, which does not
    #      exist in SDP 8.0;
    #   3. the handles ARRAY becomes a single handle;
    #   4. the retry bound becomes a spin;
    #   5. the named bound is never assigned to the registration;
    #   6. the severity assertion is removed;
    #   7. the idle path returns early again;
    #   8. the call site decides for itself (the policy leaks back out);
    #   9. a second call site appears;
    #  10. the target's registration failure becomes fatal;
    #  11. the host build stops registering the channel;
    #  12. `-lslog2` lands on the host-simulation link line;
    #  13. the module leaves the sanitizer chain;
    #  14. the shipped test's flood assertion is removed or INVERTED.

    ("A07: the `SLOG2_LIMIT_RETRIES` flag is dropped, so the write retries "
     "WITHOUT LIMIT -- an unbounded spin inside the SCHED_FIFO 63 decision "
     "loop, which is the platform's documented DEFAULT",
     "qnx/latch_slog.c",
     [("    if (slog2_register(&config, handles, SLOG2_LIMIT_RETRIES) != 0) {",
       "    if (slog2_register(&config, handles, 0u) != 0) {")]),

    ("A07: the registration uses the TWO-argument form, which does not "
     "exist in the installed SDP 8.0 (`config`, `handles`, `flags`)",
     "qnx/latch_slog.c",
     [("    if (slog2_register(&config, handles, SLOG2_LIMIT_RETRIES) != 0) {",
       "    if (slog2_register(&config) != 0) {")]),

    ("A07: the handles ARRAY becomes a single handle, so the registration is "
     "not being called with the `slog2_buffer_t[]` its signature requires",
     "qnx/latch_slog.c",
     [("    slog2_buffer_t handles[SLOG2_MAX_BUFFERS];",
       "    slog2_buffer_t handles;")]),

    ("A07: the retry bound becomes a SPIN (64 retries), so the diagnostic's "
     "worst case on the safety core is no longer a bound",
     "qnx/latch_slog.c",
     [("#define LATCH_SLOG_MAX_RETRIES 2u",
       "#define LATCH_SLOG_MAX_RETRIES 64u")]),

    ("A07: the named bound is never assigned to the registration's "
     "`max_retries` field, so the named quantity is not the bound in force",
     "qnx/latch_slog.c",
     [("    config.max_retries = LATCH_SLOG_MAX_RETRIES;",
       "    config.max_retries = 0u;")]),

    ("A07: the severity assertion is removed, so the shipped header's copy "
     "of the platform's severities can rot into a lie -- a line that says "
     "CRITICAL and is filed as INFO",
     "qnx/latch_slog.c",
     [('_Static_assert(LATCH_SLOG_SEV_CRITICAL == SLOG2_CRITICAL,\n'
       '               "LATCH_SLOG_SEV_CRITICAL must equal SLOG2_CRITICAL");\n',
       "")]),

    ("A07: the idle path returns early again, so the idle tick never "
     "reaches the diagnostic and the module's edge detection is computed "
     "against a tick that is two ticks old",
     "qnx/latchd.c",
     [("        slog_snap.rung_after  = (uint8_t)st->gov_ladder.rung;\n"
       "        goto tick_epilogue;",
       "        slog_snap.rung_after  = (uint8_t)st->gov_ladder.rung;\n"
       "        return;\n"
       "        goto tick_epilogue;")]),

    ("A07: the call site decides for itself (`latch_slog_event_for()` at the "
     "call site), so the policy is spread across every future call site and "
     "a new one could forget it",
     "qnx/latchd.c",
     [("    slog_snap.tick = st->tick;",
       "    slog_snap.tick = st->tick;\n"
       "    if (latch_slog_event_for(&slog_snap, &slog_snap) !=\n"
       "        LATCH_SLOG_EVENT_NONE) { /* MUTATED: the call site decides */ }")]),

    ("A07: a SECOND call site appears, so the module is called twice per "
     "tick and every event is counted twice",
     "qnx/latchd.c",
     [("    slog_snap.tick = st->tick;",
       "    slog_snap.tick = st->tick;\n"
       "    latch_slog_tick(&slog_snap);")]),

    ("A07: the target treats a FAILED registration as FATAL, so a machine "
     "whose logging is misconfigured refuses to protect the plant -- which "
     "protects nothing and costs the plant its protection",
     "qnx/latchd.c",
     [("    if (latch_slog_init() != 0) {\n"
       "        fprintf(stderr,\n"
       "                \"latchd: WARNING: slog2 registration failed; the live \"\n"
       "                \"diagnostic channel is OFF (the evidence tape and the \"\n"
       "                \"governor event ring are unaffected)\\n\");\n"
       "    }",
       "    if (latch_slog_init() != 0) {\n"
       "        fprintf(stderr,\n"
       "                \"latchd: FATAL: slog2 registration failed; refusing to run\\n\");\n"
       "        return EXIT_FAILURE;\n"
       "    }")]),

    ("A07: the host-simulation build stops registering the channel, so the "
     "registration is only exercised on one of the two platforms -- and the "
     "one it rots on is the one every contributor builds",
     "qnx/latchd.c",
     [("    (void)latch_slog_init();",
       "    /* MUTATED: the host build no longer registers the channel */")]),

    ("A07: `-lslog2` lands on the HOST-SIMULATION link line, so the build "
     "every contributor runs fails to link -- and the failure would be on "
     "the host build rather than on the target",
     "qnx/Makefile",
     [("ifeq ($(TARGET),host-sim)\n"
       "    SLOG2_LDFLAGS :=\n"
       "else ifeq ($(TARGET),native)",
       "ifeq ($(TARGET),host-sim)\n"
       "    SLOG2_LDFLAGS := -lslog2\n"
       "else ifeq ($(TARGET),native)")]),

    ("A07: the module leaves the SANITIZER chain, so a memory error in the "
     "supervisor's diagnostic sink is not covered by the chain that runs "
     "the pipeline under ASan/UBSan",
     "qnx/Makefile",
     [(_asan_line_for_output("latchd"),
       _asan_line_without("latchd", "latch_slog.c"))]),

    ("A07: the shipped test's flood assertion is INVERTED, so the tree's own "
     "suite would pass with a flood and read like a proof of the opposite",
     "qnx/latch_slog_test.c",
     [("        check(latch_slog_event_count() == 1ul,",
       "        check(latch_slog_event_count() != 1ul,")]),

    # ===================== A14: THE PRODUCT SEPARATION ====================
    #
    # Five different things are called "QNX".  This project uses two of
    # them (the STANDARD SDP 8.0 and the STANDARD Hypervisor 8.0) and is
    # not any of the other three (QNX OS for Safety, QNX Hypervisor for
    # Safety, and QNX Black Channel Communications Technology).  QNX sells
    # all five, and the last of them is a **certified Black Channel
    # product** -- so the fastest way to turn this prototype into a false
    # claim is to let a reader believe that the repository's own CRC-32 +
    # sequence + epoch "black channel" IS that product, or that a
    # non-commercial prototype on the free tier is a safety-qualified
    # system.
    #
    # FOUR mutations, one per rule of the gate
    # `verify_notice_agrees_with_the_tree()`'s product-separation half:
    #
    #   1. a safety product's NAME is dropped from its own row, so the
    #      denial that remains elsewhere in the NOTICE is no longer a
    #      DISPOSITION -- it is an omission with a disclaimer attached;
    #   2. a safety product's disposition is flipped to `USED`;
    #   3. the statement that the project's own pattern is NOT QBCCT is
    #      removed;
    #   4. the TREE conflates the two: a shipped document puts "black
    #      channel" and a certification claim on the same line.

    ("A14: a safety product's NAME is dropped from its own row, so the "
     "denial that remains elsewhere in the NOTICE is no longer a "
     "DISPOSITION -- it is an omission with a disclaimer attached",
     "NOTICE",
     [("| **QNX OS for Safety** | a **separate licensed** product, "
       "pre-certified by TÜV Rheinland to ISO 26262 ASIL D / IEC 61508 "
       "SIL 3 / IEC 62304 Class C | **NOT USED, NOT LICENSED, NOT "
       "ASSESSED** |",
       "| **the safety-certified QNX operating system product** | a "
       "**separate licensed** product, pre-certified by TÜV Rheinland to "
       "ISO 26262 ASIL D / IEC 61508 SIL 3 / IEC 62304 Class C | **NOT "
       "USED, NOT LICENSED, NOT ASSESSED** |")]),

    ("A14: a safety product's disposition is flipped to `USED`, so the "
     "NOTICE now says this project uses the Black Channel product it "
     "explicitly does not use",
     "NOTICE",
     [("| **QNX Black Channel Communications Technology (QBCCT)** | a "
       "**separate licensed** BlackBerry QNX product: an ISO 26262 ASIL "
       "D-certified Black Channel safety layer | **NOT USED, NOT LICENSED, "
       "NOT ASSESSED** |",
       "| **QNX Black Channel Communications Technology (QBCCT)** | a "
       "**separate licensed** BlackBerry QNX product: an ISO 26262 ASIL "
       "D-certified Black Channel safety layer | **USED** |")]),

    ("A14: the statement that the project's own 'black channel' pattern is "
     "NOT QBCCT is removed, so a reader who has just been told that QNX "
     "sells a certified Black Channel product will assume they are the "
     "same thing",
     "NOTICE",
     [('**THE "BLACK CHANNEL" IN THIS REPOSITORY IS LATCH\'S OWN PATTERN, '
       'AND IT IS\nNOT QBCCT.**',
       '**THE "BLACK CHANNEL" IN THIS REPOSITORY IS LATCH\'S OWN PATTERN, '
       'AND IT IS\nA QNX PRODUCT.**')]),

    ("A14: the TREE conflates the two -- a shipped document puts 'black "
     "channel' and a certification claim on the same line, which is "
     "exactly the over-claim the product separation exists to prevent",
     "README.md",
     [("proposes 32-byte motion frames over an unprivileged virtio-console "
       "black channel.",
       "proposes 32-byte motion frames over an unprivileged virtio-console "
       "black channel, and that channel follows the QBCCT safety layer.")]),

    # ===================== A03: THE EVIDENCE BUNDLE =======================
    #
    # The archive under `docs/evidence/` is the project's TARGET PROOF --
    # a judge without a QNX SDP licence cannot rebuild the IFS -- so the
    # transcripts are what every on-target claim rests on.  The A03 work
    # gives every artefact a detached SHA-256 and binds the captures to
    # the source revision that produced them, and the gate
    # `verify_evidence_bundle_is_live()` proves the story is LIVE.
    #
    # **EVERY MUTATION BELOW IS WRITTEN AGAINST A DEFECT THAT WAS REALLY
    # MEASURED WHILE THE TOOL WAS BEING WRITTEN**, not against a
    # hypothetical:
    #
    #   1. the tool listed the sidecars as ARTEFACTS, so every sidecar got
    #      a sidecar OF ITS OWN -- 73 artefacts became 146, and a second
    #      run would have made it worse.  The archive AMPLIFIED instead of
    #      converging;
    #   2. the first build did not PRUNE a stale sidecar, so a sidecar
    #      whose artefact was gone survived -- a promise the reader cannot
    #      check;
    #   3. the derivation's DIGEST rule alone named the newest commit in
    #      the history -- `dce5514`, written 55 MINUTES AFTER the capture
    #      it contains -- so the archive was bound to a source state that
    #      did not exist when the measurement was taken;
    #   4. the blob index advanced past the header only for NON-BLOBS, so
    #      every commit's and tree's payload was read as the next
    #      object's header.  The stream desynchronised at the first
    #      non-blob and the derivation found "no commit carrying the
    #      recorded digests" even though two did;
    #   5. the capture's local timestamp was read in the RUNNING MACHINE's
    #      zone, so the derivation gave one answer on the author's
    #      workstation and a different one on a UTC CI runner -- and a
    #      derivation that only works on the machine that produced the
    #      evidence is a recollection, not a derivation;
    #   6. the self-test's restore read the ALREADY-REBOUND scratch path
    #      and copied the mutated file onto itself
    #      (`shutil.SameFileError`), and its print statement had a
    #      `victor2`/`victim2` typo -- two real defects in the thing that
    #      was supposed to be the proof;
    #   7. the run manifest's binding is a CLAIM, and a claim that is not
    #      checked against the history is an assertion.  Here it was
    #      rewritten to a revision that came AFTER the archive commit --
    #      which is exactly what the graph constraint exists to forbid;
    #   8. the derivation's CANDIDATE SET has to be inside the archive
    #      commit's own history.  This repository HAS other branches
    #      (`refs/landing/commit6` … `commit9`) whose commits are OLDER
    #      than the capture and which carry the recorded signed contract,
    #      so the bound is checkable -- and checking the ANSWER alone is
    #      not enough, because in this checkout the newest commit at or
    #      before the capture is ALSO an ancestor of the archive commit,
    #      so the two constraints MASK each other.

    ("A03: the tool bundles the SIDECARS as artefacts, so every sidecar "
     "gets a sidecar of its own and the archive amplifies instead of "
     "converging",
     "tools/evidence_bundle.py",
     [("            if fn.endswith(SIDECAR_SUFFIX):\n"
       "                # the bundle's own output -- see (3) above.\n"
       "                continue\n",
       "")]),

    ("A03: the build no longer PRUNES a stale sidecar, so a sidecar whose "
     "artefact is gone survives -- a promise the reader cannot check",
     "tools/evidence_bundle.py",
     [("            os.remove(os.path.join(ARCHIVE_DIR, rel))",
       "            pass  # MUTATION: the stale-sidecar prune is removed")]),

    ("A03: the derivation's TIMESTAMP constraint is removed, so the archive "
     "is bound to the newest commit in the history -- which was written 55 "
     "minutes AFTER the capture it contains",
     "tools/evidence_bundle.py",
     [("        if cap_epoch is None or (ce is not None and ce <= cap_epoch):",
       "        if True:  # MUTATION: the timestamp constraint is removed")]),

    ("A03: the blob index does not skip the object BODY, so the stream "
     "desynchronises at the first non-blob and the derivation finds "
     "nothing",
     "tools/evidence_bundle.py",
     [("        pos = nl + 1 + size + 1",
       "        pos = nl + 1  # MUTATION: the body is not skipped")]),

    ("A03: the capture's local timestamp is read in the RUNNING MACHINE's "
     "zone again, so the derivation gives one answer on the author's "
     "workstation and a different one on a UTC CI runner",
     "tools/evidence_bundle.py",
     [("        return int(calendar.timegm(naive_local.timetuple())) - int(utc_offset)",
       "        return int(time.mktime(naive_local.timetuple()))  # MUTATION: "
       "the running machine's zone")]),

    ("A03: the self-test stops MUTATING, so it no longer proves the "
     "bundle's verifier can fail -- and a test that asserts nothing still "
     "says PASS",
     "tools/evidence_bundle.py",
     [("            off = _mutate_one_byte(os.path.join(scratch, victim))",
       "            off = -1  # MUTATION: the one-byte mutation is removed")]),

    ("A03: the run manifest's binding is rewritten to a revision that came "
     "AFTER the commit that added the canonical transcript, so the archive "
     "claims a source state that did not exist when it was captured",
     "docs/evidence/bundle/RUN-MANIFEST.md",
     [("e0216c0bff5893ee74e2ac2b19e06517c8302bff",
       "49e0b79afa9409c9bc55028e435d4d65c5b933e7", "all")]),

    ("A03: the derivation's CANDIDATE SET leaves the archive commit's own "
     "history and stops requiring the guest image's digest, so a commit "
     "from ANOTHER branch can be weighed as the archive's source",
     "tools/evidence_bundle.py",
     [('    rc, out = git("rev-list", "--topo-order", "--reverse", ac)',
       '    rc, out = git("rev-list", "--topo-order", "--reverse", "--all")'),
      ("    return (seen.get(gpath) in guest_shas) and (seen.get(mpath) in manifest_shas)",
       "    return (seen.get(mpath) in manifest_shas)  # MUTATION: the guest "
       "image's digest is not required")]),

    # ===================== BRITTLE-ANCHOR: THE ANCHORS =====================
    #
    # On 2026-11-30 the A07 work added `latch_slog.c` to the supervisor's
    # `check-asan` compile line, and two CI-EXPANSION-B mutations whose
    # anchors spelled out that line's source list as a LITERAL went
    # STALE.  The battery SKIPped them -- and a SKIP is a failure of the
    # battery, not a warning: two properties that used to be proved
    # stopped being proved, and nothing in the tree noticed except the
    # battery itself.
    #
    # The FIX was to make those anchors DERIVED (`_asan_line_for_output()`
    # and `_asan_line_without()`), and the gate that keeps them derived
    # is `verify_mutation_anchors_are_not_brittle()` in
    # `tools/consistency_check.py`.
    #
    # These four mutations take THAT GATE apart, one rule at a time.  A
    # gate that cannot fail is a gate that proves nothing, and a gate on
    # a gate is exactly where that rule bites hardest.
    #
    #   1. the table grows a LITERAL source-list anchor   -> rule 1
    #   2. the derived finder stops RESOLVING              -> rule 2
    #   3. the derived finder resolves the WRONG binary    -> rule 3
    #   4. the derived MUTATION half stops removing        -> rule 4
    #
    # Rule 4 has TWO halves and both are attacked: a removal that
    # removes NOTHING, and a removal that silently accepts a victim
    # that is not on the line (which is how a stale mutation turns into
    # a silent no-op that the battery reports as a proof).

    ("BRITTLE-ANCHOR: a mutation anchors on the sanitizer chain's source "
     "LIST as a LITERAL string, so it goes STALE the next time a source "
     "joins the chain -- which is exactly what happened on 2026-11-30",
     "tools/mutation_check.py",
     [(_asan_entry_for, _asan_entry_brittle)]),

    ("BRITTLE-ANCHOR: the derived finder stops RESOLVING, so every "
     "mutation that uses it is STALE and the battery SKIPs them",
     "tools/mutation_check.py",
     [('        needle = "-o $(BUILD_DIR)/asan/" + output\n',
       '        needle = "-o $(BUILD_DIR)/asan/" + output + "-asan"  '
       '# MUTATION: the binary does not exist\n')]),

    ("BRITTLE-ANCHOR: the derived finder resolves the WRONG binary, so a "
     "mutation about one binary lands on another's line",
     "tools/mutation_check.py",
     [('        needle = "-o $(BUILD_DIR)/asan/" + output\n',
       '        needle = "-o $(BUILD_DIR)/asan/governor_policy_test"  '
       '# MUTATION: the wrong binary\n')]),

    ("BRITTLE-ANCHOR: the derived MUTATION half removes NOTHING, so the "
     "mutation is a silent no-op and the battery reports 'the gate "
     "noticed' for a mutation that changed nothing",
     "tools/mutation_check.py",
     [('        return line.replace(" " + victim, "", 1)\n',
       '        return line  # MUTATION: the removal removes nothing\n')]),

    ("BRITTLE-ANCHOR: the derived MUTATION half silently accepts a "
     "victim that is NOT on the line, so a stale mutation becomes a "
     "no-op instead of being reported as STALE",
     "tools/mutation_check.py",
     [("        if victim not in line:\n"
       "            return None\n",
       "        if victim not in line:\n"
       "            return line  # MUTATION: an absent victim is ignored\n")]),

    # ===================== EMPTY-DIR: THE ARCHIVE'S TREE =================
    #
    # GIT CARRIES FILES, NOT DIRECTORIES.  An empty directory is invisible
    # to `git archive`, so a GENERATED index that NAMES one describes an
    # archive that a clone does not have -- and the index gate, which
    # regenerates the index and DIFFs it against the committed copy, then
    # fails on every clone and on CI while it PASSES on the workstation
    # that still held the directory.
    #
    # THAT IS NOT HYPOTHETICAL: IT IS WHAT COMMIT 90cda33 CARRIED.  A
    # quarantined on-target capture had left
    # `docs/evidence/on-target/FAILED/` EMPTY, the committed index named
    # it, and the commit's own mutation battery reported a RED BASELINE
    # against a clean `git archive` of that very commit.  The general
    # shape is worth stating, because it is easy to repeat: **THE GATE
    # COMPARED THE COMMITTED INDEX AGAINST THE WORKING TREE'S ARCHIVE,
    # AND THE WORKING TREE CARRIED SOMETHING THE COMMIT COULD NOT.**
    #
    # There are TWO rules and BOTH are needed:
    #
    #   1. the index NAMES only what the commit can carry -- a directory
    #      that carries no file is not named (the generator's rule); and
    #   2. the archive KEEPS only what the commit can carry -- an empty
    #      directory is removed (the capture tool's rule).
    #
    # Rule 1 alone makes the index reproducible from a clone; rule 2 alone
    # stops the archive from accumulating something the commit cannot
    # carry.  ONE MUTATION EACH, and each attacks ONE half of the gate --
    # so a gate that quietly lost a half is caught rather than reported
    # as a pass.

    ("EMPTY-DIR: the capture tool's cleanup does not REMOVE the empty "
     "directory, so the working tree keeps something the commit cannot "
     "carry and the two disagree about what the archive contains",
     "tools/capture_evidence.py",
     [("        try:\n"
       "            os.rmdir(root)\n"
       "        except OSError:\n"
       "            continue\n",
       "        try:\n"
       "            pass  # MUTATION: the empty directory is not removed\n"
       "        except OSError:\n"
       "            continue\n")]),

    ("EMPTY-DIR: the index's tree generator NAMES a directory that carries "
     "no file, so the committed index describes an archive that a judge "
     "who clones the repository does not have -- and the index gate fails "
     "on every clone while passing on the workstation that held it",
     "tools/capture_evidence.py",
     [("        if not sub:\n"
       "            continue\n"
       "        lines.append(\"%s%s/\" % (prefix, n))\n",
       "        lines.append(\"%s%s/\" % (prefix, n))\n")]),

    # ===================== SHIPPED-SET: GIT'S ANSWER =====================
    #
    # "WHAT DOES THIS TREE SHIP?" HAS EXACTLY ONE RIGHT ANSWER, AND IT IS
    # GIT'S.  The consistency checker derives its obligations from the
    # tree's SHIPPED file set -- the files a judge who clones the
    # repository would receive -- and an answer that is wrong in the
    # wrong direction is a gate whose verdict depends on the working
    # directory.
    #
    # THE DEFECT WAS MEASURED, NOT THEORISED.  The mutation battery
    # plants a canary at `.agents/skills/_latch_canary/SKILL.md` -- a
    # path `.gitignore` excludes -- whose text is a `make clean` recipe.
    # A `git archive` snapshot has no `.git`, so `shipped_files()`'s
    # fallback fired; the fallback was a PLAIN WALK, and a plain walk
    # sees git-IGNORED files; so the canary was seen, `make clean`
    # became a CI obligation, and the battery's BASELINE went red: the
    # battery could not even measure the tree it was built to measure.
    #
    # AND THE OLD DOCSTRING WAS FALSE about why this was safe.  It
    # claimed the fallback was safe because the battery's scratch copy
    # "is built from the SHIPPED set in the first place".  It is not:
    # the scratch copy is `shutil.copytree(REPO_ROOT, dst, ...)`, which
    # copies the WHOLE WORKING TREE.  The fallback was unreachable in
    # the battery only because the copy happens to carry a `.git`.
    #
    # So the fallback now asks git ABOUT THE TREE, with git's own
    # exclusion rules, through a throwaway repository whose work tree is
    # the tree in hand.  FOUR mutations, one per rule, and each is
    # caught by the BEHAVIOURAL probe in
    # `verify_the_shipped_set_is_the_git_set()` -- a gate that called
    # the shipped function on a scratch tree with a `.gitignore`, a
    # tracked file, an untracked-not-ignored file and an ignored file.

    ("SHIPPED-SET: the fallback no longer asks GIT about the tree, so a "
     "tree with no repository answers \"what is on disk?\" instead of "
     "\"what does git ship?\" -- and the mutation battery's own canary, "
     "which sits in a git-IGNORED path, becomes part of the shipped set",
     "tools/consistency_check.py",
     [("    if not os.path.exists(os.path.join(root, \".git\")):\n"
       "        tmp = tempfile.mkdtemp(prefix=\"latch-shipped-\")\n",
       "    if os.path.exists(os.path.join(root, \".git\")):\n"
       "        tmp = tempfile.mkdtemp(prefix=\"latch-shipped-\")\n")]),

    ("SHIPPED-SET: the query drops --exclude-standard, so git-IGNORED "
     "files are published -- and a judge's clone and the working tree "
     "disagree about what the repository contains",
     "tools/consistency_check.py",
     [("    cmd += [\"ls-files\", \"--cached\", \"--others\", "
       "\"--exclude-standard\", \"-z\"]\n",
       "    cmd += [\"ls-files\", \"--cached\", \"--others\", \"-z\"]\n")]),

    ("SHIPPED-SET: the query drops --others, so an untracked file that "
     "is NOT ignored is NOT published -- and a file a judge would "
     "receive silently vanishes from the gate's view of the tree",
     "tools/consistency_check.py",
     [("    cmd += [\"ls-files\", \"--cached\", \"--others\", "
       "\"--exclude-standard\", \"-z\"]\n",
       "    cmd += [\"ls-files\", \"--cached\", \"--exclude-standard\", "
       "\"-z\"]\n")]),

    ("SHIPPED-SET: the throwaway repository's WORK TREE is not the tree "
     "in hand, so git is asked about some OTHER directory and the "
     "answer names the wrong files",
     "tools/consistency_check.py",
     [("                names = _git_shipped_set(root, git_dir=git_dir,\n"
       "                                         work_tree=root,\n",
       "                names = _git_shipped_set(root, git_dir=git_dir,\n"
       "                                         work_tree=os.path.dirname(root),\n")]),
]


def _ignore_build_dirs(directory, names):
    """`shutil.copytree`'s ignore hook: skip the build-output directories.

    The rule is PATH-AWARE on purpose.  `docs/evidence/build/` is part of
    the evidence archive -- it holds the mkifs listing -- and skipping it
    would change the archive's file tree, and therefore the generated
    index.  Only the repository's own build-output trees are skipped: the
    cross-build cache at the root and the QNX build tree under `qnx/`.

    **`.git` IS COPIED, ON PURPOSE.**  The consistency checker derives the
    tree's SHIPPED file set -- the files git would publish -- with
    `git ls-files`, and the scratch copy has to answer that question the
    SAME way the real tree does, or the battery checks a different tree
    than the gate does.

    **AND THIS PARAGRAPH USED TO CLAIM SOMETHING THAT WAS FALSE.**  It
    said that a scratch tree without `.git` "would fall back to a plain
    walk, and a plain walk sees the author's local, git-IGNORED files".
    The first half was true and the second half was the DEFECT: the
    fallback WAS a plain walk, and on 2026-11-30 that made the battery's
    BASELINE red on the author's workstation and green in CI -- the worst
    possible shape for a proof.  It was found for real on 2026-12-03: a
    `git archive` snapshot has no `.git` at all, so the fallback fired
    and saw the battery's OWN PLANTED CANARY (below), which sits in a
    git-IGNORED path on purpose.

    The fallback no longer walks.  It asks git ABOUT THE TREE, with
    git's own exclusion rules, through a throwaway repository whose work
    tree is the tree in hand -- so even a tree with no `.git` answers
    "what does git ship?" and not "what is on disk?".  The `.git` copy is
    still the right shape, because it makes the scratch copy answer the
    question with the REAL repository's rules, tracked files and all.
    The copy is read-only in practice -- the battery never commits,
    never writes to `.git`, and throws the whole scratch directory away
    at the end.
    """
    ignored = set()
    rel = os.path.relpath(directory, REPO_ROOT)
    parts = [] if rel == "." else rel.split(os.sep)
    for name in names:
        full = os.path.join(directory, name)
        if name in {"__pycache__", ".pytest_cache", ".mypy_cache"}:
            ignored.add(name)
        elif os.path.isdir(full):
            if not parts and name == "build":
                ignored.add(name)          # the repo-root cross-build cache
            elif parts == ["qnx"] and name == "build":
                ignored.add(name)          # the QNX build output
    return ignored


# The CANARY: a markdown file in a git-IGNORED path, carrying a `make`
# mention that would create an obligation if the gate read the working
# directory instead of the shipped file set.
#
# It is PLANTED rather than inherited, so the witness is the same on every
# machine: the author's workstation has a local `.agents/` directory and a
# fresh CI checkout does not, and a mutation whose witness depends on the
# machine is a mutation that is caught here and missed there.
#
# `make clean` is the target it names, because `clean` is a REAL target of
# `qnx/Makefile` that the shipped documentation never tells a reader to
# run: if the gate reads this file, `clean` becomes an obligation, and the
# CI blind-spot gate demands that CI run `make clean` -- which is exactly
# the defect the shipped-file rule closes.
CANARY_REL = os.path.join(".agents", "skills", "_latch_canary", "SKILL.md")
CANARY_TEXT = (
    "# CANARY -- planted by tools/mutation_check.py\n"
    "\n"
    "This file is in a git-IGNORED path, so it is NOT part of the\n"
    "repository and a judge never receives it.  It exists so that the\n"
    "mutation battery can PROVE that the CI blind-spot gate reads the\n"
    "SHIPPED file set rather than the working directory.\n"
    "\n"
    "#   - For Make: make clean && make\n"
)


def plant_canary(dst):
    """Plant the canary in the scratch copy's ignored path."""
    path = os.path.join(dst, CANARY_REL)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, "w", encoding="utf-8") as f:
        f.write(CANARY_TEXT)


def make_scratch_copy(dst):
    """Copy the repository into `dst`, minus the build output."""
    shutil.copytree(REPO_ROOT, dst, ignore=_ignore_build_dirs,
                    symlinks=True)
    for rel in OPTIONAL_BUILD_FILES:
        src = os.path.join(REPO_ROOT, rel)
        out = os.path.join(dst, rel)
        if os.path.isfile(src):
            os.makedirs(os.path.dirname(out), exist_ok=True)
            shutil.copy2(src, out)
    # The witness for the shipped-file rule.  See `CANARY_REL`.
    plant_canary(dst)


def write_atomic(path, text):
    """Replace a file's contents through a temporary file.

    `open(path, "w")` truncates the existing inode in place, which would
    reach through a hard link into the original tree.  Writing a new file
    and renaming it over the old one never does.
    """
    tmp = path + ".mutation-tmp"
    with io.open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def run_checker(copy_root):
    checker = os.path.join(copy_root, "tools", "consistency_check.py")
    proc = subprocess.run([sys.executable, checker], cwd=copy_root,
                          capture_output=True, text=True)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def classify_checker_result(rc, out):
    """Decide what ONE checker run means.

    **A NON-ZERO EXIT IS NOT A CATCH.**  The checker can exit non-zero
    for two very different reasons:

      * it DETECTED the defect and said so -- a `[CONSISTENCY ERROR]`
        line, which is the gate's own diagnostic; or
      * it FELL OVER -- a Python traceback, an unhandled exception, a
        file it could not read.  That is a CRASH, not a detection.

    The second case is the one that matters, because a mutation that
    makes the checker CRASH is exactly the mutation that would have
    been hardest to notice -- and a battery that calls it a catch has
    proved nothing about that mutation at all.  It has proved that the
    checker cannot survive the mutation, which is a different claim.

    So the three outcomes are kept APART:

      rc == 0                       -> ``not-caught``  (the gate missed it)
      ``[CONSISTENCY ERROR]`` seen  -> ``caught``      (the gate saw it)
      anything else                 -> ``crashed``     (the gate fell over)

    A crash is a FAILURE of the battery, not a warning: it means the
    mutation's proof is missing, and a proof that is missing is a hole.

    **THE DETECTION WINS OVER A CRASH THAT CAME AFTER IT.**  A checker
    that prints its diagnostic and THEN falls over has still noticed the
    defect -- the mutation's proof is present, and the crash is a
    separate defect in the checker.  So the diagnostic is read FIRST.
    The order matters in the other direction too: a checker that falls
    over BEFORE reaching the relevant gate prints no diagnostic at all,
    and that is a crash, which is exactly the case the battery must not
    report as a catch.

    **THE CRASH BRANCH IS THE FALLBACK, NOT A SPECIAL CASE.**  A Python
    traceback is the commonest way to reach it, but it is not the only
    one: a checker that exits non-zero without saying anything at all
    has also failed to detect the defect, and reading it as a catch is
    the false pass this whole change exists to remove.  So the rule is
    "a non-zero exit that carried NO diagnostic is a crash", and the
    traceback is one instance of it rather than a special case.

    This is the same rule the rest of this repository uses about a SKIP:
    "a skip is not a pass" becomes "a crash is not a catch".
    """
    if rc == 0:
        return "not-caught"
    if "[CONSISTENCY ERROR]" in out:
        return "caught"
    # A non-zero exit with NEITHER a diagnostic NOR a traceback: the
    # checker said nothing that can be read as a detection, so it is a
    # crash.  A Python traceback is the commonest way to get here, but
    # it is not the only one.
    return "crashed"


# The explanation the battery prints when the checker CRASHED.  It is a
# MODULE CONSTANT, not a string inside the function, so the consistency
# checker can read the SHIPPED wording and prove that the battery still
# says what it promises.
CRASH_EXPLANATION = (
    "A non-zero exit is NOT a catch.  The checker must DETECT the defect "
    "and say so in a [CONSISTENCY ERROR] line; a traceback is a crash, and "
    "a crash proves nothing about the mutation -- it proves only that the "
    "checker cannot survive it.  A mutation whose proof is missing is a "
    "hole in the proof.")


def judge_mutation(label, rc, out):
    """Decide what ONE mutated-tree checker run means.

    Returns ``(caught, headline, detail)``.

    ``caught`` is True ONLY when the checker DETECTED the defect.  A
    missed mutation and a crashed checker are both failures, and they
    are reported differently because they mean different things: the
    first says the gate is blind, the second says the gate cannot be
    run at all on the mutated tree.

    This function is the battery's DECISION, and it is a shipped
    function rather than a line inside `main()` so that
    `tools/consistency_check.py` can import it and exercise every branch
    -- a decision that can only be made inside a loop is a decision
    nobody can test.
    """
    kind = classify_checker_result(rc, out)
    if kind == "caught":
        line = [ln for ln in out.splitlines() if "CONSISTENCY ERROR" in ln]
        detail = line[0][:190] if line else ""
        return True, "[MUTATION][ok] the gate noticed: %s" % label, detail
    if kind == "not-caught":
        return False, "[MUTATION][FAIL] the gate did NOT notice: %s" % label, ""
    # A CRASH keeps the checker's own output, because the reader has to be
    # able to see WHAT the checker fell over on.  The explanation says why
    # a crash is not a catch; the tail says what happened.
    tail = "\n".join(out.splitlines()[-8:])[:400]
    return False, ("[MUTATION][FAIL] the gate CRASHED instead of noticing: %s"
                   % label), ("%s\n             checker output tail:\n%s"
                              % (CRASH_EXPLANATION, tail))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true",
                    help="list the mutations and exit without running any")
    ap.add_argument("--only", default=None,
                    help="run only the mutations whose label contains this text")
    args = ap.parse_args()

    if args.list:
        for label, rel, _ in MUTATIONS:
            print("%-8s %s" % (_rel_name(rel), label))
        return 0

    selected = [m for m in MUTATIONS
                if args.only is None or args.only in m[0]]
    if not selected:
        print("[MUTATION] no mutation matches --only %r" % args.only,
              file=sys.stderr)
        return 1

    # The digests of the REAL files, so the tool can prove at the end that
    # it never wrote to the tree it was asked to check.
    real_paths = sorted({os.path.join(REPO_ROOT, _rel_name(rel))
                         for _, rel, _ in selected})
    real_digests = {p: sha256_file(p) for p in real_paths}

    scratch = tempfile.mkdtemp(prefix="latch-mutation-")
    copy_root = os.path.join(scratch, "latch")
    failures = 0
    try:
        make_scratch_copy(copy_root)
        rc, out = run_checker(copy_root)
        if rc != 0:
            print("[MUTATION] the BASELINE is red -- fix that first:")
            print(out[-4000:])
            return 1
        n_pass = out.count("[CONSISTENCY PASS]")
        print("[MUTATION] baseline: the consistency gate is GREEN in the scratch "
              "copy (%d gates)" % n_pass)

        for label, rel, edits in selected:
            rel = _rel_name(rel)
            path = os.path.join(copy_root, rel)
            with io.open(path, encoding="utf-8") as f:
                text = f.read()
            bad = False
            resolved = []
            for edit in edits:
                r = _resolve_edit(edit, text)
                if r is None:
                    print("[MUTATION][SKIP] %s: the anchor could not be resolved "
                          "in %s -- the mutation is STALE, and a stale mutation "
                          "is a hole in the proof" % (label, rel))
                    bad = True
                    break
                old, new = r
                want = edit[2] if len(edit) > 2 else 1
                n = text.count(old)
                if want == "all":
                    # The anchor has to EXIST -- a mutation whose anchor has
                    # been eaten by an unrelated edit is stale, and a stale
                    # mutation is a hole in the proof.  Its COUNT is not
                    # pinned: every occurrence is replaced.
                    if n < 1:
                        print("[MUTATION][SKIP] %s: the anchor %r occurs 0 times "
                              "in %s -- the mutation is STALE, and a stale "
                              "mutation is a hole in the proof"
                              % (label, old[:60], rel))
                        bad = True
                        break
                elif n != want:
                    print("[MUTATION][SKIP] %s: the anchor %r occurs %d times in "
                          "%s (expected %d) -- the mutation is STALE, and a stale "
                          "mutation is a hole in the proof"
                          % (label, old[:60], n, rel, want))
                    bad = True
                    break
                resolved.append((old, new))
            if bad:
                failures += 1
                continue
            for old, new in resolved:
                text = text.replace(old, new)
            write_atomic(path, text)

            rc, out = run_checker(copy_root)
            caught, headline, detail = judge_mutation(label, rc, out)
            print(headline)
            if detail:
                print("             %s" % detail)
            if not caught:
                failures += 1

            # restore this file from the pristine source
            with io.open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as f:
                write_atomic(path, f.read())
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    # The real tree must be untouched.
    #
    # NOTE ON THE MESSAGE, BECAUSE IT CHANGED ON 2026-11-30.  The battery
    # NEVER writes to the real tree: every mutation is applied to the
    # scratch copy, and the "restore" step reads the real file and writes
    # the SCRATCH one.  So a digest that changed here means the tree
    # changed UNDERNEATH the battery -- an outside edit (another agent,
    # another session, an editor's autosave), not the battery.
    #
    # The old message said "the battery must never write to the tree it
    # checks", which is a HYPOTHESIS dressed as a finding: it accuses the
    # battery of something it cannot do, and sends the next reader hunting
    # a defect that is not there.  Worse, the summary line then printed
    # "the real tree is byte-identical to how it started" UNCONDITIONALLY
    # -- so the run printed a contradiction: four FAIL lines saying the
    # tree changed, immediately followed by a line saying it did not.
    #
    # A summary that states a falsehood about the very thing it just
    # measured is worse than no summary, because a reader who reads only
    # the last line believes the run proved something it did not.
    changed = []
    for p in real_paths:
        if sha256_file(p) != real_digests[p]:
            changed.append(p)
            print("[MUTATION][FAIL] %s changed UNDERNEATH the battery -- the "
                  "battery itself never writes to the real tree (every "
                  "mutation is applied to the scratch copy), so something "
                  "outside it edited this file while the run was in "
                  "flight.  This run's tree-integrity proof is void; "
                  "re-run it on a quiescent tree." % p)
            failures += 1
    if changed:
        print("[MUTATION] the real tree CHANGED while the battery was "
              "running -- this run is NOT a proof")
    else:
        print("[MUTATION] the real tree is byte-identical to how it started")

    if failures:
        print("[MUTATION BATTERY FAILED] %d problem(s)" % failures)
        return 1
    print("[MUTATION BATTERY PASSED] %d mutations, all caught" % len(selected))
    return 0


if __name__ == "__main__":
    sys.exit(main())
