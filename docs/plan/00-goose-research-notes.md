# Research notes — sources checked, corrections, and what they change

Companion to `00-goose-plan.md`. Every entry is a fact verified against the
QNX SDP 8.0 documentation or this tree on 2026-12-04, with the plan line it
binds. Corrections to earlier assumptions are marked **CORRECTION**.

## Timing / timer

1. **CORRECTION — `timer_getoverrun()` is vacuous for this use.** QNX 8.0
   docs: *"Pulses are queued for a process, so timer overruns occur only for
   signals."* Our timer is `SIGEV_PULSE`, so an overrun assertion would read
   0 forever and prove nothing. P1 instead asserts with `timer_gettime()`:
   each absolute rearm must leave a future expiry within one period of
   `t0 + n*period`.
2. **Pulse compression is real** (`MsgSendPulse` carries a 16-bit count;
   order preserved) — this is the mechanism behind defect 4.1: identical
   coalesced pulses lose late ticks, so a skipped tick is *silent* today.
   The P1 skipped-tick counter exists because of this.
3. **CORRECTION — the prompt's `pulse.html` 404s.** Working sources:
   `lib_ref/topic/c/channelcreate.html`, `lib_ref/topic/m/msgsendpulse.html`,
   `sys_arch/topic/ipc_Pulses.html`.
4. **`TIMER_TOLERANCE`** must be set on an **inactive** timer (`EBUSY`
   otherwise) — a separate call from the `TIMER_ABSTIME` arm — and requires
   `PROCMGR_AID_HIGH_RESOLUTION_TIMER`.
5. **`TIMER_PRECISE` has no effect in SDP 8.0** — do not cite it as a
   precision mechanism anywhere in the submission.

## Tracing (P4)

6. `tracelogger` present at `~/qnx800/target/qnx/aarch64le/usr/sbin/tracelogger`;
   `traceprinter` present at the same prefix and also on the host at
   `~/qnx800/host/linux/x86_64/usr/bin/`. **Binary named `traceparser` is
   absent** — the exact render path must be verified in-run (P4) before any
   transcript claim.

## Fuzzing (P4)

7. **CORRECTION — no libFuzzer harnesses exist in the tree.** P4 must
   *write* three (frame parser, manifest parser, action schema); the plan's
   "add fuzzing" phrasing meant create-from-scratch, not extend.

## Security policy (P2 4.4)

8. **CORRECTION — `secpolpush` is unchecked in 8 buildfiles**, not the 7
   the Independent Validation report counted. Verified against the
   tracked set: `git ls-files qnx/ | grep '\.build$'` returns **8**
   (`latch_qemu`, `latch_qemu_fbprobe`, `latch_qemu_fbverdict`,
   `latch_qemu_governor`, `latch_qemu_infer`, `latch_qemu_latency`,
   `latch_qemu_trace`, `latch_rpi4`) and **all 8** call
   `secpolpush /proc/boot/secpol.bin` with no error check. The eighth
   is `latch_qemu_trace.build` — the count differs from the report's
   because the tracelogger profile was added after the report was
   written. The fail-closed fix must cover all 8.

## Claims (P2 4.6)

9. "signed contract" occurs **192** times repo-wide, **169** excluding
   `docs/evidence`. No signature exists — only an unkeyed SHA-256 sidecar —
   so the rename target is "checksum-attested", scoped to the 169 (the
   evidence archive quotes the phrase as historical record; changing it
   there would falsify archived artefacts).

## Build / gates

10. **CORRECTION — there is no `check-ifs` target.** P2 4.3 creates it
    (the report assumed it existed as the enforcement point).
11. Teardown currently ends `return EXIT_SUCCESS` at `latchd.c:3784` — the
    concrete line defect 4.2 attacks.
12. **CORRECTION — the guest `Image` is NOT pinned in this tree.** An
    earlier note in this file said it was "already pinned (sha256
    `646594cc…`)". It is not. `grep -r 646594cc` over the repository
    returns **nothing** — the digest appears only in the EXTERNAL review
    document `review_verification/INDEPENDENT_REVIEW.md`, which is not
    part of the shipped tree. Meanwhile `tools/capture_evidence.py:66`
    still derives its default from the author's own home directory
    (`~/Downloads/linux-6.12/arch/arm64/boot/Image`) and
    `qnx/Makefile`'s `check-guest-image` only checks that the file
    *exists*, never its digest. So defect 4.7 is **fully open**, and P2
    must *create* the pin rather than "verify" one. (The reviewed IFS
    build in that review quotes guest-kernel digest `646594cc…`, so that
    is the digest a correct script would pin — but the tree must carry
    the pin itself, and the capture must record the digest it used.)
13. SLIRP + `hostfwd 22` exist only in the **x86_64** branch of
    `run_qemu.sh:224`; the AArch64 path this submission uses does not carry
    them. Doc wording (4.8) must say that precisely rather than "no
    networking anywhere" if the x86_64 branch is kept in-tree.
14. `update_api_index.py` **defaults to `--write`** — always pass `--check`
    in gates (an accidental `--write` re-derived 21 anchors on 2026-12-04;
    content happened to be byte-identical to `origin/main`'s `aa9bd11`, but
    the default is a footgun).

## Evidence archive

15. `docs/evidence/README.md` and `derived/RUN-OUTPUT-MANIFEST.md` are
    **generated** by `tools/capture_evidence.py index`; the consistency gate
    regenerates into a scratch copy and byte-diffs. A hand-edit fails the
    gate (observed 2026-12-04: the hand-added `FAILED/` tree). The fix is
    always to correct the *generator*, never the artefact.
16. Quarantine banner spelling is duplicated in
    `tools/capture_evidence.py` (`QUARANTINE_BANNER`) and
    `tools/consistency_check.py`; a gate asserts the two agree.

## Mutation battery

17. Empirical runtime: a **524-mutation** run took **7 h 29 m** (10:16→17:45,
    2026-12-04), ~51 s each, so a full run of the battery as it stood then
    was ≈ 8 h. The sprint plan's "~17 min" is
    wrong. The battery copies the repo to scratch, mutates there, and
    asserts the real tree is byte-identical start-to-finish — hence
    "LAST and ALONE" and hence the P5 scheduling constraint. The battery's
    CURRENT size is derived — `python3 tools/mutation_check.py --list` — and
    is never written down in a document (consistency gate 16).
18. Battery verdict classes: a checker crash is a **MISSING PROOF**, never a
    catch (`judge_mutation()`); a STALE mutation (anchor gone) is reported
    stale, not passed — both behaviours landed in `e956efc`.
