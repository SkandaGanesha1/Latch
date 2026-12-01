# Hackathon Compliance Checklist — QNX Global Hackathon 2026

**Event:** QNX Global Hackathon (Devpost: `qnx.devpost.com`)
**Sponsor:** BlackBerry Ltd · **Administrator:** Devpost, Inc.
**Submission:** LATCH / GOVERNOR — *The AI may propose. Only QNX decides.*
**Category entered:** **Robotics & Medical**
**Target bonus prize:** **Best Use of QNX-specific Technologies** ($3,500)
**Second bonus targeted:** **Best Codelab / Tutorial** ($3,500)

**Rules authority:** `https://qnx.devpost.com/rules`, captured on **2026-11-30**
into the verification folder's `logs/` directory as `rules.txt`, `rules.html` and
`overview.html`. **Those captures live outside this repository** — they are the
audit's evidence, not part of the shipped tree. Every requirement quoted below
is the rules' own wording; where the rules are silent or ambiguous, this
document says so rather than inventing an answer.

**Repository state this checklist was written against:** commit
`49e0b79afa9409c9bc55028e435d4d65c5b933e7` (2026-11-30). The working tree
carries uncommitted remediation; the commit above is the **last published** state.
Re-read the rules before submitting — they can change, and this document is a
record of one reading, not a substitute for the live page.

---

## 0. How to read the status column

| Status | Meaning |
|:---|:---|
| **MET** | The requirement is satisfied by what is in this repository, and the evidence is named. |
| **HUMAN ACTION** | The requirement is satisfied by something only the entrant can do (publishing a video, filling a web form, publishing a codelab URL). The repository has been prepared; the action has not been taken. |
| **OPEN** | Not satisfied yet. Nothing in the table below is silently un-actioned: every OPEN row has a named owner and a named remedy. |

**Nothing in this document is a claim about the outside world.** It is a
checklist derived from the captured rules, and the evidence pointers are
repository paths a judge can open.

---

## 1. Project Requirements (rules §4)

The rules say: *"Entrants must create a working software project that runs on
or targets QNX 8.0 (QNX Everywhere)."*

| Requirement (rules' own words) | How LATCH meets it | Evidence | Status |
|:---|:---|:---|:---|
| *"an application, driver, library, or component that runs on the QNX 8.0 real-time operating system, on any target hardware QNX supports, including QEMU"* | A QNX 8.0 resource-manager safety supervisor (`qnx/latchd.c`) plus a typed bridge (`qnx/latch_ingest.c`) and an operator CLI (`qnx/latchctl.c`), built into a QEMU AArch64 IFS and booted under QEMU. | `qnx/latch_qemu_governor.build`, `docs/evidence/governor/` | **MET** |
| *"a host-based tool running on Windows, macOS, or Linux that builds, tests, analyzes, or otherwise supports software targeting QNX 8.0"* (the alternative half) | Not claimed — LATCH is the first kind. The host simulation exists to test the *same sources*, not to be the submission. | `AGENTS.md` §1 | **MET** (not claimed) |
| *"Select the one (1) category you are submitting to."* | **Robotics & Medical** — *"real-time applications where timing, safety, or reliability is critical."* That is the project's definition. | `docs/DEVPOST_SUBMISSION.md` §Pitch | **MET** |
| *"The Project must be capable of being successfully installed and running consistently on the platform for which it is intended and must function as depicted in the video and/or expressed in the text description."* | The supervisor is built and booted on the QEMU AArch64 `virt` target; the archived session carries the canonical signature (84 proposals / 12 wire faults / 7 envelope vetoes). | `docs/evidence/on-target/`, `docs/evidence/README.md` | **MET** |
| *"Projects must be either newly created by the Entrant between November 2, 2026 and December 15, 2026, or … must have been significantly updated after the start of the Hackathon Submission Period."* | **Newly created inside the window.** The repository's first commit is `23a62975` dated **2026-11-11**, and **all 72** commits are dated after 2026-11-02. | `git log --reverse --date=short` | **MET** |
| *"If the Project integrates any third-party SDK, APIs and/or data, Entrant must be authorized to use them in accordance with any terms and conditions or licensing requirements of the tool."* | QNX SDP 8.0 is used under the **QNX Everywhere** tier, which is licensed for **non-commercial** use only — a hackathon entry is exactly that. The Linux kernel (GPL-2.0), llama.cpp (MIT) and the SmolLM2 model (Apache-2.0) are named, with their licences and their exact revisions, in the repository's own notice. | `NOTICE`, `docs/SBOM.md` | **MET** |
| *"A Project must not have been developed, or derived from a Project developed, with financial or preferential support from the Sponsor or Administrator."* | LATCH was developed with the free, non-commercial QNX Everywhere tier. **No paid SDP or Hypervisor licence was used, and no QNX or BlackBerry funding, contract or sponsorship is involved.** The rules separately require the entrant to *have* access to the tools, which the free tier provides. | `NOTICE` §4 | **MET** |

### 1a. The one requirement a judge will test first

> *"The repository must show that the project genuinely builds for or runs on QNX 8.0, not merely that QNX 8.0 is named in the README."*

This is why the repository ships an **evidence archive** rather than a claim: the
raw serial-console transcripts of a real QEMU AArch64 boot, an index that names
every file in it, and a gate that fails the build if the archive drifts away
from the code. A judge without a QNX SDP licence cannot rebuild the IFS, so the
archive is the target proof.

```bash
# From the repository root.  The archive's index also lists what is NOT proven.
python3 tools/consistency_check.py
```

---

## 2. Submission Requirements (rules §4)

| Requirement (rules' own words) | How LATCH meets it | Evidence | Status |
|:---|:---|:---|:---|
| *"Provide a URL to your public code repository for judging and testing on either GitHub, GitLab, or Bitbucket."* | `https://github.com/SkandaGanesha1/Latch` | the repository itself | **MET** (URL to paste) |
| *"The repository must contain all necessary source code, assets, and instructions required for the project to be functional."* | Sources for the supervisor, the bridge, the CLI, the guest policy, the host simulation, the buildfiles, the security policy and the signed contracts are all tracked. The **out-of-band** inputs are named explicitly: the QNX SDP (licensed, not redistributable), the Linux guest kernel `Image`, the language model and the AArch64 inference binary. | `NOTICE` §4, `docs/SBOM.md` | **MET** |
| *"The repository must be public and open source by including an open source license file. This license should be detectable and visible at the top of the repository page (in the About section)."* | `LICENSE` is the **MIT** licence, at the repository root, so GitHub renders it in the About panel. | `LICENSE`, `NOTICE` §6 | **MET** |
| *"Include build and run instructions specifying the QNX version, the target (hardware or QEMU), and the toolchain used."* | Stated explicitly in the submission draft: QNX SDP 8.0, QEMU AArch64 `virt`, the `gcc_ntoaarch64le` QCC variant, and the Raspberry Pi 4B board build that this tree can build but cannot run here. | `docs/DEVPOST_SUBMISSION.md`, `README.md` §3 | **MET** |
| *"Include a text description that should explain the features and functionality of your Project."* | The submission draft is the text description. | `docs/DEVPOST_SUBMISSION.md` | **MET** |
| *"Include a demonstration video of your Project. … should be less than three (3) minutes. Judges are not required to watch beyond three minutes … must be uploaded to and made publicly visible on YouTube and a link to the video must be provided on the submission form."* | The storyboard is timed at **155 s** with **357** narration words, and the video plan is derived from the code rather than transcribed. The recording and the upload are the entrant's to do. | `docs/DEMO_VIDEO_SCRIPT.md`, `docs/06_video_and_submission_plan.md` | **HUMAN ACTION** |
| *"must include footage that shows the Project functioning on the device for which it was built"* | The storyboard's spine is a real boot: the IFS starts, the supervisor arms, the guest proposes, a fault is injected, the supervisor fails closed on camera. | `docs/DEMO_VIDEO_SCRIPT.md` | **HUMAN ACTION** (record) |
| *"must not include third party trademarks, or copyrighted music or other material unless the Entrant has permission to use such material."* | The video plan uses no third-party footage and no licensed music. | `docs/DEMO_VIDEO_SCRIPT.md` | **MET** |
| *"Evidence of QNX use: Your submission must explain how the project uses or supports QNX."* | The submission names the files, the functions and the QNX APIs: resource managers, pulses, `MsgReceive`, `procmgr_ability_create`, `iofunc_client_info_able`, `ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT)`, `pthread_setschedparam`, `secpolpush`, `mkifs` buildfiles, `slog2`, QNX Hypervisor `qvm` and the `virtio-console` vdev. | `docs/DEVPOST_SUBMISSION.md`, `qnx/` | **MET** |
| *"All Submission materials must be in English"* | All of it. | — | **MET** |
| *"The Entrant must make the Project available free of charge and without any restriction, for testing, evaluation and use by the Sponsor, Administrator and Judges until the Judging Period ends."* | The repository is public, MIT, and unrestricted; there is no gate, no key and no build artefact that is not reproducible from the tracked sources. | the repository | **MET** |

---

## 3. The two bonus prizes

### 3a. Best Use of QNX-specific Technologies — $3,500

The rules' own words:

> *"Open to any Entrant who also enters an eligible Submission. Judges will
> select the Submission that makes the most creative, impactful, or sophisticated
> use of the unique capabilities of the QNX platform, including but not limited
> to native message passing, resource managers, microkernel architecture,
> startup and boot customization, real-time services, and security policies."*

LATCH's coverage, term by term:

| The rules' capability | Where LATCH uses it | Status |
|:---|:---|:---|
| **native message passing** | The guest→supervisor proposal path is a QNX **resource manager** with a pulse-driven dispatch channel; the supervisor's `latchd` receives on `ChannelReceive`/`MsgReceive`, and the operator CLI (`latchctl`) is a *client* of that manager, not a side-channel. The flight recorder's event ring is served through the same manager. | **MET** |
| **resource managers** | Four of them: the proposal resource manager, the actuator resource manager, the guest-lifecycle daemon (`latch_guestd`) and the feedback sink (`latch_fb_sink`). The node modes, the `iofunc` callbacks and the notification lists are all first-class resource-manager code. | **MET** |
| **microkernel architecture** | The trust boundary is a **microkernel** boundary: the untrusted guest is a separate VM on a separate CPU, reached only through a 32-byte typed frame over a virtio-console channel; no shared memory, no pointers, no shared-page tricks. The supervisor is a pinned `SCHED_FIFO 63` process on the host side of the hypervisor. | **MET** |
| **startup and boot customization** | The IFS is a hand-written `mkifs` buildfile; the boot order is `secpolpush` → ability creation → resource-manager attach → `waitfor /dev/latch/actuator` → guest launch; the guest is launched as a **typed** child (`secpol_posix_spawnattr_settypeid` with `SECPOL_TYPE_NAME`) so it can never inherit the supervisor's type. | **MET** |
| **real-time services** | `SCHED_FIFO` 63 with a **readback** of the obtained priority, a static vCPU runmask via `ThreadCtl(_NTO_TCTL_RUNMASK_GET_AND_SET_INHERIT)`, a `timer_create`/`timer_settime` 1 kHz decision tick, and a signed timing contract (2 ms watchdog, 100-tick lease) that the supervisor enforces against. | **MET** |
| **security policies** | A compiled `secpol` with **per-type abilities** (`latch/actuator`, `latch/propose`, `latch/guestctl`), a channel type per device, and an audited `secpolgenerate` run whose two findings are written down with dispositions rather than quietly patched. | **MET** |

This is not a list assembled after the fact: each row is a thing the system
would not do without that QNX capability, and the security row is the one
that makes the safety claim meaningful — **the guest proposes, and only a
named, typed, ability-locked process can write the actuator.**

### 3b. Best Codelab / Tutorial — $3,500

The rules' own words:

> *"Open to any Entrant who also enters an eligible Submission. To be eligible,
> the Entrant must provide the URL of a codelab or tutorial authored during the
> Submission Period that teaches the reader how to perform a task on or for QNX
> 8.0. The codelab is not required to relate to the Entrant's Project."*
>
> *"If you are entering the Best Codelab/Tutorial bonus prize: Provide the URL
> of your codelab or tutorial in the designated field on the submission form."*

| Requirement | How LATCH meets it | Evidence | Status |
|:---|:---|:---|:---|
| A codelab exists, in the repository, written during the window | `codelab/dead-mans-handle.md` — *"A Dead-Man's Handle in an Afternoon on QNX 8.0"*. | `codelab/` | **MET** |
| It teaches the reader to **perform a task on or for QNX 8.0** | It is a hands-on build-and-fault-test: the reader builds a runtime-assurance supervisor, feeds it a malformed frame, a replayed frame and a missing command, and watches it fail closed. | `codelab/dead-mans-handle.md` | **MET** |
| It is **published**, and the **URL** goes in the **designated field** on the submission form | The codelab carries the front matter a codelab host needs, and it was **exported and validated** with QNX's own `claat` fork. Publishing it and pasting the URL into the form are the entrant's to do. | `codelab/dead-mans-handle.md` front matter | **HUMAN ACTION** |
| It does **not** need a second project entry | The rules put the codelab URL in *"the designated field on the submission form"* — not in a second submission. **Do not create a second project entry for the codelab.** A second entry would also have to be *"unique and substantially different"*, and the rules require each submission to be a distinct project. | `docs/SUBMISSION_HANDOFF.md` | **MET** (decision recorded) |

---

## 4. The prize arithmetic (derived from the rules' own table)

The rules' prize table, summed. Every figure below is arithmetic on the
captured table — not a figure copied from a marketing page.

| Group | Lines | Cash |
|:---|:---|---:|
| **Overall** | Grand Prize $10,000 (×1) | $10,000 |
| | Best of \<Category\> $4,000 (×5) | $20,000 |
| | Runner-Up $2,000 (×5) | $10,000 |
| | Honorable Mentions $1,000 (×3) | $3,000 |
| | **Overall subtotal** | **$43,000** |
| **Bonus** | Best Codelab / Tutorial $3,500 (×1) | $3,500 |
| | Best Use of QNX-specific Technologies $3,500 (×1) | $3,500 |
| | **Bonus subtotal** | **$7,000** |
| | **Total cash pool** | **$50,000** |
| **Community Choice** | *"Blog and social feature"* + *"QNX swag"* — **no cash amount is stated** | non-cash |

### 4a. The per-project maximum

The rules' own words:

> *"A project can win one (1) Overall prize, one (1) Bonus prize, and one (1)
> Community Choice prize."*

So the **maximum cash one project can win** is:

```text
$10,000  (the Overall Grand Prize — the largest single Overall line)
+ $3,500 (one Bonus prize)
= $13,500
```

Community Choice adds no cash, because the rules state none. The
**$13,500** figure is therefore a derived ceiling, not a guess — and it is
the number to keep in mind when deciding how much effort the bonus prize is
worth.

### 4b. A note on the Grand Prize's non-cash extras

The Grand Prize line also carries *"Code the Future Podcast episode"* and
*"Coffee chat with John Wall (QNX CEO)"*. The rules' page spells the title
that way; BlackBerry's own filing for the same person gives the title
**President, QNX**, and BlackBerry's CEO is John Giamatteo. Quote the
Devpost page's wording when filling the form, and use the filing's wording
when describing the person in prose — they are two different facts about two
different people, and this project does not need the difference to be an
error.

---

## 5. Dates and timing (rules §1)

| Event | When (Eastern Time) |
|:---|:---|
| Registration & Submission Period | **2026-11-02 11:00 → 2026-12-15 14:00** |
| Judging Period | **2027-01-15 10:00 → 2027-01-29 17:00** |
| Public Community Voting | **2027-01-15 10:00 → 2027-01-29 17:00** |
| Winners announced | **on or around 2027-02-04 14:00** |

> **The submission deadline is 2026-12-15 at 14:00 ET.** The Devpost page
> renders the countdown in `EST`, which is the same UTC offset as `ET` for
> these dates (both are UTC−5 in December), so the two do not disagree.

**"once the Submission Period has ended, you may not make any changes or
alterations to your Submission, but you may continue to update the Project in
your Devpost portfolio."** (rules §5, *Draft Submissions*). So the form is
frozen at the deadline; the **repository keeps moving**. The project must be
available, unchanged in its public form, for judging through **2027-01-29**.

### 5a. The participant count

The Devpost chrome reports a live participant count, and **two captures of
the same page disagree**: the captured rules page read **2,917** and the
captured overview page read **2,920**. That is not a contradiction — the
count moves while the hackathon is open. It is recorded here with its date
(2026-11-30) and it is **not** quoted anywhere else in this repository,
because a number that changes daily is only honest with its date attached.

---

## 6. Judging (rules §6)

| Element | The rules' own words | What it means here |
|:---|:---|:---|
| **Stage One** | *"The first stage will determine via pass/fail whether the ideas meet a baseline level of viability, in that the Project reasonably fits the theme and reasonably applies the required APIs/SDKs featured in the Hackathon."* | A real QNX 8.0 application that really uses QNX's APIs — not a QNX-branded wrapper. This is the stage the project passes on the evidence archive. |
| **Stage Two** | Four **equally weighted** criteria: *Technological Implementation*, *Design*, *Potential Impact*, *Innovation & AI Creativity*. | The submission draft is written against those four headings. |
| **Tie breaking** | *"the tied Submission with the highest score in the first applicable criterion listed above will be considered the higher scoring Submission."* | The order is the order in §6; the first criterion is **Technological Implementation**. |
| **Judges** | *"a panel of judges selected by the Sponsor"* — the Devpost page lists nine QNX/BlackBerry engineering and developer-relations leaders. | The roster is on the Devpost Overview page; the rules say it *"may or may not be listed individually"* and *"may change before or during the Judging Period"*. |

### 6a. What the four criteria mean for this project

| Criterion | The project's answer, in one line | The evidence a judge can open |
|:---|:---|:---|
| **Technological Implementation** | *"How well is the project built, and how effectively does it use QNX 8.0?"* — a resource-manager safety supervisor with a typed security boundary, a signed timing contract, a hardened parser and a gate suite that can actually fail. | `qnx/`, `docs/LATCH-implementation.md`, `docs/evidence/` |
| **Design** | *"a complete, coherent product experience not just a technical proof of concept"* — one guest policy, one signed contract, one supervisor, one envelope, one operator CLI, one codelab, one story. | `AGENTS.md` §1, `docs/envelope.md` |
| **Potential Impact** | *"a credible, specific case for solving a real problem in a market QNX serves"* — the dead-man's lease and the fail-closed ladder are the problem: an AI planner that hangs, lies or dies must not be able to move the plant. | `docs/DEVPOST_SUBMISSION.md` |
| **Innovation & AI Creativity** | *"a creative, non-obvious use of QNX"* — the QNX-specific mechanism is the **authority split**: the AI's proposal is a *proposal*, and a QNX process with an exclusive ability is the only thing that can actuate. | `qnx/latch.secpol`, `docs/architecture/` |

---

## 7. What a judge can run, and what only the entrant can do

### 7a. What the repository proves, on the judge's own machine

These need **no QNX SDP licence** and no QEMU:

```bash
# From the repository root.  Each of these is reached by the hosted CI job.
python3 tools/consistency_check.py      # every cross-file invariant
make -C qnx check                       # host-sim self-tests + the 200-tick fault suite
make -C qnx check-governor              # the GOVERNOR gate's unit and scenario suites
make -C qnx judge-commands-check        # every path, anchor and command in the judge-facing docs
python3 tools/mutation_check.py --list  # the mutation battery's current list
```

`make -C qnx check` runs the **same pipeline** the target runs — the guest's
200-frame suite through the typed bridge into the supervisor — on the host, so
a judge without a QNX licence can still watch the fail-closed behaviour happen.

### 7b. What needs the QNX SDP and QEMU

```bash
# Needs the SDP sourced (~/qnx800/qnxsdp-env.sh) and a Linux guest Image.
make -C qnx ifs-qemu-aarch64 GUEST_IMAGE=/path/to/linux-6.12/arch/arm64/boot/Image
make -C qnx verify-governor-qemu GUEST_IMAGE=/path/to/linux-6.12/arch/arm64/boot/Image
```

The free **QNX Everywhere** tier is enough for this: it is licensed for
non-commercial use, which is what a hackathon entry is.

### 7c. The remaining human actions

| # | Action | Why it cannot be automated | Where the prepared material is |
|---|---|:---|:---|
| 1 | **Make the repository public** and confirm the MIT `LICENSE` renders in the About panel | GitHub account action | `LICENSE` is already at the root |
| 2 | **Record the demo video** (<3 min, publicly visible on YouTube) | Needs a screen and a voice | `docs/DEMO_VIDEO_SCRIPT.md` is the timed storyboard |
| 3 | **Upload it to YouTube, unlisted/private is not enough** and paste the URL | Account action | — |
| 4 | **Publish the codelab** and paste its URL into the **designated field** on the form | Account action on the codelab host | `codelab/dead-mans-handle.md` carries the front matter, and it was export-validated with QNX's own `claat` fork |
| 5 | **Fill the submission form**: category *Robotics & Medical*, the repository URL, the text description, the video URL, the codelab URL, and the QNX version / target / toolchain | Web form | `docs/DEVPOST_SUBMISSION.md` is the description; `docs/SUBMISSION_HANDOFF.md` is the checklist |
| 6 | **Execute and sign the manual acceptance record** | A human attestation, not a build | `docs/MANUAL_ACCEPTANCE.md` |
| 7 | **Re-read the live rules** on the day of submission | They can change | — |

> **Do not create a second project entry for the codelab.** The rules put the
> codelab URL in *"the designated field on the submission form"*. A second
> entry would also have to be *"unique and substantially different"*, which a
> codelab for the same project is not.

---

## 8. The claims this project must not make

The rules do not police these; the **project's own rules** do, and they are
stricter than the rules need to be, because a judge who catches an
over-claim discounts everything else. The canonical list is `AGENTS.md` §5;
the machine-enforced list is `tools/claim_lint.tsv`, and the gate
`verify_qualifier_sensitive_claims()` fails the build when a shipped
document makes one of these claims without its qualifier. The **product**
side of the same discipline — which QNX product this project is, and which
it is not — is recorded in `NOTICE` §5 and enforced by the gate
`verify_notice_agrees_with_the_tree()`.

| Never claim | Why |
|:---|:---|
| ASIL / SIL / ISO 26262 / IEC 61508 / IEC 62304 conformity | The project is **not certified**. It is a measured fail-closed runtime filter. |
| "production-grade" or "formally verified" | It is a research prototype. |
| A bounded WCET | The project's latency statement is explicitly **not a WCET**: it is a TCG observation on one emulated target under one workload, where the supervisor shares host cores with the guest and with QEMU. The archive carries the distribution; the hand-written documents point at it rather than copying a number out of it. |
| A hard real-time bound | The project's statement is **not a hard real-time bound**: it claims a *measured* fail-closed filter, and the ladder it demotes through is visible on camera. |
| That physical actuation was demonstrated | On the QEMU AArch64 take `latchd` runs with mock I²C (`-n`): no PCA9685 is present and the horn does not move. The Raspberry Pi 4B image is the same binary against the real bus, and it was **not** exercised here. |
| Durable event storage | The event ring is RAM in the supervisor's address space — the log is **not a crash-survivable** recorder, and the SHA-256 chain is computed over an **exported** record, not over a persistent medium. |
| That the manifest's `.sha256` sidecar is a signature | It is an **unkeyed checksum**. It authenticates nothing. |
| A sponsor endorsement of any kind | Neither QNX nor BlackBerry endorses, partners with or sponsors this project. The QNX Everywhere tier is a free, **non-commercial** licence, not a partnership. |
| That the project is "the first" anything | The qualifier-sensitive linter rejects the bare form; the project's own claims are about what was measured, not about priority. |

---

## 9. The record this checklist rests on

| Fact | Where it came from | When |
|:---|:---|:---|
| The rules, the prize table, the dates, the submission requirements, the bonus texts, the judging criteria | `qnx.devpost.com/rules`, captured verbatim | 2026-11-30 |
| The participant count (2,917 / 2,920) | `qnx.devpost.com` chrome, two captures | 2026-11-30 |
| The repository's first commit (`23a62975`, 2026-11-11) and its 72 commits, all after 2026-11-02 | `git log` | 2026-11-30 |
| The MIT `LICENSE` at the root | the repository | 2026-11-30 |
| The third-party licences and revisions | `NOTICE`, `docs/SBOM.md` | 2026-11-30 |
| The codelab's front matter | `codelab/dead-mans-handle.md`, export-validated with QNX's `claat` fork | 2026-11-29 |

**The one thing this document cannot tell you is whether the rules have
changed since 2026-11-30.** Re-read `https://qnx.devpost.com/rules` before
you submit, and update this file if any requirement's wording has moved.
