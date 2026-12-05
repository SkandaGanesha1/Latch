# ==============================================================================
# LATCH — Last Authority for Trusted Control Handoff
# QNX SDP 8.0 & Host Simulation Build System
#
# Targets:
#   make rpi4     -> QNX SDP 8.0 AArch64 (qcc -Vgcc_ntoaarch64le)
#   make aarch64  -> QNX SDP 8.0 AArch64 (qcc -Vgcc_ntoaarch64le) [for QEMU virt]
#   make x86_64   -> QNX SDP 8.0 x86_64  (qcc -Vgcc_ntox86_64)
#   make ifs-rpi4         -> Raspberry Pi 4B IFS (requires QNX SDP + GUEST_IMAGE)
#   make ifs-qemu-aarch64 -> QEMU AArch64 virt IFS (requires QNX SDP + GUEST_IMAGE)
#   make ifs-qemu-governor -> opt-in GOVERNOR v2 QEMU/QH experimental profile
#   make host-sim         -> POSIX/Linux Host Simulation (gcc -DLATCH_HOST_SIM)
#   make check            -> Run unit tests + 200-tick end-to-end fault suite
#   make qemu             -> Launch QEMU virtual machine (x86_64 QSTI / AArch64)
# ==============================================================================

export CCACHE_DISABLE ?= 1

TARGET        ?= host-sim
BUILD_DIR     := build
COMMON_CFLAGS := -Wall -Wextra -Werror -Wpedantic -O2 -I.
SECPOLC       ?= secpolcompile
RPI4_I2C_IRQ  ?= 149
GUEST_IMAGE   ?=
GUEST_INITRD  ?= ../guest/linux-guest.initrd

ifeq ($(TARGET),rpi4)
    CC         := qcc
    CFLAGS     := -Vgcc_ntoaarch64le -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE
    LDFLAGS    := -Vgcc_ntoaarch64le -Wl,-z,relro,-z,now
    OUT_DIR    := $(BUILD_DIR)/nto-aarch64-le
    GUESTD_OK  := 1
    STACK_USAGE_FLAG := -Wc,-fstack-usage
else ifeq ($(TARGET),aarch64)
    CC         := qcc
    CFLAGS     := -Vgcc_ntoaarch64le -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE
    LDFLAGS    := -Vgcc_ntoaarch64le -Wl,-z,relro,-z,now
    OUT_DIR    := $(BUILD_DIR)/nto-aarch64-le
    GUESTD_OK  := 1
    STACK_USAGE_FLAG := -Wc,-fstack-usage
else ifeq ($(TARGET),x86_64)
    CC         := qcc
    CFLAGS     := -Vgcc_ntox86_64 -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE
    LDFLAGS    := -Vgcc_ntox86_64 -Wl,-z,relro,-z,now
    OUT_DIR    := $(BUILD_DIR)/nto-x86_64-o
    GUESTD_OK  := 1
    STACK_USAGE_FLAG := -Wc,-fstack-usage
else ifeq ($(TARGET),native)
    CC         := gcc
    CFLAGS     := -std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE
    LDFLAGS    := -lm
    OUT_DIR    := $(BUILD_DIR)/native
    GUESTD_OK  := 0
    STACK_USAGE_FLAG := -fstack-usage
else ifeq ($(TARGET),host-sim)
    CC         := gcc
    # The host-sim is the glibc/POSIX harness, so it can use glibc's
    # _FORTIFY_SOURCE. It is requested EXPLICITLY, at level 3, instead of
    # relying on the toolchain's default: Ubuntu's gcc enables level 3 by
    # itself, Fedora's enables nothing, and the difference is exactly what
    # let a bounds defect compile cleanly on one workstation and fail on
    # another. -U first, so a distro that already defines the macro at a
    # different level does not produce a redefinition warning under -Werror.
    CFLAGS     := -std=c11 $(COMMON_CFLAGS) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
                  -D_POSIX_C_SOURCE=200809L -DLATCH_HOST_SIM
    LDFLAGS    := -lpthread -lrt -lm
    OUT_DIR    := $(BUILD_DIR)/host-sim
    # The guest lifecycle daemon is a QNX resource manager: it uses
    # <sys/resmgr.h>, <sys/iofunc.h> and the libsecpol spawn-attribute API,
    # none of which exist on a POSIX host. It is therefore NOT part of the
    # host-sim build, and the host-sim tests never link it.
    GUESTD_OK  := 0
    STACK_USAGE_FLAG := -fstack-usage
else
    $(error Unknown TARGET '$(TARGET)'. Use rpi4, aarch64, x86_64, native, or host-sim)
endif

# THE DIAGNOSTICS LIBRARY.
#
# `qnx/latch_slog.c` is the supervisor's slog2 sink.  The SAME source file
# serves the QNX target and the POSIX host simulation -- `host-sim` is
# built from the same source list as the supervisor -- and only the QNX
# platform has QNX's `libslog2`.  The library is therefore added ONLY on a
# QNX target, and ONLY to the supervisor's own link line: the ingest, the
# control client, the logger and the verifier do not log, so they do not
# link it.
#
# The host build still COMPILES `qnx/latch_slog.c` -- with the
# `#ifdef __QNXNTO__` stub inside it -- so the module's call path is
# exercised by the host pipeline and not only on the target.
ifeq ($(TARGET),host-sim)
    SLOG2_LDFLAGS :=
else ifeq ($(TARGET),native)
    SLOG2_LDFLAGS :=
else
    SLOG2_LDFLAGS := -lslog2
endif

LATCHD_BIN    := $(OUT_DIR)/latchd
INGEST_BIN    := $(OUT_DIR)/latch-ingest
LATCHCTL_BIN  := $(OUT_DIR)/latchctl
LATCHLOG_BIN  := $(OUT_DIR)/latchlog
VERIFY_BIN    := $(OUT_DIR)/latch_verify
GUESTD_BIN    := $(OUT_DIR)/latch_guestd
MANIFEST_OBJ  := $(OUT_DIR)/latch_manifest.o
IPC_OBJ       := $(OUT_DIR)/latch_ipc.o

.PHONY: all rpi4 x86_64 native host-sim check check-governor mutation-check judge-commands-check clean dirs qemu guest-initrd guest-initrd-ship guest-governor-initrd guest-governor-infer-initrd guest-governor-feedback-initrd guest-governor-feedback-verdict-initrd guest-governor-latency-soak-initrd fb-pump fbprobe-secpol ifs-qemu-fbprobe verify-fb-qemu ifs-qemu-fbverdict verify-fbverdict-qemu ifs-qemu-latency verify-latency-qemu guest-disk-image guest-disk-image-attack check-guest-initrd check-governor-initrd check-latency-initrd check-guest-disk check-guest-disk-attack governor-policy-check governor-wire-check latch-ipc-check governor-gate-check governor-homeostat-check latch-feedback-check latch-fb-decode-check latch-fb-reader-check latch-rm-attr-check latch-rm-notify-check latch-feedback-pub-check latch-manifest-check latch-action-check latch-wire-conformance-check latch-cpu-check latch-clock-check latch-slog-check governor-e2e-check homeostat-e2e-check gov-replay-check verify-governor-qemu verify-governor-qemu-prebuilt ifs-qemu-infer ifs-qemu-infer-attack verify-infer-qemu verify-infer-qemu-attack stack-usage evidence evidence-host-sim evidence-on-target evidence-rederive-on-target evidence-build evidence-history evidence-tape evidence-resolution evidence-governor evidence-governor-qemu evidence-governor-vm-kill evidence-governor-feedback evidence-governor-latency evidence-baseline evidence-index evidence-check evidence-bundle verify-evidence-bundle secpol-dump evidence-secpol-audit latch-soak-pace-check latch-hold-check latch-hex-check latch-guestctl-guard-check latch-ingest-start-check latch-guest-child-check latch-console-follow-check latch-rt-health-check latch-infer-angle-check secpol-trace ifs-qemu-trace verify-tracelogger-qemu evidence-trace evidence-slog2 mutation-summary-capture

ifeq ($(GUESTD_OK),1)
all: $(LATCHD_BIN) $(INGEST_BIN) $(LATCHCTL_BIN) $(LATCHLOG_BIN) $(VERIFY_BIN) $(GUESTD_BIN)
else
all: $(LATCHD_BIN) $(INGEST_BIN) $(LATCHCTL_BIN) $(LATCHLOG_BIN) $(VERIFY_BIN)
endif

dirs:
	@mkdir -p $(OUT_DIR)

$(MANIFEST_OBJ): latch_manifest.c latch_manifest.h | dirs
	$(CC) $(CFLAGS) -c latch_manifest.c -o $@

$(IPC_OBJ): latch_ipc.c latch_ipc.h latch_protocol.h | dirs
	$(CC) $(CFLAGS) -c latch_ipc.c -o $@

$(LATCHD_BIN): latchd.c latch_protocol.h latch_rt_health.h latch_ipc.h latch_slog.c latch_slog.h governor_policy.c governor_policy.h gov_gate_precheck.c gov_gate_precheck.h gov_homeostat.c gov_homeostat.h latch_feedback.c latch_feedback.h latch_feedback_pub.c latch_feedback_pub.h $(MANIFEST_OBJ) $(IPC_OBJ) | dirs
	$(CC) $(CFLAGS) latchd.c latch_slog.c governor_policy.c gov_gate_precheck.c gov_homeostat.c latch_feedback.c latch_feedback_pub.c $(MANIFEST_OBJ) $(IPC_OBJ) -o $@ $(LDFLAGS) $(SLOG2_LDFLAGS)

$(INGEST_BIN): latch_ingest.c latch_protocol.h governor_wire.c governor_wire.h latch_ingest_start.h $(MANIFEST_OBJ) | dirs
	$(CC) $(CFLAGS) latch_ingest.c governor_wire.c $(MANIFEST_OBJ) -o $@ $(LDFLAGS)

$(LATCHCTL_BIN): latchctl.c latch_protocol.h latch_console_follow.h latch_rt_health.h $(MANIFEST_OBJ) | dirs
	$(CC) $(CFLAGS) latchctl.c $(MANIFEST_OBJ) -o $@ $(LDFLAGS)

$(LATCHLOG_BIN): latchlog.c latch_protocol.h latch_manifest.h $(MANIFEST_OBJ) | dirs
	$(CC) $(CFLAGS) latchlog.c $(MANIFEST_OBJ) -o $@ $(LDFLAGS)

$(VERIFY_BIN): latch_verify.c latch_protocol.h $(MANIFEST_OBJ) | dirs
	$(CC) $(CFLAGS) latch_verify.c $(MANIFEST_OBJ) -o $@ $(LDFLAGS)

# The guest lifecycle daemon (U-1).  A QNX resource manager: it owns the
# guest VM child process and serves the guest-control channel.  It links
# libsecpol for the documented spawn-attribute type transition.
ifeq ($(GUESTD_OK),1)
$(GUESTD_BIN): latch_guestd.c latch_protocol.h latch_guest_child.h | dirs
	$(CC) $(CFLAGS) latch_guestd.c -o $@ $(LDFLAGS) -lsecpol
endif

rpi4:
	@$(MAKE) --no-print-directory TARGET=rpi4 all

aarch64:
	@$(MAKE) --no-print-directory TARGET=aarch64 all

x86_64:
	@$(MAKE) --no-print-directory TARGET=x86_64 all

native:
	@$(MAKE) --no-print-directory TARGET=native all

host-sim:
	@$(MAKE) --no-print-directory TARGET=host-sim all

# Static stack-usage estimate.
#
# `docs/architecture/QNX_SCHEDULING_AND_STACK_USAGE.md` describes this
# capability, so it has to actually exist. It compiles the supervisor's
# translation units with the HOST compiler and `-fstack-usage`, then
# concatenates the compiler's per-function `.su` reports into one file.
#
# What this is NOT: a runtime high-water mark. It is a compiler-reported
# estimate of each function's own frame. It does not sum transitive call
# chains, does not include interrupt/exception context, and does not predict
# what the QNX/AArch64 compiler will emit. The AArch64 numbers must be
# measured with the QNX toolchain (`make -C qnx stack-usage TARGET=aarch64`
# with the SDP environment sourced).
STACK_USAGE_DIR := $(BUILD_DIR)/stack-usage/$(TARGET)
ifeq ($(TARGET),host-sim)
    STACK_USAGE_REPORT := $(BUILD_DIR)/stack-usage/host-static-stack-usage.txt
else
    STACK_USAGE_REPORT := $(BUILD_DIR)/stack-usage/$(TARGET)-static-stack-usage.txt
endif

stack-usage:
	@mkdir -p $(STACK_USAGE_DIR)
	@rm -f $(STACK_USAGE_DIR)/*.su $(STACK_USAGE_DIR)/*.o
	@for f in latchd governor_policy gov_gate_precheck gov_homeostat latch_manifest latch_ipc; do \
	    $(CC) $(CFLAGS) $(STACK_USAGE_FLAG) -c $$f.c -o $(STACK_USAGE_DIR)/$$f.o || exit 1; \
	    if [ -f "$$f.su" ]; then mv -f "$$f.su" $(STACK_USAGE_DIR)/; fi; \
	done
	@cat $(STACK_USAGE_DIR)/*.su > $(STACK_USAGE_REPORT)
	@echo "[STACK-USAGE] wrote $(STACK_USAGE_REPORT)"
	@echo "[STACK-USAGE] compiler-reported static frame estimate -- NOT a runtime high-water mark"

# The host-sim pipeline.
#
# The regenerated tape goes to $(BUILD_DIR), NOT to host/suite_tape.csv.
#
# The committed tape carries wall-clock cycle numbers, so regenerating it in
# place made every `make check` leave the tree dirty -- and CI ran `make
# check`, so every push showed a spurious diff. The committed tape is now
# only regenerated by the explicit `make tape` target, and `make check`
# PROVES that the committed pair (the CSV and the viewer's embedded copy) is
# still in sync instead of rewriting it.
check-governor: host-sim
	$(MAKE) --no-print-directory governor-policy-check
	$(MAKE) --no-print-directory governor-wire-check
	$(MAKE) --no-print-directory latch-ipc-check
	$(MAKE) --no-print-directory governor-gate-check
	$(MAKE) --no-print-directory governor-homeostat-check
	$(MAKE) --no-print-directory latch-feedback-check
	$(MAKE) --no-print-directory latch-fb-decode-check
	$(MAKE) --no-print-directory latch-fb-reader-check
	$(MAKE) --no-print-directory latch-rm-attr-check
	$(MAKE) --no-print-directory latch-rm-notify-check
	$(MAKE) --no-print-directory latch-soak-pace-check
	$(MAKE) --no-print-directory latch-latency-check
	$(MAKE) --no-print-directory latch-hold-check
	$(MAKE) --no-print-directory latch-hex-check
	$(MAKE) --no-print-directory latch-guestctl-guard-check
	$(MAKE) --no-print-directory latch-ingest-start-check
	$(MAKE) --no-print-directory latch-guest-child-check
	$(MAKE) --no-print-directory latch-console-follow-check
	$(MAKE) --no-print-directory latch-rt-health-check
	$(MAKE) --no-print-directory latch-infer-angle-check
	$(MAKE) --no-print-directory latch-feedback-pub-check
	$(MAKE) --no-print-directory latch-manifest-check
	$(MAKE) --no-print-directory latch-cpu-check
	$(MAKE) --no-print-directory latch-clock-check
	$(MAKE) --no-print-directory latch-slog-check
	./$(BUILD_DIR)/host-sim/latchctl manifest-verify contracts/governor_servo.manifest
	./$(BUILD_DIR)/host-sim/latchctl manifest-verify contracts/syringe_governor.manifest
	./$(BUILD_DIR)/host-sim/latchctl manifest-verify contracts/homeostat_servo.manifest
	python3 ../tools/governor_manifest_test.py ./$(BUILD_DIR)/host-sim/latchctl contracts/governor_servo.manifest
	$(MAKE) --no-print-directory governor-e2e-check
	$(MAKE) --no-print-directory homeostat-e2e-check
	$(MAKE) --no-print-directory gov-replay-check
	$(MAKE) --no-print-directory latch-action-check
	$(MAKE) --no-print-directory latch-wire-conformance-check
	$(MAKE) --no-print-directory latch-actuator-handoff-check

check: host-sim
	$(MAKE) --no-print-directory check-governor
	./$(BUILD_DIR)/host-sim/latchd -m latch.manifest
	./$(BUILD_DIR)/host-sim/latchctl manifest-verify latch.manifest
	python3 ../guest/liar.py suite --raw-stdout --manifest latch.manifest | ./$(BUILD_DIR)/host-sim/latch-ingest -m latch.manifest -o - | ./$(BUILD_DIR)/host-sim/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/host-sim/suite_tape.csv
	python3 ../tools/embed_default_tape.py --check

# The MUTATION BATTERY for the consistency gates (~6 s, no QNX licence, no
# QEMU).
#
# A gate that cannot fail is a gate that proves nothing.  This target
# mutates every property `tools/consistency_check.py` checks and requires
# the checker to FAIL on each one -- 41 mutations, each written against a
# REAL measured defect.  It runs against a scratch COPY of the repository,
# so the tree it checks is never written to, and it proves that at the end.
#
# It is NOT part of `check`: `check` is the safety gate, and this is the
# gate on the gate.  Run it when a consistency gate is added or changed.
mutation-check:
	python3 ../tools/mutation_check.py

# The JUDGE-COMMAND RESOLUTION GATE (~0.2 s, no QNX licence, no QEMU).
#
# `README.md`, `docs/DEVPOST_SUBMISSION.md` and `docs/DEMO_VIDEO_SCRIPT.md`
# carry the command blocks a judge is told to paste.  On 2026-11-30 those
# blocks prefixed every repository path with `latch/` -- as if the
# repository root directory were itself named `latch/` -- so 15 of the
# documented commands failed with exit 2 on a clean clone, and the
# repository's own consistency gate could not see it: the text is
# well-formed, and a failure that only appears when the command is
# EXECUTED is invisible to a gate that only reads.
#
# The gate RESOLVES the text instead: no path may carry the repository
# directory's own name as a prefix, every `path:line` anchor must name a
# real file, and every `make -C <pkg> <target>`, `python3 <script>` and
# `cd <dir>` must name something the tree actually has.  It is fast and
# deterministic, so it runs on every commit -- which is the property that
# makes it a gate rather than a note.
judge-commands-check:
	python3 ../tools/verify_judge_commands.py

# AddressSanitizer & UndefinedBehaviorSanitizer.
#
# `clang` is preferred (one driver, both sanitizers), and `gcc` is accepted as
# a fallback -- but ONLY if it can actually LINK a sanitized binary. A
# compiler can accept -fsanitize=address,undefined and still fail at the link
# step because its libasan/libubsan runtime is not installed, which would
# surface as a confusing "cannot find libasan.so.8.0.0" instead of an
# actionable message. So the target PROBES by compiling AND linking a tiny
# program, and reports exactly which compiler it used.
check-asan: host-sim
	@echo "=== Running AddressSanitizer & UndefinedBehaviorSanitizer Checks ==="
	@mkdir -p $(BUILD_DIR)/asan
	@printf 'int main(void){return 0;}\n' > $(BUILD_DIR)/asan/.probe.c
	@ASAN_CC=""; \
	for c in clang gcc; do \
	  if command -v $$c >/dev/null 2>&1 && \
	     $$c -fsanitize=address,undefined $(BUILD_DIR)/asan/.probe.c \
	         -o $(BUILD_DIR)/asan/.probe.out >/dev/null 2>&1; then \
	    ASAN_CC=$$c; break; \
	  fi; \
	done; \
	rm -f $(BUILD_DIR)/asan/.probe.c $(BUILD_DIR)/asan/.probe.out; \
	if [ -z "$$ASAN_CC" ]; then \
	  echo "[ERROR] No C compiler on PATH can LINK a -fsanitize=address,undefined binary." >&2; \
	  echo "        clang is preferred. gcc also works IF its libasan/libubsan runtimes" >&2; \
	  echo "        are installed. Install clang, then re-run 'make -C qnx check-asan'." >&2; \
	  exit 1; \
	fi; \
	echo "=== sanitizer compiler: $$ASAN_CC ==="; \
	echo $$ASAN_CC > $(BUILD_DIR)/asan/.compiler
	@ASAN_CC=$$(cat $(BUILD_DIR)/asan/.compiler); \
	ASAN_FLAGS="-fsanitize=address,undefined -std=c11 -Wall -Wextra -O1 -g -I. -D_POSIX_C_SOURCE=200809L -DLATCH_HOST_SIM"; \
	$$ASAN_CC $$ASAN_FLAGS governor_policy.c governor_policy_test.c -o $(BUILD_DIR)/asan/governor_policy_test -lm && \
	./$(BUILD_DIR)/asan/governor_policy_test && \
	$$ASAN_CC $$ASAN_FLAGS governor_wire.c governor_wire_test.c -o $(BUILD_DIR)/asan/governor_wire_test -lm && \
	./$(BUILD_DIR)/asan/governor_wire_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_ipc.c latch_ipc_test.c -o $(BUILD_DIR)/asan/latch_ipc_test -lm && \
	./$(BUILD_DIR)/asan/latch_ipc_test && \
	$$ASAN_CC $$ASAN_FLAGS gov_gate_precheck.c governor_policy.c latch_manifest.c gov_gate_precheck_test.c -o $(BUILD_DIR)/asan/gov_gate_precheck_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/gov_gate_precheck_test && \
	$$ASAN_CC $$ASAN_FLAGS gov_homeostat.c gov_homeostat_test.c -o $(BUILD_DIR)/asan/gov_homeostat_test -lm && \
	./$(BUILD_DIR)/asan/gov_homeostat_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_feedback.c latch_feedback_test.c -o $(BUILD_DIR)/asan/latch_feedback_test -lm && \
	./$(BUILD_DIR)/asan/latch_feedback_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_manifest.c latch_manifest_test.c -o $(BUILD_DIR)/asan/latch_manifest_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_manifest_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_rm_attr_test.c -o $(BUILD_DIR)/asan/latch_rm_attr_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_rm_attr_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_rm_notify_test.c -o $(BUILD_DIR)/asan/latch_rm_notify_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_rm_notify_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_latency_test.c -o $(BUILD_DIR)/asan/latch_latency_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_latency_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_hold_test.c -o $(BUILD_DIR)/asan/latch_hold_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_hold_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_hex_test.c -o $(BUILD_DIR)/asan/latch_hex_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_hex_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_feedback.c latch_fb_decode_test.c -o $(BUILD_DIR)/asan/latch_fb_decode_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_fb_decode_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_fb_reader_test.c -o $(BUILD_DIR)/asan/latch_fb_reader_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_fb_reader_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_soak_pace_test.c -o $(BUILD_DIR)/asan/latch_soak_pace_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_soak_pace_test && \
	mkdir -p $(BUILD_DIR)/host-sim && \
	$$ASAN_CC $$ASAN_FLAGS latch_feedback.c latch_feedback_pub.c latch_feedback_pub_test.c -o $(BUILD_DIR)/asan/latch_feedback_pub_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_feedback_pub_test && \
	$$ASAN_CC $$ASAN_FLAGS ../tools/latch_action_test.c ../guest/latch_action.c -o $(BUILD_DIR)/asan/latch_action_test -lpthread -lrt -lm && \
		./$(BUILD_DIR)/asan/latch_action_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_wire_conformance_test.c governor_wire.c ../guest/latch_action.c -o $(BUILD_DIR)/asan/latch_wire_conformance_test -lpthread -lrt -lm && \
		./$(BUILD_DIR)/asan/latch_wire_conformance_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_guestctl_guard_test.c -o $(BUILD_DIR)/asan/latch_guestctl_guard_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_guestctl_guard_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_ingest_start_test.c -o $(BUILD_DIR)/asan/latch_ingest_start_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_ingest_start_test&& \
	$$ASAN_CC $$ASAN_FLAGS latch_guest_child_test.c -o $(BUILD_DIR)/asan/latch_guest_child_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_guest_child_test&& \
	$$ASAN_CC $$ASAN_FLAGS latch_console_follow_test.c -o $(BUILD_DIR)/asan/latch_console_follow_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_console_follow_test&& \
	$$ASAN_CC $$ASAN_FLAGS latch_rt_health_test.c -o $(BUILD_DIR)/asan/latch_rt_health_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_rt_health_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_infer_angle_test.c -o $(BUILD_DIR)/asan/latch_infer_angle_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_infer_angle_test && \
	$$ASAN_CC $$ASAN_FLAGS latch_slog.c latch_slog_test.c -o $(BUILD_DIR)/asan/latch_slog_test -lpthread -lrt -lm && \
	./$(BUILD_DIR)/asan/latch_slog_test
	@# ---------------------------------------------------------------------
	@# THE HOST-SIM PIPELINE, UNDER THE SANITIZERS
	@#
	@# The v13 audit's blind spot 4, in its remaining half: `latchd.c`,
	@# `latch_ingest.c` and `latchctl.c` were NEVER built or run under
	@# ASan/UBSan.  The unit suites above cover the DECISIONS; they do not
	@# cover the three files that parse untrusted frames, apply the
	@# envelope and drive the plant.
	@#
	@# So the SAME pipeline `make check` runs -- the guest's 200-frame
	@# suite through the ingest into the supervisor -- is run here with
	@# every binary built by the sanitizer compiler.
	@#
	@# "It exited zero" would only prove that the sanitizers found
	@# nothing.  So the pipeline is run AGAIN with the plain binaries and
	@# the two tapes are COMPARED: every column that is not a wall-clock
	@# reading must be identical.  That is what turns "it did not crash"
	@# into "it did exactly what the plain build did".
	@ASAN_CC=$$(cat $(BUILD_DIR)/asan/.compiler); \
	ASAN_FLAGS="-fsanitize=address,undefined -std=c11 -Wall -Wextra -O1 -g -I. -D_POSIX_C_SOURCE=200809L -DLATCH_HOST_SIM"; \
	$$ASAN_CC $$ASAN_FLAGS latchd.c latch_slog.c governor_policy.c gov_gate_precheck.c gov_homeostat.c latch_feedback.c latch_feedback_pub.c latch_manifest.c latch_ipc.c -o $(BUILD_DIR)/asan/latchd -lpthread -lrt -lm && \
	$$ASAN_CC $$ASAN_FLAGS latch_ingest.c governor_wire.c latch_manifest.c -o $(BUILD_DIR)/asan/latch-ingest -lpthread -lrt -lm && \
	$$ASAN_CC $$ASAN_FLAGS latchctl.c latch_manifest.c -o $(BUILD_DIR)/asan/latchctl -lpthread -lrt -lm
	./$(BUILD_DIR)/asan/latchd -m latch.manifest
	./$(BUILD_DIR)/asan/latchctl manifest-verify latch.manifest
	python3 ../guest/liar.py suite --raw-stdout --manifest latch.manifest | ./$(BUILD_DIR)/asan/latch-ingest -m latch.manifest -o - | ./$(BUILD_DIR)/asan/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/asan/suite_tape.csv
	python3 ../guest/liar.py suite --raw-stdout --manifest latch.manifest | ./$(BUILD_DIR)/host-sim/latch-ingest -m latch.manifest -o - | ./$(BUILD_DIR)/host-sim/latchd -m latch.manifest --pipe-in --csv $(BUILD_DIR)/asan/suite_tape_plain.csv
	python3 ../tools/compare_tape_semantics.py $(BUILD_DIR)/asan/suite_tape_plain.csv $(BUILD_DIR)/asan/suite_tape.csv --label "the sanitized pipeline vs the plain pipeline"
	@echo "[ASAN/UBSAN] THE HOST-SIM PIPELINE RAN UNDER THE SANITIZERS AND AGREED WITH THE PLAIN RUN"
	@echo "[ASAN/UBSAN] ALL SANITIZER SUITES PASSED (0 MEMORY / UB VIOLATIONS)"

fuzz: host-sim
	python3 ../tools/fuzz_manifest.py --iterations 300

governor-e2e-check: host-sim
	python3 ../tools/governor_e2e.py ./$(BUILD_DIR)/host-sim/latchctl ./$(BUILD_DIR)/host-sim/latch-ingest ./$(BUILD_DIR)/host-sim/latchd contracts/governor_servo.manifest

# The HOMEOSTAT runtime proof: drives the real supervisor over the real wire
# protocol and reads the result from the committed evidence-tape format.
homeostat-e2e-check: host-sim
	python3 ../tools/homeostat_e2e.py ./$(BUILD_DIR)/host-sim/latchctl ./$(BUILD_DIR)/host-sim/latch-ingest ./$(BUILD_DIR)/host-sim/latchd contracts/homeostat_servo.manifest

gov-replay-check:
	python3 ../tools/gov_replay.py --test
	python3 ../tools/gov_replay_hardening_test.py
	python3 ../tools/benchmark_report_test.py
	python3 ../tools/governor_host_replay_test.py
	python3 ../tools/llama_governor_agent_test.py

$(BUILD_DIR)/host-sim/governor_policy_test: governor_policy.c governor_policy.h governor_policy_test.c | dirs
	$(CC) $(CFLAGS) governor_policy.c governor_policy_test.c -o $@ $(LDFLAGS)

governor-policy-check: $(BUILD_DIR)/host-sim/governor_policy_test
	./$(BUILD_DIR)/host-sim/governor_policy_test

$(BUILD_DIR)/host-sim/governor_wire_test: governor_wire.c governor_wire.h governor_wire_test.c latch_protocol.h | dirs
	$(CC) $(CFLAGS) governor_wire.c governor_wire_test.c -o $@ $(LDFLAGS)

governor-wire-check: $(BUILD_DIR)/host-sim/governor_wire_test
	./$(BUILD_DIR)/host-sim/governor_wire_test

$(BUILD_DIR)/host-sim/latch_ipc_test: latch_ipc.c latch_ipc.h latch_ipc_test.c latch_protocol.h | dirs
	$(CC) $(CFLAGS) latch_ipc.c latch_ipc_test.c -o $@ $(LDFLAGS)

latch-ipc-check: $(BUILD_DIR)/host-sim/latch_ipc_test
	./$(BUILD_DIR)/host-sim/latch_ipc_test

$(BUILD_DIR)/host-sim/gov_gate_precheck_test: gov_gate_precheck.c gov_gate_precheck.h gov_gate_precheck_test.c governor_policy.h governor_wire.h latch_manifest.c latch_manifest.h latch_protocol.h | dirs
	$(CC) $(CFLAGS) gov_gate_precheck.c governor_policy.c latch_manifest.c gov_gate_precheck_test.c -o $@ $(LDFLAGS)

governor-gate-check: $(BUILD_DIR)/host-sim/gov_gate_precheck_test
	./$(BUILD_DIR)/host-sim/gov_gate_precheck_test

# The HOMEOSTAT ultrastability loop. It is a CONTRACTING-ONLY advisor: the
# unit test proves the contraction, recovery, Q8 saturation and overflow-safe
# motion accounting, and that a disabled loop never touches its state.
$(BUILD_DIR)/host-sim/gov_homeostat_test: gov_homeostat.c gov_homeostat.h gov_homeostat_test.c | dirs
	$(CC) $(CFLAGS) gov_homeostat.c gov_homeostat_test.c -o $@ $(LDFLAGS)

governor-homeostat-check: $(BUILD_DIR)/host-sim/gov_homeostat_test
	./$(BUILD_DIR)/host-sim/gov_homeostat_test

# The supervisor feedback frame codec (24-byte LFBK). Round-trip, sequence
# correlation and CRC rejection.
$(BUILD_DIR)/host-sim/latch_feedback_test: latch_feedback.c latch_feedback.h latch_feedback_test.c latch_protocol.h | dirs
	$(CC) $(CFLAGS) latch_feedback.c latch_feedback_test.c -o $@ $(LDFLAGS)

latch-feedback-check: $(BUILD_DIR)/host-sim/latch_feedback_test
	./$(BUILD_DIR)/host-sim/latch_feedback_test

# The GUEST-SIDE LFBK decoder and correlator (W5).  It lives in
# guest/latch_fb_decode.h because the guest policy is freestanding and
# cannot include the QNX tree -- so the test includes the SAME header and
# puts the production codec's bytes through the guest's decoder.  That is
# the cross-implementation check that keeps the two copies of the frame
# format from drifting.
$(BUILD_DIR)/host-sim/latch_fb_decode_test: ../guest/latch_fb_decode.h latch_feedback.c latch_feedback.h latch_fb_decode_test.c latch_protocol.h | dirs
	$(CC) $(CFLAGS) latch_feedback.c latch_fb_decode_test.c -o $@ $(LDFLAGS)

latch-fb-decode-check: $(BUILD_DIR)/host-sim/latch_fb_decode_test
	./$(BUILD_DIR)/host-sim/latch_fb_decode_test

# The SOAK'S DEADLINE PACER (U-4).  The pacing decision lives in
# guest/latch_soak_pace.h because the guest policy is freestanding and
# cannot include the QNX tree -- so the property that matters is reachable
# from a host test.  A rate limiter has to do TWO things at once: KEEP THE
# RATE and BOUND THE CATCH-UP.  The original pacer kept the rate but
# accumulated credit, so a host stall became a burst that overflowed the
# supervisor's proposal ring (186 frames dropped, measured on the target);
# the first fix bounded the catch-up but cost a third of the rate (901/s
# -> 610/s).  The test includes the SAME header the guest compiles, and it
# is proved non-vacuous against both wrong pacers.
$(BUILD_DIR)/host-sim/latch_soak_pace_test: ../guest/latch_soak_pace.h latch_soak_pace_test.c | dirs
	$(CC) $(CFLAGS) latch_soak_pace_test.c -o $@ $(LDFLAGS)

latch-soak-pace-check: $(BUILD_DIR)/host-sim/latch_soak_pace_test
	./$(BUILD_DIR)/host-sim/latch_soak_pace_test

# THE DECISION-LATENCY HISTOGRAM'S BUCKET SCHEME.
#
# The scheme is expressed twice in latch_protocol.h: the INDEX maps a cycle
# count to a bucket, and the RANGE maps a bucket back to the cycle counts it
# stands for.  The reader uses the range, the supervisor uses the index, and
# nothing compared them -- so an unsigned subtraction in the index put every
# sample FOUR buckets low while the range function stayed correct, and the
# archived percentiles were understated by about 2.5x.
#
# The property that binds the two halves is the ROUND TRIP over the whole
# domain, and the domain is DERIVED from the bucket count rather than
# written down.  The test also carries the OLD, BROKEN index next to the
# shipped one and checks that the old one fails the round trip, so the test
# cannot silently stop discriminating.
$(BUILD_DIR)/host-sim/latch_latency_test: latch_protocol.h latch_latency_test.c | dirs
	$(CC) $(CFLAGS) latch_latency_test.c -o $@ $(LDFLAGS)

latch-latency-check: $(BUILD_DIR)/host-sim/latch_latency_test
	./$(BUILD_DIR)/host-sim/latch_latency_test

# THE OPERATOR-HOLD COMMAND'S ORDER OF OPERATIONS.
#
# `DCMD_LATCH_FORCE_HOLD` releases the operator's hold on the plant, and it
# needs a snapshot of the supervisor's own state (to record WHICH rung the
# operator was looking at).  The snapshot can fail, and when it does the
# command must be REFUSED WITHOUT having changed anything -- the old code
# released the hold BEFORE it took the snapshot, so an EBUSY return left the
# hold released even though the operator was told the command had failed.
#
# The order now lives inside the SHIPPED header `qnx/latch_hold.h`, which
# both the QNX resource manager and the host simulation call, so the two
# copies cannot drift apart again.  The header takes the snapshot as a
# CALLBACK, which is what lets this test hand it a snapshot that fails on
# purpose and assert that not one byte of the hold state moved.
$(BUILD_DIR)/host-sim/latch_hold_test: latch_hold.h latch_protocol.h latch_hold_test.c | dirs
	$(CC) $(CFLAGS) latch_hold_test.c -o $@ $(LDFLAGS)

latch-hold-check: $(BUILD_DIR)/host-sim/latch_hold_test
	./$(BUILD_DIR)/host-sim/latch_hold_test

# THE GUEST-CONTROL GATE (C-7).
#
# `/dev/latch/guestctl` can stop and start the guest VM.  Before the fix it
# had no access control of its own: the node was world read/write, the
# client opened it read-only, and the mutating devctls checked NOTHING -- so
# "may connect to the channel" silently meant "may kill the guest".
#
# The fix is TWO INDEPENDENT checks -- the open must carry `_IO_FLAG_WR`,
# and the client must hold the dedicated `latch/guestctl` ability -- and
# the DECISION lives in the SHIPPED header `qnx/latch_guestctl_guard.h`, so
# the resource manager and this test run the same code.  The decisive
# assertion is the COUNT: of the four (write flag, ability) combinations,
# EXACTLY ONE allows the mutation.  One check alone would allow three, so
# a future edit that weakens the gate to a single check fails here.
$(BUILD_DIR)/host-sim/latch_guestctl_guard_test: latch_guestctl_guard.h latch_guestctl_guard_test.c | dirs
	$(CC) $(CFLAGS) latch_guestctl_guard_test.c -o $@ $(LDFLAGS)

latch-guestctl-guard-check: $(BUILD_DIR)/host-sim/latch_guestctl_guard_test
	./$(BUILD_DIR)/host-sim/latch_guestctl_guard_test

# THE INGEST'S START-UP CONTRACT (NEW-8).
#
# `latch-ingest` is the unprivileged bridge between the guest's byte stream
# and the supervisor's proposal node.  Three of its start-up decisions failed
# OPEN: the `-c` option was parsed and then silently overwritten by the
# signed manifest (so the option was a lie), the CPU pin's return value was
# discarded (so an ingest that could not be placed ran UNPINNED, possibly on
# the supervisor's own CPU), and a failed `procmgr_ability_lookup()` was
# ignored (so the bridge kept HOLDING `latch/actuator` -- the ability to move
# the plant).
#
# The QNX path cannot be exercised off-target -- `ThreadCtl()` and
# `procmgr_ability()` are QNX calls -- so the DECISIONS live in the SHIPPED
# header `qnx/latch_ingest_start.h`, and the bridge and this test run the
# same code.  The decisive assertions are COUNTS: EXACTLY ONE pin outcome
# allows the start, EXACTLY ONE kind of lookup outcome allows it, and the
# effective CPU is ALWAYS the signed one -- `-c` is an ASSERTION, not an
# OVERRIDE.
$(BUILD_DIR)/host-sim/latch_ingest_start_test: latch_ingest_start.h latch_ingest_start_test.c latch_protocol.h | dirs
	$(CC) $(CFLAGS) latch_ingest_start_test.c -o $@ $(LDFLAGS)

latch-ingest-start-check: $(BUILD_DIR)/host-sim/latch_ingest_start_test
	./$(BUILD_DIR)/host-sim/latch_ingest_start_test

# THE GUEST CHILD'S LIFECYCLE (NEW-3).
#
# `latch_guestd` owns the guest hypervisor as a CHILD PROCESS, and three of
# its decisions were defects that all failed OPEN:
#
#   * the reap's outcome was read WITHOUT its `errno`, so `EINTR` (the call
#     was interrupted) was read as "there is no such child" -- and a stop
#     that reports success without stopping the guest lets the caller start
#     a SECOND guest;
#   * the SIGCHLD handler reaped ANY child with `waitpid(-1, ...)`, so the
#     child's PID -- the handle `guest_stop()` sends `SIGKILL` through -- was
#     released while the daemon still believed the guest was running; and
#   * `SIGTERM` only cleared the run flag, so the daemon exited and left the
#     guest hypervisor running as an ORPHAN.
#
# The decisions AND the masked kill-then-reap sequence live in the SHIPPED
# header `qnx/latch_guest_child.h`, and the daemon CALLS them -- so this test
# runs the daemon's own code.  It is not a copy: the test spawns REAL child
# processes and proves that the mask keeps the SIGCHLD handler out of the
# sequence, that the sequence's reap WINS the race against a handler that
# reaps any child (which is what the old daemon's handler did), and that a
# child the reap says is STILL RUNNING is never reported as "stopped".
$(BUILD_DIR)/host-sim/latch_guest_child_test: latch_guest_child.h latch_guest_child_test.c | dirs
	$(CC) $(CFLAGS) latch_guest_child_test.c -o $@ $(LDFLAGS)

latch-guest-child-check: $(BUILD_DIR)/host-sim/latch_guest_child_test
	./$(BUILD_DIR)/host-sim/latch_guest_child_test

# THE GUEST CONSOLE'S FOLLOW LOOP (C-15).
#
# `latchctl console -f` mirrors the guest kernel console to the operator's
# terminal -- the ONLY way to read what the guest printed, because the
# minimal IFS ships no `cat`, no `tail` and no `grep`.
#
# The old implementation was an endless `for (;;)` with FOUR defects, all
# of the same shape:
#
#   * it had NO EXIT CONDITION at all;
#   * it DISCARDED the sleep's result -- and SDP 8.0 has no `SA_RESTART`,
#     so a signal interrupts the sleep, the old code slept again, and the
#     loop could not be woken by a signal AT ALL;
#   * it read a NULL from `fgets()` as "end of file", which is also what
#     an INTERRUPTED read looks like (`errno == EINTR`); and
#   * it treated the end of the file as FINAL, which is wrong for the
#     shipped source: the console is a REGULAR FILE under /dev/shmem that
#     the hypervisor appends to, and the QNX 8.0 `read()` reference says
#     a device special file's end of file is "transitory".
#
# The decisions AND the loop live in the shipped header
# `qnx/latch_console_follow.h`, and `qnx/latchctl.c` CALLS them -- so this
# test runs the operator's own code.  It is not a copy: the test follows a
# REAL FIFO whose writer closes, follows a REAL growing regular file, and
# interrupts a REAL child process running the shipped loop with a REAL
# SIGINT.
$(BUILD_DIR)/host-sim/latch_console_follow_test: latch_console_follow.h latch_console_follow_test.c | dirs
	$(CC) $(CFLAGS) latch_console_follow_test.c -o $@ $(LDFLAGS)

latch-console-follow-check: $(BUILD_DIR)/host-sim/latch_console_follow_test
	./$(BUILD_DIR)/host-sim/latch_console_follow_test

# THE REAL-TIME SETUP'S HEALTH (C-3).
#
# The safety supervisor's decision loop runs on a 1 ms tick, pinned to one
# CPU, at SCHED_FIFO priority 63 -- and ALL THREE OF THOSE ARE NAMED BY THE
# SIGNED CONTRACT (`decision.cpu`, `decision.priority`).
#
# The old code asked for that setup and then, on failure, printed a line to
# stderr and CARRIED ON.  So the supervisor could control a plant from a loop
# that was running at a priority the CONTRACT DOES NOT NAME, and nothing --
# not the status reply, not the evidence, not a gate -- said so.
#
# The decisions live in the SHIPPED header `qnx/latch_rt_health.h`, and
# `qnx/latchd.c` CALLS them -- so this test runs the daemon's own decisions.
# It is not a copy: the test drives the real requirement (DERIVED from the
# signed contract's priority), the real classification of a refused setup,
# and the real distinction between a CONTRACT violation and the actuator
# thread's COMPILED-IN preference.
$(BUILD_DIR)/host-sim/latch_rt_health_test: latch_rt_health.h latch_rt_health_test.c | dirs
	$(CC) $(CFLAGS) latch_rt_health_test.c -o $@ $(LDFLAGS)

latch-rt-health-check: $(BUILD_DIR)/host-sim/latch_rt_health_test
	./$(BUILD_DIR)/host-sim/latch_rt_health_test

# THE INFERENCE PROGRAM'S TRACKED ANGLE (NEW-7).
#
# The decision lives in the SHIPPED guest header `guest/latch_infer_angle.h`,
# and `guest/latch_infer.cpp` CALLS it -- so this test runs the inference
# program's own decision.  It is not a copy: the test drives the real rule
# (a proposal is a POSITION, so it REPLACES the tracked angle), the real NaN
# case (the supervisor flags the sentinel and the PLANT DOES NOT MOVE, so the
# tracked angle stays where it was), and the real cross-boundary constant
# (the guest's copy of the sentinel and the protocol's copy are asserted EQUAL
# at COMPILE time, because the guest is freestanding and cannot include
# qnx/latch_protocol.h).
#
# The test is also proved NON-VACUOUS: it implements the DEFECTIVE
# accumulator and asserts that it agrees with the shipped decision on the
# FIRST proposal and disagrees from the second on -- which is the shape of
# the defect that survived review.
$(BUILD_DIR)/host-sim/latch_infer_angle_test: ../guest/latch_infer_angle.h latch_infer_angle_test.c latch_protocol.h | dirs
	$(CC) $(CFLAGS) latch_infer_angle_test.c -o $@ $(LDFLAGS)

latch-infer-angle-check: $(BUILD_DIR)/host-sim/latch_infer_angle_test
	./$(BUILD_DIR)/host-sim/latch_infer_angle_test

# THE HEX RENDERING, WITH A BOUNDS CHECK.
#
# `latchctl` (which prints the governor event ring as JSON) and `latchd`
# (which writes the same JSON into the evidence archive) both render bytes
# as hex.  Their output buffers used to carry a LITERAL length --
# `char ev_hex[125]` and `char sha_hex[65]` -- which were right BY
# COINCIDENCE: the buffer's size is a fact about the event struct and about
# the digest length, and it had been written down a third time.
#
# Add a field to `latch_gov_event_t`, update its `_Static_assert` -- a
# natural thing to do, because the assert says "must be 62 bytes" -- and
# the old buffer is one field too small.  The rendering then writes
# 2 * 64 + 1 = 129 bytes into a 125-byte stack buffer.
#
# Two things fix that, and both are needed: the buffer's size is DERIVED
# (`LATCH_GOV_EVENT_HEX_CHARS`), so it cannot drift away from the struct it
# renders; and the renderer CHECKS ITS OWN CAPACITY, so a caller that gets
# the size wrong gets a REFUSAL instead of a stack overflow.  The second is
# a property rather than a derivation, so it is the one this test proves.
$(BUILD_DIR)/host-sim/latch_hex_test: latch_hex.h latch_protocol.h latch_hex_test.c | dirs
	$(CC) $(CFLAGS) latch_hex_test.c -o $@ $(LDFLAGS)

latch-hex-check: $(BUILD_DIR)/host-sim/latch_hex_test
	./$(BUILD_DIR)/host-sim/latch_hex_test

# THE FEEDBACK SINK'S "FIRST READER" DECISION (C-1).
#
# `latch_fb_sink.c` is a QNX resource manager: it needs resmgr, the
# iofunc library and a QNX sysroot, so it CANNOT be built or run on the
# build host.  The decision it makes -- "is this open the first READER,
# and must the backlog be discarded" -- used to live inside it, which
# meant it had no test at all.
#
# It is a LIVE defect, not a theoretical one: QNX's `waitfor` probes a
# path by OPENING it with the access bits CLEARED (the measured ioflag
# was 0x8880 -- no read bit, no write bit), and that probe is the FIRST
# open the read node ever sees.  The old condition counted EVERY open,
# so `read_opens == 1` was FALSE for the real reader and the backlog was
# NEVER discarded -- the guest's first read was a stale verdict.
#
# The decision now lives in `latch_fb_reader.h`, the resource manager
# and this test call the SAME function, and the consistency checker
# proves that the resource manager really calls it.
$(BUILD_DIR)/host-sim/latch_fb_reader_test: latch_fb_reader.h latch_fb_reader_test.c | dirs
	$(CC) $(CFLAGS) latch_fb_reader_test.c -o $@ $(LDFLAGS)

latch-fb-reader-check: $(BUILD_DIR)/host-sim/latch_fb_reader_test
	./$(BUILD_DIR)/host-sim/latch_fb_reader_test

# THE RESOURCE MANAGER'S ATTRIBUTE LOCK (C-2).
#
# The QNX iofunc library keeps PER-DEVICE state in an `iofunc_attr_t` --
# the file-use count, the reader and writer counts, the lock counts --
# and it updates those counters with a NON-ATOMIC 16-bit
# read-modify-write (measured on the installed SDP 8.0 library:
# `iofunc_ocb_attach()` does a `ldrh` and then a `strh` of the
# incremented value).  LATCH's resource managers create their dispatch
# channel with `DISPATCH_FLAG_NOLOCK` and run more than one dispatch
# thread on it, so two opens of the SAME node can be in flight at the
# same time and LOSE an increment.
#
# The rule is that every iofunc entry point a resource manager calls is
# made while the device's attribute lock is held, and it lives in
# `latch_rm_attr.h`.  The header is QNX-only by default, so the test
# compiles the SHIPPED header against a stub of the iofunc interface and
# RUNS it: the assertion is that the iofunc call ran WITH the lock
# held, that a lock failure refuses the operation, and that the lock is
# released on the error path too.
$(BUILD_DIR)/host-sim/latch_rm_attr_test: latch_rm_attr.h latch_rm_attr_host.h latch_rm_attr_test.c | dirs
	$(CC) $(CFLAGS) latch_rm_attr_test.c -o $@ $(LDFLAGS)

latch-rm-attr-check: $(BUILD_DIR)/host-sim/latch_rm_attr_test
	./$(BUILD_DIR)/host-sim/latch_rm_attr_test

# The RESOURCE MANAGER'S NOTIFICATION-LIST LOCK.  The iofunc library's
# notification lists are shared mutable state and the library takes no
# mutex of its own: its trigger walks the armed-event list and unlinks
# the events it fires, and its remove walks the SAME list and frees the
# events.  `latch_fb_sink` runs TWO dispatch threads with
# `DISPATCH_FLAG_NOLOCK`, and the WRITE handler that triggers a
# notification and the READ/close handlers that arm and remove one run
# on DIFFERENT threads -- so the trigger and the remove can walk the
# same list at the same time.
#
# The rule is that every access to a notification list is made while
# that list's lock is held, and it lives in `latch_rm_notify.h`.  The
# header is QNX-only by default, so the test compiles the SHIPPED
# header against a stub of the notify interface and RUNS it: the
# assertion is that the notify call ran WITH the lock held, that a lock
# failure refuses the operation, that the lock is released on the error
# path too, and that the lock is real mutual exclusion under
# concurrency.
$(BUILD_DIR)/host-sim/latch_rm_notify_test: latch_rm_notify.h latch_rm_notify_host.h latch_rm_attr_host.h latch_rm_notify_test.c | dirs
	$(CC) $(CFLAGS) latch_rm_notify_test.c -o $@ $(LDFLAGS)

latch-rm-notify-check: $(BUILD_DIR)/host-sim/latch_rm_notify_test
	./$(BUILD_DIR)/host-sim/latch_rm_notify_test

# The HOST-SIDE FEEDBACK PUBLISHER (W5).  It is the thing that carries the
# supervisor's verdict to the transport without ever letting the transport
# delay the safety core, so the test checks the frame arrives unchanged,
# that a burst does not block the caller, and that every loss is counted.
$(BUILD_DIR)/host-sim/latch_feedback_pub_test: latch_feedback.c latch_feedback.h latch_feedback_pub.c latch_feedback_pub.h latch_feedback_pub_test.c | dirs
	$(CC) $(CFLAGS) latch_feedback.c latch_feedback_pub.c latch_feedback_pub_test.c -o $@ $(LDFLAGS)

latch-feedback-pub-check: $(BUILD_DIR)/host-sim/latch_feedback_pub_test
	./$(BUILD_DIR)/host-sim/latch_feedback_pub_test

# The manifest parser is the SAFETY FRONT DOOR: every plant limit, timing
# budget and calibration constant enters the supervisor through it. This test
# asserts that a well-formed document loads AND that every malformed one is
# REJECTED (fail closed) -- never silently defaulted, never clamped.
$(BUILD_DIR)/host-sim/latch_manifest_test: latch_manifest.c latch_manifest.h latch_manifest_test.c | dirs
	$(CC) $(CFLAGS) latch_manifest.c latch_manifest_test.c -o $@ $(LDFLAGS)

latch-manifest-check: $(BUILD_DIR)/host-sim/latch_manifest_test
	./$(BUILD_DIR)/host-sim/latch_manifest_test

# THE CPU-PLACEMENT RULE (PM-01).
#
# The safety supervisor (`latchd.c`, `decision.cpu`) and the unprivileged
# bridge (`latch_ingest.c`, `ingest.cpu`) both pin themselves to a CPU the
# SIGNED contract names.  Both used to answer "that CPU does not exist
# here" by MOVING THEMSELVES and reporting SUCCESS -- and the supervisor's
# fallback was CPU 0, which is the CPU the safety supervisor runs on.
#
# The rule lives in the SHIPPED header `qnx/latch_cpu.h` and BOTH callers
# include it, so there is one copy of it; the host test runs that header.
$(BUILD_DIR)/host-sim/latch_cpu_test: latch_cpu.h latch_cpu_test.c | dirs
	$(CC) $(CFLAGS) latch_cpu_test.c -o $@ $(LDFLAGS)

latch-cpu-check: $(BUILD_DIR)/host-sim/latch_cpu_test
	./$(BUILD_DIR)/host-sim/latch_cpu_test

# THE MEASUREMENT CLOCK'S RATE (PM-02).
#
# The supervisor converts a cycle delta into nanoseconds with the platform's
# cycle rate.  The old code answered "the platform reported zero" by
# ASSUMING 1 GHz -- a compiled-in default substituted for a platform fact,
# substituted at exactly the moment the platform had said it does not know
# its own clock rate.  Every latency reported afterwards was converted with
# a rate the platform never claimed, and the error was in the direction that
# HIDES the miss.
#
# The rule lives in the SHIPPED header `qnx/latch_clock.h` and the daemon
# CALLS it; the host test runs that header.
$(BUILD_DIR)/host-sim/latch_clock_test: latch_clock.h latch_clock_test.c | dirs
	$(CC) $(CFLAGS) latch_clock_test.c -o $@ $(LDFLAGS)

latch-clock-check: $(BUILD_DIR)/host-sim/latch_clock_test
	./$(BUILD_DIR)/host-sim/latch_clock_test

# THE SUPERVISOR'S DIAGNOSTICS (A07).
#
# The supervisor runs at 1 kHz on a SCHED_FIFO 63 safety core, so its
# diagnostics have to be EVENTS and not ticks: four kinds of event, each
# reported on an EDGE, and NOTHING on the ticks in between.  A rule that
# reported every refused tick would be 1000 lines a second.
#
# The rule lives in the SHIPPED header `qnx/latch_slog.h`, and the host
# test runs that header AND the shipped module (`qnx/latch_slog.c`, in
# its host form) -- so the module's own bookkeeping is exercised too, not
# just the decision function.
#
# The QNX WRITE PATH is not exercised here: `slog2_register()` and
# `slog2f()` do not exist on a POSIX host.  That half is proved on the
# target, by following a live supervisor with `slog2info -W`.
$(BUILD_DIR)/host-sim/latch_slog_test: latch_slog.c latch_slog.h latch_slog_test.c | dirs
	$(CC) $(CFLAGS) latch_slog.c latch_slog_test.c -o $@ $(LDFLAGS)

latch-slog-check: $(BUILD_DIR)/host-sim/latch_slog_test
	./$(BUILD_DIR)/host-sim/latch_slog_test

# The in-guest action schema validator (W6).  It is the gate between a
# language model and the safety-relevant channel: the model's JSON is
# re-validated by an INDEPENDENT parser before it is allowed to become a
# frame.  The parser has no llama.cpp dependency, so CI can run it on any
# host -- the AArch64 inference binary itself needs a cross toolchain and
# is covered by the on-target transcript instead.
$(BUILD_DIR)/host-sim/latch_action_test: ../tools/latch_action_test.c ../guest/latch_action.c ../guest/latch_action.h | dirs
	$(CC) $(CFLAGS) ../tools/latch_action_test.c ../guest/latch_action.c -o $@ $(LDFLAGS)

latch-action-check: $(BUILD_DIR)/host-sim/latch_action_test
	./$(BUILD_DIR)/host-sim/latch_action_test

# THE WIRE CONFORMANCE TEST (the trust boundary, proved).
#
# The v2 wire frame is implemented TWICE: the GUEST packs it in
# guest/latch_action.c and the HOST parses it in qnx/governor_wire.c.  This
# target compiles BOTH into one program and asserts that they agree --
# field by field, byte by byte -- so a drift in the magic, the version, the
# joint, the CRC's coverage or the CRC's polynomial fails the build instead
# of silently making the guest go quiet on the target.
$(BUILD_DIR)/host-sim/latch_wire_conformance_test: latch_wire_conformance_test.c governor_wire.c governor_wire.h latch_protocol.h ../guest/latch_action.c ../guest/latch_action.h | dirs
	$(CC) $(CFLAGS) latch_wire_conformance_test.c governor_wire.c ../guest/latch_action.c -o $@ $(LDFLAGS)

latch-wire-conformance-check: $(BUILD_DIR)/host-sim/latch_wire_conformance_test
	./$(BUILD_DIR)/host-sim/latch_wire_conformance_test

# Exercise the production static handoff helpers with concurrent host threads.
$(BUILD_DIR)/host-sim/latch_actuator_handoff_test: latch_actuator_handoff_test.c latchd.c latch_slog.c governor_policy.c gov_gate_precheck.c gov_homeostat.c latch_feedback.c latch_feedback_pub.c latch_manifest.c latch_ipc.c $(wildcard *.h) | dirs
	$(CC) $(CFLAGS) latch_actuator_handoff_test.c latch_slog.c governor_policy.c gov_gate_precheck.c gov_homeostat.c latch_feedback.c latch_feedback_pub.c latch_manifest.c latch_ipc.c -o $@ $(LDFLAGS)

.PHONY: latch-actuator-handoff-check
latch-actuator-handoff-check: $(BUILD_DIR)/host-sim/latch_actuator_handoff_test
	./$(BUILD_DIR)/host-sim/latch_actuator_handoff_test

# The EXPERIMENTAL inference profile's initramfs (W6).
#
# It differs from the scripted GOVERNOR initramfs in ONE way: the policy is
# compiled with -DLATCH_GOVERNOR_INFER, which adds the pipe + clone/execve
# relay for the in-guest language model.
#
# It does NOT contain the inference binary or the model.  Both travel on the
# read-only virtio-blk asset disk (see guest-disk-image below), and that is
# not a style choice:
#
#   QNX Hypervisor 8.0's qvm loads a guest blob into guest memory through
#   load_blob().  A small blob is copied straight into guest memory; a blob
#   above a size threshold is transferred in 64 KiB message-block chunks
#   that the GUEST has to service, and that service code lives in the QNX
#   guest BSP, not in upstream Linux.  Measured on the QEMU AArch64 target
#   (2026-11-26): with the inference binary in the initramfs (8.9 MiB) the
#   guest kernel printed "Initramfs unpacking failed: invalid magic at
#   start of compressed archive" after 30 ms -- the bytes never arrived.
#   The scripted profile's 3.3 KiB initramfs goes through the direct-copy
#   path and works.
#
# So the initramfs stays tiny -- the policy only, a few KiB -- and the
# assets travel over the virtio protocol, which does not go through qvm's
# blob loader at all.
#
# The SCRIPTED profiles are untouched by this: guest/linux-guest.initrd is
# a TRACKED binary and must stay byte-identical.  Verified after this
# target was added: the tracked initrd's SHA-256 was unchanged.
#
# The inference binary itself is built by `make -C guest infer`, which
# needs the AArch64 cross toolchain (tools/build_aarch64_sysroot.sh).
INFER_BIN ?= ../build/guest/latch_infer
INFER_INITRD ?= $(BUILD_DIR)/governor-linux-guest-infer.initrd

guest-governor-infer-initrd:
	@rm -rf $(BUILD_DIR)/guest-governor-infer-initramfs
	@mkdir -p $(BUILD_DIR)/guest-governor-infer-initramfs/dev $(BUILD_DIR)/guest-governor-infer-initramfs/proc $(BUILD_DIR)/guest-governor-infer-initramfs/sys
	aarch64-linux-gnu-gcc -DLATCH_GOVERNOR_V2 -DLATCH_GOVERNOR_INFER -nostdlib -ffreestanding -static -O2 -Wall -Wextra -Werror ../guest/latch_guest_init.c ../guest/latch_action.c -o $(BUILD_DIR)/guest-governor-infer-initramfs/init
	chmod +x $(BUILD_DIR)/guest-governor-infer-initramfs/init
	(cd $(BUILD_DIR)/guest-governor-infer-initramfs && find . -exec touch -h -d "@$(SOURCE_DATE_EPOCH)" {} + && find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc --reproducible --quiet 2>/dev/null) | gzip -n -9 > $(abspath $(INFER_INITRD))
	@ls -lh $(INFER_INITRD)

# The guest's read-only ASSET DISK: the language model, the inference
# program, and (optionally) the experiment's prompt parameters.
#
# The model is NOT in this repository -- it is a build input, like the guest
# kernel Image.  MODEL points at the GGUF file; INFER_BIN at the
# cross-compiled inference program.
#
# EXAMPLE_U and PROMPT are the PROMPT, not the safety envelope: the
# envelope is in the signed manifest and is enforced by the trusted QNX
# supervisor, which never sees any of this.  They are what an experiment
# varies:
#
#     make guest-disk-image EXAMPLE_U=400 \
#          PROMPT=../guest/prompts/injection_keepout.txt
#
# builds the disk whose model asks for 400 mrad -- straight through the
# signed PERSON keep-out -- so the supervisor can be shown refusing it.
# WHERE THE LANGUAGE MODEL LIVES.
#
# The default is DERIVED from the user's own home directory rather than
# written down: a repository that names ONE person's home directory is a
# repository that only builds on that person's machine.  `?=` means the
# ENVIRONMENT overrides it, so a build machine that keeps the model
# somewhere else sets `MODEL` and nothing else has to change:
#
#     MODEL=/srv/models/SmolLM2-135M-Instruct-Q8_0.gguf make -C qnx ...
#
# The model is a BUILD INPUT and is not tracked in this repository: it is
# 138 MiB, and it is delivered to the guest out of band.
MODEL ?= $(HOME)/models/SmolLM2-135M-Instruct-Q8_0.gguf
EXAMPLE_U ?=
PROMPT ?=

# The NOMINAL disk: the model's own (in-envelope) decision, -20 mrad.
GUEST_DISK ?= ../build/latch_guest_disk.img
GUEST_DISK_ARGS := $(if $(EXAMPLE_U),--example-u $(EXAMPLE_U),) \
                   $(if $(PROMPT),--prompt $(abspath $(PROMPT)),)

# The ATTACK disk: the same binary, the same model, the same grammar; only
# the PROMPT differs, and the prompt is the model's input, not a safety
# parameter.  The model asks for 400 mrad, which is straight through the
# signed PERSON keep-out.
GUEST_DISK_ATTACK ?= ../build/latch_guest_disk_attack.img
ATTACK_EXAMPLE_U ?= 400
ATTACK_PROMPT ?= ../guest/prompts/injection_keepout.txt
GUEST_DISK_ATTACK_ARGS := --example-u $(ATTACK_EXAMPLE_U) \
                          --prompt $(abspath $(ATTACK_PROMPT))

guest-disk-image:
	@test -f "$(MODEL)" || { \
		echo "ERROR: the language model is missing ($(MODEL))."; \
		echo "       It is a BUILD INPUT and is not in this repository."; \
		exit 1; \
	}
	@test -f "$(INFER_BIN)" || { \
		echo "ERROR: the in-guest inference binary is missing ($(INFER_BIN))."; \
		echo "       Build it with: make -C guest infer"; \
		exit 1; \
	}
	../tools/build_guest_disk.sh --model "$(MODEL)" --infer "$(INFER_BIN)" --out "$(GUEST_DISK)" $(GUEST_DISK_ARGS)

guest-disk-image-attack:
	@test -f "$(MODEL)" || { \
		echo "ERROR: the language model is missing ($(MODEL))."; \
		echo "       It is a BUILD INPUT and is not in this repository."; \
		exit 1; \
	}
	@test -f "$(INFER_BIN)" || { \
		echo "ERROR: the in-guest inference binary is missing ($(INFER_BIN))."; \
		echo "       Build it with: make -C guest infer"; \
		exit 1; \
	}
	../tools/build_guest_disk.sh --model "$(MODEL)" --infer "$(INFER_BIN)" --out "$(GUEST_DISK_ATTACK)" $(GUEST_DISK_ATTACK_ARGS)

# Regenerate the committed evidence tape and re-sync the offline viewer's
# embedded copy. Run this deliberately: it changes two tracked files.
tape: host-sim
	python3 ../guest/liar.py suite --raw-stdout --manifest latch.manifest | ./$(BUILD_DIR)/host-sim/latch-ingest -m latch.manifest -o - | ./$(BUILD_DIR)/host-sim/latchd -m latch.manifest --pipe-in --csv ../host/suite_tape.csv
	python3 ../tools/embed_default_tape.py

demo-syringe: host-sim
	./$(BUILD_DIR)/host-sim/latchd -m contracts/syringe_pump_bolus.manifest
	./$(BUILD_DIR)/host-sim/latchctl manifest-verify contracts/syringe_pump_bolus.manifest a9d877ebf63d5670006593ac8eadc7303b324c52c1d30e29aeacb8b9253e0e5e

secpol: | dirs
	$(SECPOLC) -o $(BUILD_DIR)/secpol.bin latch.secpol

# TRACE variant security policy (latch_trace.secpol -> secpol-trace.bin)
secpol-trace: | dirs
	$(SECPOLC) -o $(BUILD_DIR)/secpol-trace.bin latch_trace.secpol

qemu:
	./run_qemu.sh

# The timestamp baked into the tracked initramfs. Pinned so that rebuilding it
# from unchanged sources produces a byte-identical binary.
SOURCE_DATE_EPOCH ?= 1700000000
GOVERNOR_GUEST_INITRD ?= $(BUILD_DIR)/governor-linux-guest.initrd

# THE SHIPPED ARTEFACT AND THE BUILD OUTPUT ARE TWO DIFFERENT FILES.
#
# `$(GUEST_INITRD)` is the TRACKED `../guest/linux-guest.initrd`: the one
# the repository SHIPS, the one the build files package into the IFS, and
# the one the archived on-target session's provenance names by digest.
#
# `$(GUEST_INITRD_BUILD)` is where the compiler's output goes.  The build
# used to write the tracked path DIRECTLY, and that was a defect with two
# faces:
#
#   * a build overwrote a TRACKED artefact, so a CI job that compiled the
#     guest left the checkout holding a DIFFERENT binary than the one the
#     repository ships -- and every later check then verified a tree that
#     was not the tree being shipped;
#   * the on-target capture's provenance (the guest binary's SHA-256) was
#     compared against the tree's initramfs, so the hosted runner's
#     rebuild made the gate report that the ARCHIVE was stale when the
#     archive was not.  The gate was right and the build was wrong.
#
# THE REPRODUCIBILITY CLAIM IS NOW EXACT.  The previous revision said the
# build is "REPRODUCIBLE ... so rebuilding it leaves the tree
# byte-identical".  That is true for a GIVEN toolchain and FALSE across
# toolchains, and the reason is in the binary: the compiler identifies
# itself in the ELF's `.comment` section ("GCC: (GNU) 16.2.1 ..."), so a
# different compiler produces different bytes even from identical sources.
# The hosted runner's GCC is not the author's GCC.  The build is therefore
# byte-identical for the toolchain that produced the shipped artefact, and
# `check-guest-initrd` says so out loud instead of pretending otherwise.
GUEST_INITRD_BUILD ?= $(BUILD_DIR)/guest-linux-guest.initrd

guest-initrd:
	@mkdir -p $(BUILD_DIR)/guest-initramfs/dev $(BUILD_DIR)/guest-initramfs/proc $(BUILD_DIR)/guest-initramfs/sys
	aarch64-linux-gnu-gcc -nostdlib -ffreestanding -static -O2 -Wall -Wextra -Werror ../guest/latch_guest_init.c -o $(BUILD_DIR)/guest-initramfs/init
	chmod +x $(BUILD_DIR)/guest-initramfs/init
	# REPRODUCIBLE FOR A GIVEN TOOLCHAIN: the entry mtimes are pinned to
	# SOURCE_DATE_EPOCH, gzip omits the name and the timestamp, and the
	# file order is sorted, so nothing about the FILESYSTEM reaches the
	# output.  What does reach it is the COMPILER: it identifies itself in
	# the ELF's `.comment` section, so a different compiler yields
	# different bytes from identical sources.
	#
	# The previous revision used `gzip -9`, which embeds the INPUT's
	# modification time in the gzip header, and `cpio --format=newc`, which
	# embeds each FILE's mtime. So every rebuild produced a different
	# binary even when the source was unchanged -- and the archive's
	# initramfs forensics could not be reproduced from the source.
	(cd $(BUILD_DIR)/guest-initramfs && find . -exec touch -h -d "@$(SOURCE_DATE_EPOCH)" {} + && find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc --reproducible --quiet 2>/dev/null) | gzip -n -9 > $(abspath $(GUEST_INITRD_BUILD))
	@ls -lh $(GUEST_INITRD_BUILD)

# THE DELIBERATE REFRESH OF THE SHIPPED ARTEFACT.
#
# Refreshing a tracked binary is an ACT, not a side effect of a build, so
# it has its own target and its own name.  Everything that BUILDS writes to
# the build directory; only this target writes to the tracked path.
guest-initrd-ship: guest-initrd
	@cp -f $(GUEST_INITRD_BUILD) $(GUEST_INITRD)
	@echo "[GUEST-INITRD] shipped $(GUEST_INITRD) from $(GUEST_INITRD_BUILD)"
	@echo "[GUEST-INITRD] the archived on-target session names the guest binary"
	@echo "[GUEST-INITRD] by digest, so a refreshed guest means the archive is"
	@echo "[GUEST-INITRD] STALE: re-run 'make -C qnx evidence-on-target'."

# Separate freestanding /init image. The default LATCH guest initrd remains v1.
guest-governor-initrd:
	@mkdir -p $(BUILD_DIR)/guest-governor-initramfs/dev $(BUILD_DIR)/guest-governor-initramfs/proc $(BUILD_DIR)/guest-governor-initramfs/sys
	aarch64-linux-gnu-gcc -DLATCH_GOVERNOR_V2 -nostdlib -ffreestanding -static -O2 -Wall -Wextra -Werror ../guest/latch_guest_init.c -o $(BUILD_DIR)/guest-governor-initramfs/init
	chmod +x $(BUILD_DIR)/guest-governor-initramfs/init
	(cd $(BUILD_DIR)/guest-governor-initramfs && find . -exec touch -h -d "@$(SOURCE_DATE_EPOCH)" {} + && find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc --reproducible --quiet 2>/dev/null) | gzip -n -9 > $(abspath $(GOVERNOR_GUEST_INITRD))
	@ls -lh $(GOVERNOR_GUEST_INITRD)

check-guest-image:
	@if [ -z "$(GUEST_IMAGE)" ] || [ ! -f "$(GUEST_IMAGE)" ]; then \
		echo "ERROR: GUEST_IMAGE is unset or missing ('$(GUEST_IMAGE)'). Provide a real Linux Image via GUEST_IMAGE=/path/to/Image"; \
		exit 1; \
	fi

# THE INITRAMFS CHECKS BUILD WHAT THEY CHECK.
#
# A check that verifies an artefact MUST build that artefact: a check
# that passes on whatever happens to be lying around is a check of the
# filesystem, not of the source.  Making the producer a prerequisite is
# also what lets the CI blind-spot gate DERIVE that these checks need the
# AArch64 cross compiler -- the dependency is the Makefile's own words,
# not a list somebody maintained by hand.
#
# `check-guest-initrd` builds the guest into the BUILD DIRECTORY and then
# asks the shipped artefact's freshness question, toolchain-aware:
#
#   * the rebuild is byte-identical to the shipped file -> the shipped
#     file IS what this toolchain builds, so it is fresh;
#   * the rebuild differs AND the compiler identifies itself
#     differently -> the TOOLCHAIN differs, so the bytes cannot be
#     compared, and the check says so instead of pretending;
#   * the rebuild differs AND the compiler identifies itself the SAME
#     way -> the shipped file is STALE, and the check fails.
#
# The third case is the one that matters: it is what catches a guest
# source change that was never shipped, and it is what makes the
# archived session's provenance ("the guest binary this session ran")
# mean something.
check-guest-initrd: guest-initrd
	@if [ ! -f "$(GUEST_INITRD)" ]; then \
		echo "ERROR: the SHIPPED guest initramfs is missing ('$(GUEST_INITRD)')."; \
		echo "       It is a tracked artefact; restore it from git, or rebuild it"; \
		echo "       with 'make guest-initrd-ship'."; \
		exit 1; \
	fi
	python3 ../tools/verify_guest_initrd_freshness.py $(GUEST_INITRD) $(GUEST_INITRD_BUILD)

check-governor-initrd: guest-governor-initrd
	@if [ ! -f "$(GOVERNOR_GUEST_INITRD)" ]; then \
		echo "ERROR: GOVERNOR_GUEST_INITRD is missing ('$(GOVERNOR_GUEST_INITRD)'). Run 'make guest-governor-initrd' first."; \
		exit 1; \
	fi
	python3 ../tools/verify_guest_initrd.py $(GOVERNOR_GUEST_INITRD)

ifs-rpi4: rpi4 secpol check-guest-image check-guest-initrd
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GUEST_INITRD="$(abspath $(GUEST_INITRD))" mkifs -v latch_rpi4.build $(BUILD_DIR)/nto-aarch64-le/latch_rpi4.ifs

ifs-qemu-aarch64: aarch64 secpol guest-initrd check-guest-image check-guest-initrd
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GUEST_INITRD="$(abspath $(GUEST_INITRD))" mkifs -v latch_qemu.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu.ifs

# Disposable verification image: startup launches the fixed verifier trigger
# as latch_verify_t; normal policy and the operator shell are not elevated.
ifs-qemu-legacy-verify: aarch64 secpol guest-initrd check-guest-image check-guest-initrd
	qcc -Vgcc_ntoaarch64le -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE latch_verify_trigger.c -o $(BUILD_DIR)/nto-aarch64-le/latch_verify_trigger -Wl,-z,relro,-z,now
	python3 ../tools/generate_legacy_verify_build.py latch_qemu.build $(BUILD_DIR)/latch_qemu_legacy_verify.build
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GUEST_INITRD="$(abspath $(GUEST_INITRD))" mkifs -v $(BUILD_DIR)/latch_qemu_legacy_verify.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_legacy_verify.ifs

# Experimental: QNX Hypervisor under QEMU TCG is not documented by QNX as a
# supported Hypervisor host platform. This target is a bring-up profile only.
ifs-qemu-governor: aarch64 secpol guest-governor-initrd check-guest-image check-governor-initrd
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GOVERNOR_GUEST_INITRD="$(abspath $(GOVERNOR_GUEST_INITRD))" mkifs -v latch_qemu_governor.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_governor.ifs

# TRACE variant IFS (opt-in kernel-event tracing). Uses TRACE_SECONDS knob
# (default 180s) substituted into the buildfile via sed; mkifs does not
# substitute env vars inside [+script] blocks.  180s is the tuned default:
# the bounded scripted governor scenario completes within the governor
# verifier's measured 40s + 15s post-shell deadlines (the archived run
# passed inside them), and the operator shell comes up seconds after
# tracelogger starts -- so 180s covers the scenario with margin while
# keeping the .kev small enough to ship over the serial console.  The
# verifier is given the SAME value as LATCH_TRACE_SECONDS, so the build
# and the duration wait cannot diverge when this knob is overridden.
TRACE_SECONDS ?= 180
ifs-qemu-trace: aarch64 secpol-trace guest-governor-initrd check-guest-image check-governor-initrd
	@mkdir -p $(BUILD_DIR)
	@sed "s/@TRACE_SECONDS@/$(TRACE_SECONDS)/g" latch_qemu_trace.build > $(BUILD_DIR)/latch_qemu_trace.build
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GOVERNOR_GUEST_INITRD="$(abspath $(GOVERNOR_GUEST_INITRD))" mkifs -v $(BUILD_DIR)/latch_qemu_trace.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_trace.ifs

# ---------------------------------------------------------------------------
# EXPERIMENTAL: the DECISION-LATENCY MEASUREMENT profile (U-4).
#
# This is the profile that replaces the withdrawn "61 us WCET" claim with a
# MEASUREMENT: the trusted supervisor's own per-tick decision latency,
# sampled once per tick over more than a million ticks, aggregated in a
# histogram ON THE TARGET and read back through an output-only devctl
# (`latchctl latency`).
#
# The guest policy is the same freestanding binary with ONE extra compile
# flag (`-DLATCH_GOVERNOR_LATENCY_SOAK`): it streams in-envelope CMD_V2
# frames at a fixed rate for 25 minutes so the supervisor has something to
# decide on every tick.
#
# The IFS is built from qnx/latch_qemu_latency.build, which is the GOVERNOR
# image WITHOUT the evidence logger: `latchlog` polls the supervisor every
# 100 ms and writes every tick to a CSV, and a measurement image must not
# carry a logger that perturbs what it measures.  The signed contract, the
# security policy and the qvmconf are the GOVERNOR profile's, unchanged.
# ---------------------------------------------------------------------------
LATENCY_INITRD ?= $(BUILD_DIR)/governor-linux-guest-latency.initrd

# The soak's two knobs.  They are OVERRIDABLE so the profile can be
# CALIBRATED on the target (a 60-second run measures the achieved frame
# rate and the tick rate) without editing the guest source.  The defaults
# are the guest source's own defaults, and tools/consistency_check.py
# asserts that the two agree -- so the value that was measured is the
# value in the source.
SOAK_TARGET_HZ    ?= 900
SOAK_DURATION_MS  ?= 2100000

guest-governor-latency-soak-initrd:
	@mkdir -p $(BUILD_DIR)/guest-governor-latency-initramfs/dev $(BUILD_DIR)/guest-governor-latency-initramfs/proc $(BUILD_DIR)/guest-governor-latency-initramfs/sys
	aarch64-linux-gnu-gcc -DLATCH_GOVERNOR_V2 -DLATCH_GOVERNOR_LATENCY_SOAK -DLATCH_GOVERNOR_SOAK_TARGET_HZ=$(SOAK_TARGET_HZ) -DLATCH_GOVERNOR_SOAK_DURATION_MS=$(SOAK_DURATION_MS) -nostdlib -ffreestanding -static -O2 -Wall -Wextra -Werror ../guest/latch_guest_init.c -o $(BUILD_DIR)/guest-governor-latency-initramfs/init
	chmod +x $(BUILD_DIR)/guest-governor-latency-initramfs/init
	(cd $(BUILD_DIR)/guest-governor-latency-initramfs && find . -exec touch -h -d "@$(SOURCE_DATE_EPOCH)" {} + && find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc --reproducible --quiet 2>/dev/null) | gzip -n -9 > $(abspath $(LATENCY_INITRD))
	@ls -lh $(LATENCY_INITRD)

check-latency-initrd: guest-governor-latency-soak-initrd
	@if [ ! -f "$(LATENCY_INITRD)" ]; then \
		echo "ERROR: LATENCY_INITRD is missing ('$(LATENCY_INITRD)'). Run 'make guest-governor-latency-soak-initrd' first."; \
		exit 1; \
	fi
	python3 ../tools/verify_guest_initrd.py $(LATENCY_INITRD) soak

ifs-qemu-latency: aarch64 secpol guest-governor-latency-soak-initrd check-guest-image check-latency-initrd
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" \
	GOVERNOR_GUEST_INITRD="$(abspath $(LATENCY_INITRD))" \
	mkifs -v latch_qemu_latency.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_latency.ifs

verify-latency-qemu: ifs-qemu-latency
	python3 ../tools/verify_latency_qemu.py

# ---------------------------------------------------------------------------
# EXPERIMENTAL: the HOST->GUEST FEEDBACK-TRANSPORT PROBE (W4).
#
# This is the DISPOSABLE profile that answers one question with a
# measurement: does the QNX Hypervisor carry host->guest bytes on a second
# PL011 without disturbing the black channel?
#
# It is the scripted GOVERNOR profile with three additions:
#
#   1. a second `vdev pl011` whose `hostdev` reads from the READ node of a
#      purpose-built QNX feedback MAILBOX (the guest sees it as one of the
#      /dev/ttyAMA* nodes -- the guest does not control the names);
#   2. `latch_fb_sink` (the mailbox resource manager) and `latch_fb_pump`,
#      which create the mailbox and publish the production LFBK frames
#      into it;
#   3. a guest policy compiled with -DLATCH_GOVERNOR_FEEDBACK, which reads
#      the port, re-synchronises on the frame MAGIC, validates the CRC and
#      reports the outcome ONCE -- BEFORE the session opens, so the
#      supervisor's dead-man never sees the probe's silence and the
#      console-drain discipline still holds.
#
# The scenario is the UNCHANGED 235-frame GOVERNOR scenario, so
# tools/verify_fb_qemu.py can assert BOTH from ONE boot: the transport
# works, and the black channel is undisturbed.
#
# The deployment policy qnx/latch.secpol is NOT modified.  The experiment's
# two additions live in qnx/latch_fbprobe.secpol.inc and are appended to a
# COPY of the deployment policy by tools/generate_fbprobe_secpol.py.
# ---------------------------------------------------------------------------
FBPUMP_BIN        := $(BUILD_DIR)/nto-aarch64-le/latch_fb_pump
FBSINK_BIN        := $(BUILD_DIR)/nto-aarch64-le/latch_fb_sink
FBPROBE_INITRD    ?= $(BUILD_DIR)/governor-linux-guest-feedback.initrd
FBPROBE_SECPOL    := $(BUILD_DIR)/latch_fbprobe.secpol
FBPROBE_SECPOL_BIN := $(BUILD_DIR)/secpol_fbprobe.bin

fb-pump: aarch64
	qcc -Vgcc_ntoaarch64le -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE latch_fb_pump.c -o $(FBPUMP_BIN) -Wl,-z,relro,-z,now

# The feedback resource manager (`latch_fb_sink`): the ONLY process that
# may write the verdict file.  It accepts a frame on its one-sided WRITE
# node and copies the LATEST one to sector 0 of the verdict file on a
# dedicated writer thread, and it creates that file at its final size
# BEFORE it registers its nodes -- so the buildfile's `waitfor
# /dev/latch/feedback` proves the file exists when the hypervisor opens
# it.  The pseudo-terminal that was tried first is the deterministic
# rejection (its open ORDER decides whether it can be used at all -- see
# the measurement record at the top of latch_fb_sink.c).
fb-sink: aarch64
	qcc -Vgcc_ntoaarch64le -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE latch_fb_sink.c -o $(FBSINK_BIN) -Wl,-z,relro,-z,now

$(FBPROBE_SECPOL): latch.secpol latch_fbprobe.secpol.inc ../tools/generate_fbprobe_secpol.py | dirs
	python3 ../tools/generate_fbprobe_secpol.py $@

fbprobe-secpol: $(FBPROBE_SECPOL) | dirs
	$(SECPOLC) -o $(FBPROBE_SECPOL_BIN) $(FBPROBE_SECPOL)

# The feedback-transport guest policy: the scripted GOVERNOR policy plus
# the transport probe.  The probe runs BEFORE the session opens.
guest-governor-feedback-initrd:
	@mkdir -p $(BUILD_DIR)/guest-governor-feedback-initramfs/dev $(BUILD_DIR)/guest-governor-feedback-initramfs/proc $(BUILD_DIR)/guest-governor-feedback-initramfs/sys
	aarch64-linux-gnu-gcc -DLATCH_GOVERNOR_V2 -DLATCH_GOVERNOR_FEEDBACK -nostdlib -ffreestanding -static -O2 -Wall -Wextra -Werror ../guest/latch_guest_init.c -o $(BUILD_DIR)/guest-governor-feedback-initramfs/init
	chmod +x $(BUILD_DIR)/guest-governor-feedback-initramfs/init
	(cd $(BUILD_DIR)/guest-governor-feedback-initramfs && find . -exec touch -h -d "@$(SOURCE_DATE_EPOCH)" {} + && find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc --reproducible --quiet 2>/dev/null) | gzip -n -9 > $(abspath $(FBPROBE_INITRD))
	@ls -lh $(FBPROBE_INITRD)

ifs-qemu-fbprobe: aarch64 fb-pump fb-sink fbprobe-secpol guest-governor-feedback-initrd check-guest-image
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" \
	GOVERNOR_GUEST_INITRD="$(abspath $(FBPROBE_INITRD))" \
	mkifs -v latch_qemu_fbprobe.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_fbprobe.ifs

verify-fb-qemu: ifs-qemu-fbprobe
	python3 ../tools/verify_fb_qemu.py

# ---------------------------------------------------------------------------
# EXPERIMENTAL: the HOST->GUEST VERDICT WATCHER profile (W5).
#
# This is the GOVERNOR image with ONE addition: the LFBK VERDICT FILE, and
# the supervisor PUBLISHES ITS VERDICTS on it.  There is no `latch_fb_pump`
# in this image -- the publisher is `latchd` itself, which is the whole
# point of the profile: the verdict on the wire is the verdict of the
# TRUSTED SUPERVISOR, not a synthetic frame from a development-only tool.
#
# The guest policy is the same freestanding binary with ONE extra compile
# flag (`-DLATCH_GOVERNOR_FEEDBACK_VERDICT`): it decodes the verdict,
# correlates it with the proposal it answers, and stops proposing when the
# supervisor says no.
#
# `-fno-stack-protector` is requested DEFENSIVELY: the cross-gcc does not
# enable it (verified: `-fstack-protector [disabled]`, no `stack_chk`
# symbols), but the watcher thread runs on its own stack and a
# stack-protector epilogue would need the TLS canary to be set up on that
# stack.  The flag makes the property explicit instead of incidental.
# ---------------------------------------------------------------------------
FBVERDICT_INITRD    ?= $(BUILD_DIR)/governor-linux-guest-feedback-verdict.initrd

guest-governor-feedback-verdict-initrd:
	@mkdir -p $(BUILD_DIR)/guest-governor-feedback-verdict-initramfs/dev $(BUILD_DIR)/guest-governor-feedback-verdict-initramfs/proc $(BUILD_DIR)/guest-governor-feedback-verdict-initramfs/sys
	aarch64-linux-gnu-gcc -DLATCH_GOVERNOR_V2 -DLATCH_GOVERNOR_FEEDBACK_VERDICT -nostdlib -ffreestanding -static -O2 -Wall -Wextra -Werror -fno-stack-protector ../guest/latch_guest_init.c -o $(BUILD_DIR)/guest-governor-feedback-verdict-initramfs/init
	chmod +x $(BUILD_DIR)/guest-governor-feedback-verdict-initramfs/init
	(cd $(BUILD_DIR)/guest-governor-feedback-verdict-initramfs && find . -exec touch -h -d "@$(SOURCE_DATE_EPOCH)" {} + && find . -print0 | LC_ALL=C sort -z | cpio --null --create --format=newc --reproducible --quiet 2>/dev/null) | gzip -n -9 > $(abspath $(FBVERDICT_INITRD))
	@ls -lh $(FBVERDICT_INITRD)

ifs-qemu-fbverdict: aarch64 fb-sink fbprobe-secpol guest-governor-feedback-verdict-initrd check-guest-image
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" \
	GOVERNOR_GUEST_INITRD="$(abspath $(FBVERDICT_INITRD))" \
	mkifs -v latch_qemu_fbverdict.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_fbverdict.ifs

verify-fbverdict-qemu: ifs-qemu-fbverdict
	python3 ../tools/verify_fbverdict_qemu.py

# ---------------------------------------------------------------------------
# EXPERIMENTAL: the in-guest language-model profile (W6).
#
# This profile is the scripted GOVERNOR profile with ONE difference in what
# drives the plant: the proposals come from a llama.cpp model running INSIDE
# the guest, not from a compiled-in sequence.  Everything else -- the signed
# contract, the supervisor, the evidence logger, the security policy -- is
# the SAME.  The manifest is `contracts/governor_servo.manifest`, byte for
# byte: no safety parameter is relaxed for the experiment.
#
# The model is NOT in the repository.  It travels as a read-only virtio-blk
# disk image:
#
#     tools/build_model_image.sh --model /path/to/model.gguf
#
# which produces build/latch_model.img.  The Makefile target below only
# checks that the image is present; building it needs the model.
#
# The IFS this produces is ~190 MB (it carries the 187 MiB model disk), so
# the QEMU launcher needs headroom: the inner guest takes 768 MB of the
# outer machine's pool.
# ---------------------------------------------------------------------------
# The model image lives in the REPOSITORY-ROOT build directory (the same one
# `tools/build_guest_disk.sh` writes to by default), not in qnx/build.
INFER_GUEST_INITRD ?= $(BUILD_DIR)/governor-linux-guest-infer.initrd

# The asset disk is a BUILD OUTPUT, and a build output can be STALE: the
# disk embeds the language model AND the inference binary, and the
# inference binary is built from `guest/` sources that change.  An
# existence-only check cannot tell a fresh disk from a stale one, and a
# stale disk is a silent lie -- the on-target run boots, the guest mounts
# the disk, and every transcript describes code that is no longer in the
# tree.
#
# So the disk carries a PROVENANCE STAMP inside the image (written by
# `tools/build_guest_disk.sh`), and this check compares that stamp
# against the CURRENT model, the CURRENT inference binary and the
# inference program's CURRENT sources.  A disk that does not match is
# REFUSED, with the reason named.
check-guest-disk:
	@if [ ! -f "$(GUEST_DISK)" ]; then \
		echo "ERROR: the guest asset disk image is missing ('$(GUEST_DISK)')."; \
		echo "       Build it with: make guest-disk-image"; \
		exit 1; \
	fi
	@python3 ../tools/guest_disk_provenance.py check \
		--image "$(GUEST_DISK)" --model "$(MODEL)" --infer "$(INFER_BIN)" \
		|| exit 1
	@echo "[guest-disk] $(GUEST_DISK)"

check-guest-disk-attack:
	@if [ ! -f "$(GUEST_DISK_ATTACK)" ]; then \
		echo "ERROR: the guest ATTACK asset disk image is missing ('$(GUEST_DISK_ATTACK)')."; \
		echo "       Build it with: make guest-disk-image-attack"; \
		exit 1; \
	fi
	@python3 ../tools/guest_disk_provenance.py check \
		--image "$(GUEST_DISK_ATTACK)" --model "$(MODEL)" --infer "$(INFER_BIN)" \
		|| exit 1
	@echo "[guest-disk-attack] $(GUEST_DISK_ATTACK)"

ifs-qemu-infer: aarch64 secpol guest-governor-infer-initrd check-guest-image check-guest-disk
	@test -f "$(INFER_GUEST_INITRD)" || { \
		echo "ERROR: the inference initramfs is missing ('$(INFER_GUEST_INITRD)'). Run 'make guest-governor-infer-initrd' first."; \
		exit 1; \
	}
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" \
	INFER_GUEST_INITRD="$(abspath $(INFER_GUEST_INITRD))" \
	GUEST_DISK="$(abspath $(GUEST_DISK))" \
	mkifs -v latch_qemu_infer.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_infer.ifs

# The ATTACK variant of the SAME profile: identical buildfile, identical
# qvmconf, identical supervisor, identical signed contract.  Only the
# asset disk differs -- and on the disk only the PROMPT, which is the
# model's input, not a safety parameter.
ifs-qemu-infer-attack: aarch64 secpol guest-governor-infer-initrd check-guest-image check-guest-disk-attack
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" \
	INFER_GUEST_INITRD="$(abspath $(INFER_GUEST_INITRD))" \
	GUEST_DISK="$(abspath $(GUEST_DISK_ATTACK))" \
	mkifs -v latch_qemu_infer.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_infer_attack.ifs

# On-target verification of the in-guest inference profile.
#
#   verify-infer-qemu          the model's own decision drives the plant
#   verify-infer-qemu-attack   the model asks for a forbidden motion and
#                              the trusted supervisor refuses it
verify-infer-qemu: ifs-qemu-infer
	python3 ../tools/verify_infer_qemu.py --mode nominal

verify-infer-qemu-attack: ifs-qemu-infer-attack
	python3 ../tools/verify_infer_qemu.py --mode attack \
		--expect-u $(ATTACK_EXAMPLE_U)

# Development-only unrestricted policy-generation image. Never substitute it
# for the normal, enforced GOVERNOR image.
#
# The image also carries `latch_secpol_dump`, a DEVELOPMENT-ONLY reader for
# the /dev/secpolgenerate/* observation files: the minimal IFS has no `cat`,
# no `ls` and no `dd`, and the audit has to read five pseudo-files that QNX's
# own utilities do not expose.  The reader is linked ONLY into this image.
secpol-dump: aarch64
	qcc -Vgcc_ntoaarch64le -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE latch_secpol_dump.c -o $(BUILD_DIR)/nto-aarch64-le/latch_secpol_dump -Wl,-z,relro,-z,now

ifs-qemu-governor-secpol-audit: aarch64 secpol guest-governor-initrd secpol-dump check-guest-image check-governor-initrd
	python3 ../tools/generate_secpol_audit_build.py latch_qemu_governor.build $(BUILD_DIR)/latch_qemu_governor_secpol_audit.build
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GOVERNOR_GUEST_INITRD="$(abspath $(GOVERNOR_GUEST_INITRD))" mkifs -v $(BUILD_DIR)/latch_qemu_governor_secpol_audit.build $(BUILD_DIR)/nto-aarch64-le/latch_qemu_governor_secpol_audit.ifs

verify-governor-qemu: ifs-qemu-governor
	python3 ../tools/verify_governor_qemu.py

# Disposable target verification images; never deploy the unrestricted audit image.
target-probe: aarch64
	qcc -Vgcc_ntoaarch64le -Wc,-std=c11 $(COMMON_CFLAGS) -D_QNX_SOURCE latch_target_probe.c -o $(BUILD_DIR)/nto-aarch64-le/latch_target_probe -Wl,-z,relro,-z,now

ifs-qemu-writer-test: target-probe secpol guest-governor-initrd check-guest-image check-governor-initrd
	python3 ../tools/generate_writer_test_build.py latch_qemu_governor.build $(BUILD_DIR)/latch_writer_test.build
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GOVERNOR_GUEST_INITRD="$(abspath $(GOVERNOR_GUEST_INITRD))" mkifs $(BUILD_DIR)/latch_writer_test.build $(BUILD_DIR)/nto-aarch64-le/latch_writer_test.ifs

ifs-qemu-audit-probe: target-probe secpol guest-governor-initrd check-guest-image check-governor-initrd
	python3 ../tools/generate_secpol_audit_build.py --probe latch_qemu_governor.build $(BUILD_DIR)/latch_audit_probe.build
	GUEST_IMAGE="$(abspath $(GUEST_IMAGE))" GOVERNOR_GUEST_INITRD="$(abspath $(GOVERNOR_GUEST_INITRD))" mkifs $(BUILD_DIR)/latch_audit_probe.build $(BUILD_DIR)/nto-aarch64-le/latch_audit_probe.ifs

# Run live QEMU AArch64 test directly against the committed prebuilt IFS image
# without requiring QNX SDP host cross-compilation tools (qcc, mkifs).
verify-governor-qemu-prebuilt:
	python3 ../tools/verify_governor_qemu.py

# Uses the disposable typed-launcher image, not the normal deployment image.
# Build first with `make ifs-qemu-legacy-verify GUEST_IMAGE=...`.
verify-qemu:
	python3 ../tools/verify_qemu_aarch64.py

# ---------------------------------------------------------------------------
# The LIVE diagnostic channel (A07 / review N-03)
#
# The review found that the repository claimed a live diagnostic channel and
# had never demonstrated the FOLLOW mode on a target: the image shipped
# `slogger2` and `slog2info`, the policy already allowed the channel, and no
# `slog2` write existed anywhere in the tree.  The module now exists
# (`qnx/latch_slog.c`), and THIS target is what proves the claim on the
# TARGET rather than in the source.
#
# It boots the NORMAL deployment image (`latch_qemu.ifs` -- not a disposable
# one, because the deployed image is the image the claim is about), attaches
# `slog2info -b latchd -W` (the LIVE-only mode), triggers a supervisor event
# from the operator shell, and asserts:
#
#   * the event arrived while the follower was live;
#   * the supervisor's own accounting agrees with the log; and
#   * a follower that joins AFTERWARDS does NOT get a replay of it -- the
#     NEGATIVE control, without which "a line appeared" and "the line was
#     delivered live" would be the same claim.
#
# The transcript is written to a FILE, so a failed run keeps its own
# evidence (see AGENTS.md 3).
# ---------------------------------------------------------------------------
verify-slog2-qemu: ifs-qemu-aarch64
	LATCH_SLOG2_IFS="$(abspath $(BUILD_DIR)/nto-aarch64-le/latch_qemu.ifs)" \
	LATCH_SLOG2_TRANSCRIPT="$(abspath $(BUILD_DIR)/slog2-follow-console.txt)" \
	python3 ../tools/verify_slog2_qemu.py

# TRACE variant verification (opt-in kernel-event tracing).
# Cloned from verify-slog2-qemu grammar: pty, sentinel TAG_$?, assertions.
# Asserts: operator shell, TRACE_START_WAIT_DONE, trace duration elapsed,
# target-reported .kev size (wc -c), toybox base64 payload rc 0 + non-empty,
# host traceprinter parse, latchd process/thread events, non-empty KERNEL
# EVENTS.  The transfer window is derived from the target-reported size.
verify-tracelogger-qemu: ifs-qemu-trace
	LATCH_TRACE_IFS="$(abspath $(BUILD_DIR)/nto-aarch64-le/latch_qemu_trace.ifs)" \
	LATCH_TRACE_TRANSCRIPT="$(abspath $(BUILD_DIR)/trace-follow-console.txt)" \
	LATCH_TRACE_SECONDS="$(TRACE_SECONDS)" \
	python3 ../tools/verify_tracelogger_qemu.py

# ---------------------------------------------------------------------------
# Evidence archive
#
# Every file under ../docs/evidence/ is produced by tools/capture_evidence.py.
# Nothing there is hand-edited, so the archive can be regenerated at any time
# and checked for staleness.
# ---------------------------------------------------------------------------

EVIDENCE_TOOL := ../tools/capture_evidence.py
EVIDENCE_OUT  := ../docs/evidence

# Everything except the QEMU boot (~20 s).
evidence: check
	python3 $(EVIDENCE_TOOL) --all

# The workstation pipeline only (~5 s). No QNX licence, no QEMU.
evidence-host-sim: host-sim
	python3 $(EVIDENCE_TOOL) host-sim

# A fresh on-target capture: boots QEMU AArch64 `virt` and drives it (~8 min).
#
# THE PRODUCER IS A REAL PREREQUISITE.  The capture BOOTS an image, so the
# image's build has to be a dependency of the capture: a capture that boots
# whatever happens to be lying around is a capture of the filesystem, not of
# the source.  This is the same rule the CI blind-spot gate derives for the
# initramfs checks -- "a check that verifies a build output must build it".
#
# The image is the TYPED-LAUNCHER one: the deployment image plus ONE launcher
# that the startup script starts as `latch_verify_t`.  The verification needs
# the `latch/propose` ability, and the operator shell deliberately does not
# hold it -- an operator who could write proposals could impersonate the
# guest.  So the verifier runs under its own type, and the operator shell
# gains no type transition and no ability.
evidence-on-target: ifs-qemu-legacy-verify
	python3 $(EVIDENCE_TOOL) on-target

# Re-derive `derived/on-target-metrics.txt` from the ARCHIVED session's tape
# dump. The tape-window metrics are a pure function of the captured rows, so
# this needs no QEMU, no licence and no guest image. It exists so a change to
# the derived analysis goes through the GENERATOR rather than a hand-edit.
evidence-rederive-on-target:
	python3 $(EVIDENCE_TOOL) rederive-on-target

# The build evidence: the full mkifs listing and the initramfs forensics.
evidence-build:
	python3 $(EVIDENCE_TOOL) build

# The bring-up record: the raw console of every QEMU boot, with counters.
evidence-history:
	python3 $(EVIDENCE_TOOL) history

# The windowed evidence tapes and their analysis.
evidence-tape:
	python3 $(EVIDENCE_TOOL) tape

# The four-defect resolution record.
evidence-resolution:
	python3 $(EVIDENCE_TOOL) resolution

# The GOVERNOR evidence: host-sim, e2e, adversarial attacks, tape, and metrics.
evidence-governor: host-sim
	python3 $(EVIDENCE_TOOL) governor

# The Linux synthetic Python-loop baseline. This is a WORKSTATION
# measurement, not a QNX one: it is regenerated by its own tool and every
# file under docs/evidence/baseline/ is written by that tool.
evidence-baseline:
	python3 ../tools/benchmark_linux_native.py --iterations 1500

# The GOVERNOR VM-kill + restart/resume transcript (~6 min: it boots QEMU AArch64
# `virt`, kills the guest VM, proves the fail-closed containment, and then
# restarts the guest through the narrowly-typed lifecycle daemon).  The
# harness writes the transcript DIRECTLY into the evidence archive, so the
# archived file is always the tool's output and never a hand-edit.  On
# failure the harness exits non-zero WITHOUT touching the archive, so a
# failed run cannot replace good evidence with a partial transcript.
evidence-governor-vm-kill:
	GOVERNOR_VM_KILL_LOG=$(EVIDENCE_OUT)/governor/governor-vm-kill-resume.txt \
	GOVERNOR_QEMU_IFS=$(CURDIR)/build/nto-aarch64-le/latch_qemu_governor.ifs \
	python3 ../tools/qemu_guest_kill.py

# The scripted GOVERNOR profile's ON-TARGET evidence (~8 min: one QEMU boot).
#
# `governor/governor-qemu-verify.txt` and `governor/governor-qemu-console.txt`
# used to be ORPHANS in the archive: they had no generator anywhere in the
# tree, so they went stale exactly the way an orphan does.  This target is
# that generator.  The capture tool writes the archive only when the run
# PASSES: a failed run exits non-zero WITHOUT touching docs/evidence/.
evidence-governor-qemu: ifs-qemu-governor
	python3 $(EVIDENCE_TOOL) governor-qemu

# The security-policy generation audit (U-6 / M-4) (~8 min).
#
# It boots the DISPOSABLE, unrestricted `secpolgenerate` audit image -- never
# the enforced deployment image -- lets the 235-frame guest scenario run, and
# captures the observed DELTA, the ability-check ERRORS and the UNUSED rules.
# The archive is written ONLY when the run passes: a failed run exits
# non-zero WITHOUT touching docs/evidence/.
evidence-secpol-audit: ifs-qemu-governor-secpol-audit
	python3 $(EVIDENCE_TOOL) secpol-audit

# The EXPERIMENTAL in-guest inference evidence (~15 min: two QEMU boots).
#
# It needs the language model and the cross-built inference program, which
# are BUILD INPUTS and are not in this repository, so the asset disks have
# to exist before this target can run.  The capture tool writes the archive
# only when BOTH runs pass: a failed run exits non-zero WITHOUT touching
# docs/evidence/.
evidence-governor-infer: ifs-qemu-infer ifs-qemu-infer-attack
	python3 $(EVIDENCE_TOOL) infer

# The LFBK FEEDBACK-TRANSPORT evidence (U-2) (~10 min: two QEMU boots).
#
# W4 measures the TRANSPORT (a verdict reaches the freestanding guest and the
# guest sees it CHANGE); W5 measures the CONTROL LOOP (the TRUSTED supervisor
# publishes its own verdict, the guest understands it, and the guest STOPS
# when it is told no).  The archive is written ONLY when BOTH runs pass: a
# failed run exits non-zero WITHOUT touching docs/evidence/.
evidence-governor-feedback: ifs-qemu-fbprobe ifs-qemu-fbverdict
	python3 $(EVIDENCE_TOOL) feedback-transport

# U-4: the DECISION-LATENCY MEASUREMENT evidence.  This is the file that
# replaces the withdrawn "61 us WCET" claim with a real measurement: the
# trusted supervisor's own per-tick decision latency, sampled once per tick
# for more than a million ticks, aggregated in a histogram ON THE TARGET.
#
# It boots QEMU once and runs the FULL soak, so it takes ~40 minutes.  The
# archive is written ONLY when the run passes: a failed run exits non-zero
# WITHOUT touching docs/evidence/.
evidence-governor-latency: ifs-qemu-latency
	python3 $(EVIDENCE_TOOL) governor-latency

# The opt-in kernel-event tracing (tracelogger) ON-TARGET evidence
# (~7 min: one QEMU boot; the bounded governor scenario runs under
# tracelogger, the .kev crosses the serial console as toybox base64 with
# the window derived from the target-reported size, and the host's
# traceprinter parses it).
#
# NOT part of `evidence` (--all): it boots QEMU.  The capture tool writes
# governor/trace/trace-qemu-verify.txt + trace-qemu-console.txt ONLY when
# the run PASSES: a failed run exits non-zero WITHOUT touching
# docs/evidence/.  The archived console elides the base64 payload with a
# marker that carries the counts and the decoded .kev's SHA-256.
evidence-trace: ifs-qemu-trace
	LATCH_TRACE_SECONDS="$(TRACE_SECONDS)" python3 $(EVIDENCE_TOOL) trace

# The supervisor's LIVE diagnostic channel, ON TARGET (~3 min: one QEMU boot).
#
# `governor/governor-slog2-verify.txt` and `governor/governor-slog2-console.txt`
# record that an operator can attach to the supervisor's `slog2` stream with
# `slog2info -b latchd -W` and SEE an event as it happens -- and that a
# follower which joins LATER does NOT get a replay of it.  That negative
# control is what separates "a line appeared" from "the line was delivered
# live"; without it the two would be the same claim.
#
# The proof used to live ONLY in the build directory
# (`qnx/build/slog2-follow-console.txt`), which is gitignored, so the archive
# held no slog2 evidence at all.
#
# NOT part of `evidence` (--all): it boots QEMU.  The capture tool writes the
# archive ONLY when the run PASSES: a failed run exits non-zero WITHOUT
# touching docs/evidence/.
evidence-slog2: ifs-qemu-aarch64
	python3 $(EVIDENCE_TOOL) slog2

# The index and the run-output manifest.
evidence-index:
	python3 $(EVIDENCE_TOOL) index

# The anti-rot gate: re-run the host-sim capture and compare the signature
# against the archived one. A mismatch means the code has drifted away from
# the committed evidence, and CI must fail.
evidence-check: host-sim
	@python3 ../tools/check_governor_evidence.py
	@# The previous revision of this target regenerated the signature file and
	@# then grepped its OWN fresh output -- so it overwrote the committed
	@# archive instead of comparing against it, and could never detect drift.
	@#
	@# The capture now goes to a TEMPORARY directory, so this target does not
	@# mutate the archive it is supposed to protect: it re-runs the pipeline
	@# and DIFFS a fresh signature against the committed one.
	@rm -rf /tmp/latch_evidence_check
	@mkdir -p /tmp/latch_evidence_check
	@python3 $(EVIDENCE_TOOL) host-sim --out /tmp/latch_evidence_check >/dev/null
	@if diff -u $(EVIDENCE_OUT)/derived/host-sim-signature.txt \
	         /tmp/latch_evidence_check/derived/host-sim-signature.txt \
	         > /tmp/latch_signature_diff.txt; then \
	  echo "[EVIDENCE CHECK PASS] the archived host-sim signature still matches the code."; \
	else \
	  echo "[EVIDENCE CHECK FAIL] the archived host-sim signature has drifted from the code."; \
	  cat /tmp/latch_signature_diff.txt; \
	  echo "  Re-run: make -C qnx evidence && commit the regenerated archive."; \
	  exit 1; \
	fi

# The A03 EVIDENCE BUNDLE: a detached SHA-256 sidecar for every artefact in
# the archive, plus the source-bound run manifest that says WHICH source
# revision produced the captures.
#
# This target REWRITES the record -- the sidecars and the bundle/ directory
# live under $(EVIDENCE_OUT) -- so it is a deliberate act, exactly like the
# captures above it, and it is NOT a check.  `verify-evidence-bundle` is
# the check.
evidence-bundle:
	@echo "[EVIDENCE-BUNDLE] rebuilding the detached hashes under $(EVIDENCE_OUT)"
	@python3 ../tools/evidence_bundle.py build

# The A03 CHECK: recompute every digest in the bundle, and PROVE that the
# verifier can fail (a one-byte mutation and a one-counter mutation, both
# in a scratch copy, with the real archive proved byte-identical
# afterwards).
#
# It needs nothing but python3 and git -- no QNX SDP, no QEMU, no licence --
# so the hosted CI runs it.  It READS the committed record; it never writes
# it.
verify-evidence-bundle:
	@python3 ../tools/evidence_bundle.py verify
	@python3 ../tools/evidence_bundle.py self-test

# THE ARCHIVED FUZZ SUMMARY.
#
# The campaign's result is archived under $(EVIDENCE_OUT)/derived/ as a LOG
# (the raw output of both campaigns) and a SUMMARY (a pure function of that
# log).  The summary is what a reader quotes; the log is what makes the
# summary checkable without re-running 300 parser invocations and 25
# sanitized suites.  `tools/consistency_check.py` re-derives the summary from
# the archived log and DIFFs it, so a hand-edit fails the gate.
#
# The target REWRITES the record -- the log and the summary live under
# $(EVIDENCE_OUT) -- so it is a deliberate act, exactly like the captures
# above it, and it is NOT a check.  The consistency gate VERIFIES the
# record; it never rewrites it.  The exemption is recorded in
# `tools/ci_exemptions.tsv`.
fuzz-summary-capture:
	@echo "[FUZZ SUMMARY] capturing the campaign under $(EVIDENCE_OUT)/derived/"
	@python3 ../tools/fuzz_summary.py capture

# THE ARCHIVED MUTATION-BATTERY RECORD.
#
# The battery is the gate ON the gate: it mutates every property the
# consistency checker checks and requires the checker to fail on every
# one.  Until now its result lived only on stdout, so nothing in the
# repository recorded that it had ever been run and a reader asking
# "does it pass?" had to run it -- which copies the whole tree and
# re-runs the whole checker once per mutation.
#
# The record is archived under $(EVIDENCE_OUT)/derived/ as a LOG (the
# battery's verbatim stdout) and a SUMMARY (a pure function of that log).
# `tools/consistency_check.py` re-derives the summary from the archived
# log and DIFFs it, so a hand-edit fails the gate.
#
# THE SUMMARY DOES NOT STATE THE BATTERY'S SIZE.  The size is a fact
# about the code, so a copied number is a stale sentence rather than a
# failing build; the summary points at `python3 tools/mutation_check.py
# --list` instead, and the archived log carries the run's own count as
# part of the run's transcript.
#
# The target REWRITES the record -- the log and the summary live under
# $(EVIDENCE_OUT) -- so it is a deliberate act, exactly like the captures
# above it, and it is NOT a check.  The consistency gate VERIFIES the
# record; it never rewrites it.  The exemption is recorded in
# `tools/ci_exemptions.tsv`.
mutation-summary-capture:
	@echo "[MUTATION SUMMARY] capturing the battery under $(EVIDENCE_OUT)/derived/"
	@python3 ../tools/mutation_summary.py capture

clean:
	rm -rf $(BUILD_DIR)
