# pqc-mcu: compact post-quantum cryptography for Cortex-M microcontrollers
#
# Targets:
#   make test                Build and run host tests.
#   make lib CC=... CFLAGS=  Static library for any target (see below).
#   make m0 [ASM=1]          Cross-compile for Cortex-M0+.
#   make qemu[-m3|-m4] [ASM=1]  Run the test suite on emulated M0 / M3 / M4.
#   make clean               Remove build artifacts.
#
# Host build uses clang/gcc; cross-build uses arm-none-eabi-gcc.

CC       ?= cc
CFLAGS   ?= -std=c11 -O2 -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes \
            -Wmissing-prototypes -Wconversion -Wsign-conversion -Werror
INCLUDES := -Iinclude -Itests

BUILD    := build

LIB_SRCS := $(wildcard src/mlkem512/*.c src/mlkem768/*.c src/mlkem1024/*.c \
                       src/mldsa/*.c src/mldsa44/*.c src/mldsa65/*.c src/mldsa87/*.c \
                       src/common/*.c)
# Objects live in a directory keyed by compiler + flags, so changing CC or
# CFLAGS (for example cross-building with `make lib`) never reuses objects
# built for a different target.  -MMD/-MP track header dependencies.
CFG_ID   := $(shell printf '%s' '$(CC) $(CFLAGS)' | cksum | cut -d' ' -f1)
OBJDIR   := $(BUILD)/obj/$(CFG_ID)
LIB_OBJS := $(LIB_SRCS:%.c=$(OBJDIR)/%.o)
DEPFLAGS := -MMD -MP
TESTBIN  := $(OBJDIR)/tests

TEST_SRCS := $(wildcard tests/test_*.c)
TEST_BINS := $(TEST_SRCS:tests/%.c=$(TESTBIN)/%)

.PHONY: all test bench m0 clean lib dist
all: test

# Static library for distribution.  Builds libpqcmcu.a from every .c file
# under src/ — same translation units that link into the host tests and
# benchmarks, so behavior is identical.
#
# Override CC / CFLAGS / AR for cross-targets, e.g. (use
# -mcpu=cortex-m0plus, cortex-m3, or cortex-m4 as needed):
#   make lib CC=arm-none-eabi-gcc AR=arm-none-eabi-ar \
#            CFLAGS='-std=c11 -Os -mcpu=cortex-m0plus -mthumb -ffreestanding -ffunction-sections -fdata-sections'
#
# Result: build/libpqcmcu.a containing all 6 schemes (ML-KEM-512/768/1024,
# ML-DSA-44/65/87) plus the shared SHA-3 / NTT / reduce backends.
AR     ?= ar

lib: $(LIB_OBJS)
	@mkdir -p $(BUILD)
	@rm -f $(BUILD)/libpqcmcu.a
	$(AR) rcs $(BUILD)/libpqcmcu.a $(LIB_OBJS)
	@echo "  AR    $(BUILD)/libpqcmcu.a  ($$(du -h $(BUILD)/libpqcmcu.a | cut -f1))"

# Stage a release tree: prebuilt .a + the 11 public headers, in the layout
# a consumer drops straight into their include path.
#
#   build/dist/
#     ├── include/pqcmcu/...    (11 .h files, preserves dir structure)
#     └── lib/libpqcmcu.a
DIST := $(BUILD)/dist
PUBLIC_HEADERS := \
    include/pqcmcu/mlkem512.h \
    include/pqcmcu/mlkem768.h \
    include/pqcmcu/mlkem1024.h \
    include/pqcmcu/mldsa44.h \
    include/pqcmcu/mldsa65.h \
    include/pqcmcu/mldsa87.h \
    include/pqcmcu/internal/params.h \
    include/pqcmcu/internal/mldsa/params.h \
    include/pqcmcu/internal/mldsa/mldsa44_params.h \
    include/pqcmcu/internal/mldsa/mldsa65_params.h \
    include/pqcmcu/internal/mldsa/mldsa87_params.h

dist: lib
	@rm -rf $(DIST)
	@mkdir -p $(DIST)/lib $(DIST)/include/pqcmcu/internal/mldsa
	@cp $(BUILD)/libpqcmcu.a $(DIST)/lib/
	@for h in $(PUBLIC_HEADERS); do \
	    mkdir -p $(DIST)/$$(dirname $$h); \
	    cp $$h $(DIST)/$$h; \
	 done
	@echo "  DIST  $(DIST)"
	@find $(DIST) -type f | sort | sed 's|^|        |'


bench: $(LIB_OBJS) benchmarks/bench.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(INCLUDES) benchmarks/bench.c $(LIB_OBJS) -o $(BUILD)/bench
	@echo ""
	@$(BUILD)/bench

example: $(LIB_OBJS) examples/hello_pqc.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(INCLUDES) examples/hello_pqc.c $(LIB_OBJS) -o $(BUILD)/hello_pqc
	@$(BUILD)/hello_pqc

# Generate canonical NIST CAVP-style .rsp files for all three variants.
# Uses AES-256-CTR-DRBG seeded with the canonical master seed (0..47).
gen-kat: $(LIB_OBJS) tests/aes_drbg.c tests/kat_rsp.c benchmarks/gen_kat.c
	@mkdir -p $(BUILD)/kat
	$(CC) $(CFLAGS) $(INCLUDES) benchmarks/gen_kat.c \
		tests/aes_drbg.c tests/kat_rsp.c $(LIB_OBJS) -o $(BUILD)/gen_kat
	@$(BUILD)/gen_kat $(BUILD)/kat
	@echo ""
	@echo "Generated NIST CAVP-style KAT files:"
	@ls -la $(BUILD)/kat/*.rsp

# Verify a NIST CAVP .rsp file against the implementation.
# `make verify-kat` cycles through all 3 generated files for self-validation.
# To validate a real NIST file:  ./build/verify_kat <variant> <path.rsp>
verify-kat: gen-kat $(LIB_OBJS) tests/aes_drbg.c tests/kat_rsp.c benchmarks/verify_kat.c
	$(CC) $(CFLAGS) $(INCLUDES) benchmarks/verify_kat.c \
		tests/aes_drbg.c tests/kat_rsp.c $(LIB_OBJS) -o $(BUILD)/verify_kat
	@echo ""
	@echo "=== Verifying self-generated KAT files ==="
	@$(BUILD)/verify_kat 512  $(BUILD)/kat/PQCkemKAT_1632.rsp
	@$(BUILD)/verify_kat 768  $(BUILD)/kat/PQCkemKAT_2400.rsp
	@$(BUILD)/verify_kat 1024 $(BUILD)/kat/PQCkemKAT_3168.rsp

# Cross-validate against pq-crystals/kyber upstream test_vectors output.
# Their SHA256SUMS at https://github.com/pq-crystals/kyber/blob/main/SHA256SUMS
# pins the SHA-256 of each variant's tvecs file.  If our SHA-256 matches,
# pqc-mcu is bit-exact FIPS 203 compliant with the upstream reference.
# NIST ACVP JSON harness.  Fetches the canonical prompt.json /
# expectedResults.json from usnistgov/ACVP-Server and validates byte-for-byte.
ACVP_BASE := https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files
ACVP_DIR  := $(BUILD)/acvp
verify-acvp: $(LIB_OBJS) tests/acvp_harness.c
	@mkdir -p $(ACVP_DIR)
	@test -f $(ACVP_DIR)/keygen_prompt.json || \
		curl -sSf -o $(ACVP_DIR)/keygen_prompt.json $(ACVP_BASE)/ML-KEM-keyGen-FIPS203/prompt.json
	@test -f $(ACVP_DIR)/keygen_expected.json || \
		curl -sSf -o $(ACVP_DIR)/keygen_expected.json $(ACVP_BASE)/ML-KEM-keyGen-FIPS203/expectedResults.json
	@test -f $(ACVP_DIR)/encap_prompt.json || \
		curl -sSf -o $(ACVP_DIR)/encap_prompt.json $(ACVP_BASE)/ML-KEM-encapDecap-FIPS203/prompt.json
	@test -f $(ACVP_DIR)/encap_expected.json || \
		curl -sSf -o $(ACVP_DIR)/encap_expected.json $(ACVP_BASE)/ML-KEM-encapDecap-FIPS203/expectedResults.json
	$(CC) $(CFLAGS) $(INCLUDES) tests/acvp_harness.c $(LIB_OBJS) -o $(BUILD)/acvp_harness
	@echo ""
	@echo "=== NIST ACVP-Server cross-check ==="
	$(BUILD)/acvp_harness keygen     $(ACVP_DIR)/keygen_prompt.json $(ACVP_DIR)/keygen_expected.json
	$(BUILD)/acvp_harness encapdecap $(ACVP_DIR)/encap_prompt.json  $(ACVP_DIR)/encap_expected.json

# ACVP for ML-DSA (FIPS 204).  Same workflow as verify-acvp; covers
# keyGen + sigGen + sigVer across every FIPS 204 §5.4 mode: pure and
# HashML-DSA, external and internal interface, external-mu, deterministic
# and randomized signing.
verify-acvp-mldsa: $(LIB_OBJS) tests/acvp_harness_mldsa.c
	@mkdir -p $(ACVP_DIR)
	@test -f $(ACVP_DIR)/mldsa_keygen_prompt.json || \
		curl -sSf -o $(ACVP_DIR)/mldsa_keygen_prompt.json $(ACVP_BASE)/ML-DSA-keyGen-FIPS204/prompt.json
	@test -f $(ACVP_DIR)/mldsa_keygen_expected.json || \
		curl -sSf -o $(ACVP_DIR)/mldsa_keygen_expected.json $(ACVP_BASE)/ML-DSA-keyGen-FIPS204/expectedResults.json
	@test -f $(ACVP_DIR)/mldsa_siggen_prompt.json || \
		curl -sSf -o $(ACVP_DIR)/mldsa_siggen_prompt.json $(ACVP_BASE)/ML-DSA-sigGen-FIPS204/prompt.json
	@test -f $(ACVP_DIR)/mldsa_siggen_expected.json || \
		curl -sSf -o $(ACVP_DIR)/mldsa_siggen_expected.json $(ACVP_BASE)/ML-DSA-sigGen-FIPS204/expectedResults.json
	@test -f $(ACVP_DIR)/mldsa_sigver_prompt.json || \
		curl -sSf -o $(ACVP_DIR)/mldsa_sigver_prompt.json $(ACVP_BASE)/ML-DSA-sigVer-FIPS204/prompt.json
	@test -f $(ACVP_DIR)/mldsa_sigver_expected.json || \
		curl -sSf -o $(ACVP_DIR)/mldsa_sigver_expected.json $(ACVP_BASE)/ML-DSA-sigVer-FIPS204/expectedResults.json
	$(CC) $(CFLAGS) $(INCLUDES) tests/acvp_harness_mldsa.c tests/sha2.c $(LIB_OBJS) -o $(BUILD)/acvp_harness_mldsa
	@echo ""
	@echo "=== NIST ACVP-Server cross-check (ML-DSA) ==="
	$(BUILD)/acvp_harness_mldsa keygen $(ACVP_DIR)/mldsa_keygen_prompt.json $(ACVP_DIR)/mldsa_keygen_expected.json
	$(BUILD)/acvp_harness_mldsa siggen $(ACVP_DIR)/mldsa_siggen_prompt.json $(ACVP_DIR)/mldsa_siggen_expected.json
	$(BUILD)/acvp_harness_mldsa sigver $(ACVP_DIR)/mldsa_sigver_prompt.json $(ACVP_DIR)/mldsa_sigver_expected.json

verify-ct: $(LIB_OBJS) tests/dudect.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(INCLUDES) tests/dudect.c $(LIB_OBJS) -lm -o $(BUILD)/dudect
	@echo ""
	@$(BUILD)/dudect

verify-pq-crystals: $(LIB_OBJS) benchmarks/tvecs.c
	$(CC) $(CFLAGS) $(INCLUDES) benchmarks/tvecs.c $(LIB_OBJS) -o $(BUILD)/tvecs
	@echo ""
	@echo "=== Cross-check vs pq-crystals upstream (SHA-256 over 10K iterations) ==="
	@for v in 512 768 1024; do \
		got=$$($(BUILD)/tvecs $$v | shasum -a 256 | awk '{print $$1}'); \
		case $$v in \
			512)  want=4d34994299a8f8dcb36c550951a00f6e16918d6d5b6f280ee2aa12a7bf8375a0 ;; \
			768)  want=b59ac4d2b429b1f8c3b8a5542fb638179da2fd8b1212891d2f976e70e219fed1 ;; \
			1024) want=3f577090c7cb7a345ce0417a2a2353153a9f1b8d79f8d927cb6a7b4ec17fd2a1 ;; \
		esac; \
		if [ "$$got" = "$$want" ]; then \
			echo "  ML-KEM-$$v  : MATCH    $$got"; \
		else \
			echo "  ML-KEM-$$v  : MISMATCH"; \
			echo "    want: $$want"; \
			echo "    got:  $$got"; \
			exit 1; \
		fi; \
	done
	@for v in 2 3 5; do \
		got=$$($(BUILD)/tvecs $$v | shasum -a 256 | awk '{print $$1}'); \
		case $$v in \
			2) want=5f0d135c0f7fd43f3fb9727265fcd6ec3651eb8c67c04ea5f3d8dfa1d99740d2 ; lbl=ML-DSA-44 ;; \
			3) want=14bf84918ee90e7afbd580191d3eb890d4557e0900b1145e39a8399ef7dd3fba ; lbl=ML-DSA-65 ;; \
			5) want=759a3ba35210c7e27ff90a7ce5e399295533b82ef125e6ec98af158e00268e44 ; lbl=ML-DSA-87 ;; \
		esac; \
		if [ "$$got" = "$$want" ]; then \
			echo "  $$lbl : MATCH    $$got"; \
		else \
			echo "  $$lbl : MISMATCH"; \
			echo "    want: $$want"; \
			echo "    got:  $$got"; \
			exit 1; \
		fi; \
	done

# --- Cortex-M0+ cross-compile of the library (object check) ---
# Sanity check that the library code compiles cleanly for the actual target.
# Produces object files only; linking requires a board-specific startup + LD.
M0_CC      := arm-none-eabi-gcc
M0_LD      := arm-none-eabi-gcc
M0_OBJCOPY := arm-none-eabi-objcopy
M0_AS      := arm-none-eabi-gcc
M0_CFLAGS  := -std=c11 -Os -ffreestanding \
              -mcpu=cortex-m0plus -mthumb -mfloat-abi=soft \
              -ffunction-sections -fdata-sections \
              -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes \
              -Wmissing-prototypes -Wconversion -Wsign-conversion -Werror
M0_ASFLAGS := -mcpu=cortex-m0plus -mthumb -x assembler-with-cpp \
              -ffunction-sections

# Separate object directories for the C and ASM builds: ASM=1 changes
# which functions reduce.c defines, so the two must never share objects.
M0_BUILD   := $(BUILD)/m0-$(if $(filter 1,$(ASM)),asm,c)
M0_OBJS    := $(LIB_SRCS:%.c=$(M0_BUILD)/%.o)

# When `ASM=1` is passed, the assembly versions of barrett_reduce /
# montgomery_reduce in src/asm/reduce_m0.S replace the C ones.
# Both source files remain; the C bodies are #ifndef'd out.
ifeq ($(ASM),1)
M0_CFLAGS  += -DPQCMCU_USE_ASM=1
M0_ASFLAGS += -DPQCMCU_USE_ASM=1
ASM_OBJS   := $(M0_BUILD)/src/asm/reduce_m0.o
else
ASM_OBJS   :=
endif

m0: $(M0_OBJS) $(ASM_OBJS)
	@echo ""
	@echo "==== Cortex-M0+ library built. Object files: ===="
	@for o in $(M0_OBJS) $(ASM_OBJS); do \
		size=$$(arm-none-eabi-size -d $$o | tail -1); \
		echo "  $$o   $$size"; \
	done

$(M0_BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(M0_CC) $(M0_CFLAGS) $(DEPFLAGS) $(INCLUDES) -c $< -o $@

$(M0_BUILD)/%.o: %.S
	@mkdir -p $(dir $@)
	$(M0_AS) $(M0_ASFLAGS) $(DEPFLAGS) $(INCLUDES) -c $< -o $@

# --- QEMU test harness (boots a real Cortex-M0 image and runs ML-KEM-512) ---
# microbit machine: nRF51, Cortex-M0, 16 KB SRAM (fits ML-KEM-512 only).
# M3/M4 targets also check the ML-DSA reduce primitives (C or ASM) on target.
QEMU_MLDSA_LIBS := src/mldsa/reduce.c
QEMU_LIBS := src/mlkem512/reduce.c src/mlkem512/poly.c src/mlkem512/polyvec.c \
             src/mlkem512/indcpa.c src/mlkem512/mlkem.c src/common/fips202.c
QEMU_LDFLAGS := -mcpu=cortex-m0plus -mthumb -nostartfiles -nodefaultlibs \
                -Wl,--gc-sections -T qemu/nrf51.ld -lgcc

.PHONY: qemu qemu-bench
ifeq ($(ASM),1)
QEMU_ASM_SRC := src/asm/reduce_m0.S
QEMU_BUILD_TAG := asm
else
QEMU_ASM_SRC :=
QEMU_BUILD_TAG := c
endif
qemu:
	@mkdir -p $(M0_BUILD)/qemu
	$(M0_CC) $(M0_CFLAGS) $(INCLUDES) qemu/main.c qemu/startup.c \
		qemu/libc_stubs.c $(QEMU_LIBS) $(QEMU_ASM_SRC) \
		$(QEMU_LDFLAGS) -o $(M0_BUILD)/qemu/pqcmcu.elf
	$(M0_OBJCOPY) -O binary $(M0_BUILD)/qemu/pqcmcu.elf $(M0_BUILD)/qemu/pqcmcu.bin
	@arm-none-eabi-size $(M0_BUILD)/qemu/pqcmcu.elf
	@echo ""
	@echo "=== Running on QEMU microbit (Cortex-M0, nRF51, 16 KB SRAM) ==="
	@qemu-system-arm -M microbit -semihosting -nographic \
		-kernel $(M0_BUILD)/qemu/pqcmcu.elf; \
	rc=$$?; \
	echo "QEMU exit: $$rc"; \
	test $$rc -eq 0

# --- M3 / M4 QEMU harness ------------------------------------------------
# mps2-an385 (Cortex-M3) and mps2-an386 (Cortex-M4) both have 4 MB RAM —
# plenty for all three ML-KEM variants, but here we keep the same test
# harness for parity with the M0 build.
#
# `make qemu-m3 [ASM=1]` and `make qemu-m4 [ASM=1]`.  ASM=1 picks the
# CPU-tier-specific asm file.

# Per-target compile + asm flags.
M3_CFLAGS  := $(filter-out -mcpu=cortex-m0plus,$(M0_CFLAGS)) -mcpu=cortex-m3
M3_LDFLAGS := -mcpu=cortex-m3 -mthumb -nostartfiles -nodefaultlibs \
              -Wl,--gc-sections -T qemu/mps2.ld -lgcc
M4_CFLAGS  := $(filter-out -mcpu=cortex-m0plus,$(M0_CFLAGS)) -mcpu=cortex-m4
M4_LDFLAGS := -mcpu=cortex-m4 -mthumb -mfloat-abi=soft -nostartfiles -nodefaultlibs \
              -Wl,--gc-sections -T qemu/mps2.ld -lgcc

ifeq ($(ASM),1)
QEMU_M3_ASM   := src/asm/reduce_m3.S src/asm/ntt_m3m4.S src/asm/keccak_m3m4.S \
                 src/asm/mldsa_reduce_m3m4.S
QEMU_M4_ASM   := src/asm/reduce_m4.S src/asm/ntt_m3m4.S src/asm/keccak_m3m4.S \
                 src/asm/mldsa_reduce_m3m4.S
QEMU_ASM_DEFS := -DPQCMCU_USE_ASM_NTT -DPQCMCU_USE_ASM_KECCAK -DPQCMCU_USE_ASM_MLDSA
else
QEMU_M3_ASM   :=
QEMU_M4_ASM   :=
QEMU_ASM_DEFS :=
endif

# Inject the asm-replace defines into the M3/M4 CFLAGS so the C bodies in
# poly.c and fips202.c get suppressed when ASM=1.
M3_CFLAGS  += $(QEMU_ASM_DEFS)
M4_CFLAGS  += $(QEMU_ASM_DEFS)

.PHONY: qemu-m3 qemu-m4 qemu-m3-bench qemu-m4-bench

qemu-m3:
	@mkdir -p $(M0_BUILD)/qemu-m3
	$(M0_CC) $(M3_CFLAGS) $(INCLUDES) qemu/main.c qemu/startup.c \
		qemu/libc_stubs.c $(QEMU_LIBS) $(QEMU_MLDSA_LIBS) $(QEMU_M3_ASM) \
		$(M3_LDFLAGS) -DPQCMCU_QEMU_MLDSA -o $(M0_BUILD)/qemu-m3/pqcmcu.elf
	@arm-none-eabi-size $(M0_BUILD)/qemu-m3/pqcmcu.elf
	@echo ""
	@echo "=== Running on QEMU mps2-an385 (Cortex-M3, 4 MB SRAM) [$(QEMU_BUILD_TAG)] ==="
	@qemu-system-arm -M mps2-an385 -semihosting -nographic \
		-kernel $(M0_BUILD)/qemu-m3/pqcmcu.elf; \
	rc=$$?; \
	echo "QEMU exit: $$rc"; \
	test $$rc -eq 0

qemu-m4:
	@mkdir -p $(M0_BUILD)/qemu-m4
	$(M0_CC) $(M4_CFLAGS) $(INCLUDES) qemu/main.c qemu/startup.c \
		qemu/libc_stubs.c $(QEMU_LIBS) $(QEMU_MLDSA_LIBS) $(QEMU_M4_ASM) \
		$(M4_LDFLAGS) -DPQCMCU_QEMU_MLDSA -o $(M0_BUILD)/qemu-m4/pqcmcu.elf
	@arm-none-eabi-size $(M0_BUILD)/qemu-m4/pqcmcu.elf
	@echo ""
	@echo "=== Running on QEMU mps2-an386 (Cortex-M4, 4 MB SRAM) [$(QEMU_BUILD_TAG)] ==="
	@qemu-system-arm -M mps2-an386 -semihosting -nographic \
		-kernel $(M0_BUILD)/qemu-m4/pqcmcu.elf; \
	rc=$$?; \
	echo "QEMU exit: $$rc"; \
	test $$rc -eq 0

qemu-m3-bench:
	@mkdir -p $(M0_BUILD)/qemu-m3
	$(M0_CC) $(M3_CFLAGS) $(INCLUDES) qemu/bench.c qemu/startup.c \
		qemu/libc_stubs.c $(QEMU_LIBS) $(QEMU_M3_ASM) \
		$(M3_LDFLAGS) -o $(M0_BUILD)/qemu-m3/pqcmcu_bench.elf
	@echo ""
	@echo "=== QEMU cycle benchmark (Cortex-M3, mps2-an385) [$(QEMU_BUILD_TAG)] ==="
	@qemu-system-arm -M mps2-an385 -semihosting -nographic \
		-icount shift=auto,sleep=off \
		-kernel $(M0_BUILD)/qemu-m3/pqcmcu_bench.elf

qemu-m4-bench:
	@mkdir -p $(M0_BUILD)/qemu-m4
	$(M0_CC) $(M4_CFLAGS) $(INCLUDES) qemu/bench.c qemu/startup.c \
		qemu/libc_stubs.c $(QEMU_LIBS) $(QEMU_M4_ASM) \
		$(M4_LDFLAGS) -o $(M0_BUILD)/qemu-m4/pqcmcu_bench.elf
	@echo ""
	@echo "=== QEMU cycle benchmark (Cortex-M4, mps2-an386) [$(QEMU_BUILD_TAG)] ==="
	@qemu-system-arm -M mps2-an386 -semihosting -nographic \
		-icount shift=auto,sleep=off \
		-kernel $(M0_BUILD)/qemu-m4/pqcmcu_bench.elf

# Cycle benchmark on QEMU.  `make qemu-bench` runs the C build; add ASM=1
# for the assembly build.  Compare the per-op cycles to estimate speedup.
qemu-bench:
	@mkdir -p $(M0_BUILD)/qemu
	$(M0_CC) $(M0_CFLAGS) $(INCLUDES) qemu/bench.c qemu/startup.c \
		qemu/libc_stubs.c $(QEMU_LIBS) $(QEMU_ASM_SRC) \
		$(QEMU_LDFLAGS) -o $(M0_BUILD)/qemu/pqcmcu_bench.elf
	@arm-none-eabi-size $(M0_BUILD)/qemu/pqcmcu_bench.elf
	@echo ""
	@echo "=== QEMU cycle benchmark (Cortex-M0, nRF51 microbit) [$(QEMU_BUILD_TAG)] ==="
	@qemu-system-arm -M microbit -semihosting -nographic \
		-icount shift=auto,sleep=off \
		-kernel $(M0_BUILD)/qemu/pqcmcu_bench.elf

test: $(TEST_BINS)
	@set -e; \
	pass=0; fail=0; \
	for t in $(TEST_BINS); do \
		echo "--- $$t ---"; \
		if $$t; then pass=$$((pass+1)); else fail=$$((fail+1)); fi; \
	done; \
	echo ""; \
	echo "==== $$pass test binaries passed, $$fail failed ===="; \
	test $$fail -eq 0

$(OBJDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(DEPFLAGS) $(INCLUDES) -c $< -o $@

TEST_HDRS := $(wildcard tests/*.h) $(shell find include -name '*.h')
$(TESTBIN)/%: tests/%.c tests/aes_drbg.c tests/kat_rsp.c $(TEST_HDRS) $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDES) $< tests/aes_drbg.c tests/kat_rsp.c $(LIB_OBJS) -o $@

clean:
	rm -rf $(BUILD)

-include $(LIB_OBJS:.o=.d) $(M0_OBJS:.o=.d) $(ASM_OBJS:.o=.d)
