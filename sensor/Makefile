# SPDX-License-Identifier: Apache-2.0
# VIGIA sensor build.
#
#   make test     portable unit tests, built with ASan + UBSan (default)
#   make fuzz      libFuzzer target for the parser (needs clang)
#   make sensor    the Linux capture daemon (needs Linux headers)
#   make hardened  the sensor with the full hardening flags (PIE/RELRO/etc.)
#   make clean

CC      ?= cc
CLANG   ?= clang
INC     := -Iinclude
WARN    := -Wall -Wextra -Wpedantic -Wshadow -Wvla -Wstrict-prototypes
STD     := -std=c11

# Portable algorithmic core: no OS dependencies.
CORE_SRC := src/fletcher.c src/parse.c src/sha256.c src/lsdb.c
TEST_SRC := tests/run_tests.c tests/test_fletcher.c tests/test_sha256.c \
            tests/test_parse.c tests/test_lsdb.c

BUILD := build

.PHONY: all test fuzz sensor hardened clean

all: test

# --- Unit tests: AddressSanitizer + UndefinedBehaviorSanitizer --------------
test: $(BUILD)/run_tests
	$(BUILD)/run_tests

$(BUILD)/run_tests: $(CORE_SRC) $(TEST_SRC) | $(BUILD)
	$(CC) $(STD) $(WARN) -g -O1 -fno-omit-frame-pointer \
	    -fsanitize=address,undefined -fno-sanitize-recover=all \
	    $(INC) -Itests $(CORE_SRC) $(TEST_SRC) -o $@

# --- Fuzzing: the parser is the untrusted-input boundary --------------------
# Requires clang + compiler-rt (libFuzzer). Run: make fuzz && ./build/fuzz_parse
fuzz: $(BUILD)/fuzz_parse
$(BUILD)/fuzz_parse: $(CORE_SRC) fuzz/fuzz_parse.c | $(BUILD)
	$(CLANG) $(STD) $(WARN) -g -O1 -fno-omit-frame-pointer \
	    -fsanitize=fuzzer,address,undefined \
	    $(INC) $(CORE_SRC) fuzz/fuzz_parse.c -o $@

# --- Linux capture daemon ---------------------------------------------------
# Built in CI on Ubuntu. Needs <linux/*> and (for the sandbox) libseccomp.
SENSOR_SRC := $(CORE_SRC) src/capture_linux.c src/sandbox_linux.c src/sensor_main.c
HARDEN_CFLAGS := -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
                 -fstack-clash-protection -fPIE -fcf-protection=full
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now,-z,noexecstack

sensor: $(BUILD)/vigia-sensor
$(BUILD)/vigia-sensor: $(SENSOR_SRC) | $(BUILD)
	$(CC) $(STD) $(WARN) -O2 $(INC) $(SENSOR_SRC) -lseccomp -o $@

# Same binary, but with every exploit-mitigation flag on. `make verify-hardening`
# (in tools/) disassembles it to confirm the bounds checks survived -O2.
hardened: $(BUILD)/vigia-sensor-hardened
$(BUILD)/vigia-sensor-hardened: $(SENSOR_SRC) | $(BUILD)
	$(CC) $(STD) $(WARN) $(HARDEN_CFLAGS) $(INC) $(SENSOR_SRC) \
	    $(HARDEN_LDFLAGS) -lseccomp -o $@

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD)
