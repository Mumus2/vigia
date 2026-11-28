# SPDX-License-Identifier: Apache-2.0
# VIGIA attestation agent. Requires libsodium (libsodium-dev).
#
#   make test      library unit tests (+ cross-check vs sensor SHA-256)
#   make tools     vigia-keygen, vigia-attest
#   make clean

CC    ?= cc
STD   := -std=c11
WARN  := -Wall -Wextra -Wpedantic -Wshadow -Wvla -Wstrict-prototypes
INC   := -Iinclude -I../sensor/include
SODIUM := $(shell pkg-config --cflags --libs libsodium 2>/dev/null || echo -lsodium)

BUILD := build
SENSOR := ../sensor/src

.PHONY: all test tools clean

all: test tools

test: $(BUILD)/test_attest
	$(BUILD)/test_attest

$(BUILD)/test_attest: src/attest.c tests/test_attest.c $(SENSOR)/sha256.c | $(BUILD)
	$(CC) $(STD) $(WARN) -g -O1 -fsanitize=address,undefined \
	    -fno-sanitize-recover=all $(INC) \
	    src/attest.c tests/test_attest.c $(SENSOR)/sha256.c $(SODIUM) -o $@

tools: $(BUILD)/vigia-keygen $(BUILD)/vigia-attest

$(BUILD)/vigia-keygen: src/attest.c src/keygen_main.c | $(BUILD)
	$(CC) $(STD) $(WARN) -O2 $(INC) src/attest.c src/keygen_main.c \
	    $(SODIUM) -o $@

$(BUILD)/vigia-attest: src/attest.c src/attest_main.c $(SENSOR)/parse.c | $(BUILD)
	$(CC) $(STD) $(WARN) -O2 $(INC) src/attest.c src/attest_main.c \
	    $(SENSOR)/parse.c $(SODIUM) -o $@

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD)
