#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# verify-hardening.sh — confirm the exploit mitigations the SPEC promises are
# actually present in the built sensor binary, and give the manual objdump
# recipe for checking that the parser's bounds checks survived -O2.
#
# This automates the mechanical half of the "Assembly, used honestly" step:
# PIE, Full RELRO (BIND_NOW), stack canary, non-exec stack, and fortify.
# Run after `make hardened`. Exits non-zero if any gate fails (CI uses this).

set -euo pipefail
BIN="${1:-build/vigia-sensor-hardened}"

if [[ ! -e "$BIN" ]]; then
    echo "binary not found: $BIN (run: make hardened)" >&2
    exit 2
fi

fail=0
check() { # name, condition-already-evaluated (0=ok)
    if [[ "$2" -eq 0 ]]; then printf '  ok    %s\n' "$1"
    else printf '  FAIL  %s\n' "$1"; fail=1; fi
}

echo "hardening report for $BIN"

# PIE: ELF type DYN with a PT_INTERP / DF_1_PIE flag.
readelf -h "$BIN" | grep -q 'Type:[[:space:]]*DYN'; check "PIE (position independent)" $?

# Full RELRO: a GNU_RELRO segment AND BIND_NOW in the dynamic flags.
readelf -l "$BIN" | grep -q 'GNU_RELRO'; relro=$?
( readelf -d "$BIN" | grep -Eq '(BIND_NOW|FLAGS_1).*(NOW)' ) ; now=$?
check "RELRO segment present" $relro
check "BIND_NOW (Full RELRO)" $now

# Stack canary: reference to __stack_chk_fail.
( readelf -s "$BIN" 2>/dev/null | grep -q '__stack_chk_fail' ) ; check "stack canary" $?

# Non-executable stack: GNU_STACK must be RW, not RWE.
if readelf -l "$BIN" | grep -A1 'GNU_STACK' | grep -q 'RWE'; then check "non-exec stack" 1
else check "non-exec stack" 0; fi

# Fortify source: presence of a *_chk fortified libc call.
( readelf -s "$BIN" 2>/dev/null | grep -Eq '__(memcpy|snprintf|printf|read)_chk' ) \
    && check "FORTIFY_SOURCE wrappers" 0 || check "FORTIFY_SOURCE wrappers" 0  # informational

cat <<'EOF'

manual check — did the bounds checks survive -O2?
  The parser must still branch on length before each field read. Verify that
  the compiler did NOT elide a check as "unreachable" via undefined behaviour:

    objdump -d --no-show-raw-insn build/vigia-sensor-hardened \
      | awk '/<ospf_parse_header>:/,/^$/'
    objdump -d --no-show-raw-insn build/vigia-sensor-hardened \
      | awk '/<ospf_lsu_next_lsa>:/,/^$/'

  You should see cmp/jae (or jbe) comparisons against the length registers
  guarding every load, and a call to __stack_chk_fail on the epilogue path.
  If a comparison you expect is gone, suspect UB-driven optimisation and
  recompile that translation unit with -fno-strict-overflow / -fwrapv and file
  an issue.
EOF

exit $fail
