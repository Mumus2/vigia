#!/usr/bin/env bash
# Compile-check the Linux-only sources (objects only; seccomp needs the dev lib).
set -u
cd "$(dirname "$0")/.."
mkdir -p build
W="-std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wvla -Wstrict-prototypes -Iinclude"

echo "=== capture_linux.c ==="
cc $W -c src/capture_linux.c -o build/capture_linux.o 2>&1
echo "rc=$?"

echo "=== sensor_main.c ==="
cc $W -c src/sensor_main.c -o build/sensor_main.o 2>&1
echo "rc=$?"

echo "=== sandbox_linux.c (needs libseccomp-dev) ==="
if [ -e /usr/include/seccomp.h ]; then
    cc $W -c src/sandbox_linux.c -o build/sandbox_linux.o 2>&1
    echo "rc=$?"
else
    echo "SKIP: libseccomp-dev not installed"
fi
