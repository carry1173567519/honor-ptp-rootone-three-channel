#!/bin/sh
# Build the multi-manager patched CVE-2026-97935 engine (aarch64 static-pie).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/src/cve97935/src"
OUT=${1:-$ROOT/build}
mkdir -p "$OUT"
CC=${CC:-aarch64-linux-gnu-gcc}
FLAGS="-O2 -std=gnu11 -fPIE -fno-stack-protector -pthread -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-unused-but-set-variable -Wno-sign-compare"
$CC $FLAGS -Dmain=dynload_entry -I "$SRC" "$SRC/dynload.c" -c -o "$OUT/dynload.o"
$CC $FLAGS -I "$SRC" "$SRC/cve97935.c" "$OUT/dynload.o" -static-pie -o "$OUT/cve97935"
ls -l "$OUT/cve97935"
