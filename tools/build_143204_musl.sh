#!/bin/sh
# Build CVE-2026-143204 hybrid engine + helper as musl static aarch64 binaries.
# Requires: musl-gcc (musl-tools), Linux kernel UAPI headers.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/src/cve143204/src"
OUT=${1:-$ROOT/build}
mkdir -p "$OUT"
musl-gcc -O2 -std=gnu11 -I "$SRC" \
  -idirafter /usr/include -idirafter /usr/include/aarch64-linux-gnu \
  "$SRC/uar_61821.c" "$SRC/hybrid_143466.c" "$SRC/profile.c" \
  -o "$OUT/uar-hybrid" -pthread -static
musl-gcc -O2 -Wall -Wextra -o "$OUT/helper" "$SRC/umh_ksu_helper.c" -static
ls -l "$OUT/uar-hybrid" "$OUT/helper"
