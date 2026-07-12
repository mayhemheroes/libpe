#!/usr/bin/env bash
#
# mayhem/build.sh — build the libpe fuzz harness (+ standalone reproducer) and the project's
# behavioral test oracle.
#
# libpe is a self-contained C99 library (OpenSSL is its only external dep, provided by the base via
# libssl-dev). Its normal `make` builds a shared object; for fuzzing we compile the library sources
# ourselves into a single sanitized+coverage-instrumented static archive so libFuzzer is
# coverage-guided over the LIBRARY code (not just the harness) and ASan/UBSan see the parsed code.
set -euo pipefail

# clang rejects an empty SOURCE_DATE_EPOCH — unset rather than pass "".
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build contract from the base image (override-able). SANITIZER_FLAGS uses `=` so an explicit empty
# value (the sanitizer off-switch) is honored; DEBUG_FLAGS carries DWARF<4 independently.
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
# SanitizerCoverage for the LIBRARY so libFuzzer is coverage-guided on libpe itself (ASan/UBSan add
# NO coverage). -fsanitize=fuzzer-no-link instruments without pulling in the libFuzzer main, so the
# archive links into BOTH the fuzzer (with the engine) and the standalone reproducer (without).
: "${FUZZ_COV:=-fsanitize=fuzzer-no-link}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE STANDALONE_FUZZ_MAIN FUZZ_COV MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

CPPDEFS="-D_GNU_SOURCE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2"
INCS="-I. -Iinclude"
LIB_SRCS="error.c exports.c hashes.c imports.c misc.c pe.c resources.c utils.c"
LIB_SRCS="$LIB_SRCS $(ls libfuzzy/*.c) $(ls libudis86/*.c)"

# ---------------------------------------------------------------------------
# 1) Build libpe as a SANITIZED + coverage-instrumented static archive.
# ---------------------------------------------------------------------------
BUILD=/tmp/libpe-build
rm -rf "$BUILD"; mkdir -p "$BUILD"
objs=()
for src in $LIB_SRCS; do
  obj="$BUILD/$(echo "$src" | tr '/' '_').o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_COV $CPPDEFS $INCS -std=gnu99 -fPIC -c "$src" -o "$obj"
  objs+=("$obj")
done
rm -f "$BUILD/libpe_sanitized.a"
llvm-ar rcs "$BUILD/libpe_sanitized.a" "${objs[@]}"

# ---------------------------------------------------------------------------
# 2) Fuzz harness (target: fuzz-parse) + standalone reproducer.
# ---------------------------------------------------------------------------
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $INCS \
    mayhem/fuzz_lib.cpp "$BUILD/libpe_sanitized.a" -lssl -lcrypto -lm -o "$SRC/fuzz-parse"

# Standalone: compile the LLVM run-once driver as a C object first (it references
# LLVMFuzzerTestOneInput with C linkage; clang++ would mangle the ref).
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$BUILD/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $INCS \
    mayhem/fuzz_lib.cpp "$BUILD/standalone_main.o" "$BUILD/libpe_sanitized.a" -lssl -lcrypto -lm \
    -o "$SRC/fuzz-parse-standalone"

# ---------------------------------------------------------------------------
# 3) Behavioral test oracle — built with the project's NORMAL flags (a clean, un-sanitized build) so
#    mayhem/test.sh only RUNS it. $COVERAGE_FLAGS is appended (empty by default, no effect).
# ---------------------------------------------------------------------------
TBUILD=/tmp/libpe-testbuild
rm -rf "$TBUILD"; mkdir -p "$TBUILD"
tobjs=()
for src in $LIB_SRCS; do
  obj="$TBUILD/$(echo "$src" | tr '/' '_').o"
  $CC -O2 $DEBUG_FLAGS $COVERAGE_FLAGS $CPPDEFS $INCS -std=gnu99 -fPIC -c "$src" -o "$obj"
  tobjs+=("$obj")
done
$CC -O2 $DEBUG_FLAGS $COVERAGE_FLAGS $INCS \
    mayhem/test_libpe.c "${tobjs[@]}" -lssl -lcrypto -lm -o "$SRC/test_libpe"

echo "[build] done: $SRC/fuzz-parse $SRC/fuzz-parse-standalone $SRC/test_libpe"
