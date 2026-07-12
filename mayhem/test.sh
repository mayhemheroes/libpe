#!/usr/bin/env bash
#
# mayhem/test.sh — RUN libpe's behavioral test oracle (built by mayhem/build.sh).
#
# Upstream libpe ships NO test suite (no make check / unit dir), so mayhem/test_libpe.c is a
# genuine behavioral known-answer oracle: it asserts parsed header/section/hash values over two
# committed sample PE files plus known-answer checks of the string/error utilities. It prints
# "RESULT passed=<P> failed=<F>" — parsed here into the required CTRF summary.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

RUNNER="$SRC/test_libpe"
if [ ! -x "$RUNNER" ]; then
  echo "test.sh: $RUNNER missing — mayhem/build.sh must build it first" >&2
  emit_ctrf "libpe-selftest" 0 1
  exit 1
fi

out="$("$RUNNER" "$SRC/mayhem/fuzz-parse/testsuite" 2>&1)"; rc=$?
printf '%s\n' "$out"

# Parse "RESULT passed=<P> failed=<F>" from the oracle. A neutered (exit-0, no output) binary
# produces no RESULT line -> counted as a failure.
line="$(printf '%s\n' "$out" | grep -m1 '^RESULT ' || true)"
if [ -z "$line" ]; then
  echo "test.sh: oracle produced no RESULT line (rc=$rc)" >&2
  emit_ctrf "libpe-selftest" 0 1
  exit 1
fi
passed="$(printf '%s' "$line" | sed -nE 's/.*passed=([0-9]+).*/\1/p')"
failed="$(printf '%s' "$line" | sed -nE 's/.*failed=([0-9]+).*/\1/p')"
emit_ctrf "libpe-selftest" "${passed:-0}" "${failed:-1}"
