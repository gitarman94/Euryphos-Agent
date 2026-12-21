#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/euryphos-go-licenses-output-test.XXXXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT

expect_rejected() {
  local unsafe_output="$1"
  local label="$2"
  local log="${TMP}/rejection.log"
  if OUTPUT_DIR="$unsafe_output" bash "$ROOT/scripts/evaluate-go-licenses.sh" >"$log" 2>&1; then
    echo "Unsafe output path was accepted: $label ($unsafe_output)" >&2
    exit 1
  fi
  grep -Fq "go-licenses evaluation output" "$log" || {
    cat "$log" >&2
    echo "Unsafe output path failed for an unexpected reason: $label" >&2
    exit 1
  }
}

# The repository itself and a child path would be cataloged by "syft dir:.".
expect_rejected "$ROOT" "repository root"
expect_rejected "$ROOT/.euryphos-go-licenses-test-$$" "repository child"

# An output ancestor could make the scanner create or overwrite paths shared
# with the source checkout; reject that direction as well.
expect_rejected "$(dirname -- "$ROOT")" "repository parent"

test ! -e "$ROOT/.euryphos-go-licenses-test-$$"
echo "PASS: go-licenses diagnostic output cannot overlap the repository source tree"
