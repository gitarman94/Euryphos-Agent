#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/euryphos-go-licenses-output-test.XXXXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT

# Rejection must precede even the first Go command.
mkdir "$TMP/bin"
export TEST_CALLS="$TMP/go-called"
cat > "$TMP/bin/go" <<'SH'
#!/usr/bin/env bash
printf 'unexpected Go execution\n' >> "$TEST_CALLS"
exit 99
SH
chmod +x "$TMP/bin/go"
export PATH="$TMP/bin:$PATH"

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

mkdir "$TMP/populated" "$TMP/hidden-only"
printf 'preserve prior evidence\n' > "$TMP/populated/license-inventory.json"
cp "$TMP/populated/license-inventory.json" "$TMP/original"
printf 'hidden evidence\n' > "$TMP/hidden-only/.previous-run"
expect_rejected "$TMP/populated" "populated directory"
expect_rejected "$TMP/hidden-only" "hidden-only directory"
expect_rejected "$TMP/original" "regular file"
cmp "$TMP/original" "$TMP/populated/license-inventory.json"
[[ "$(find "$TMP/populated" -mindepth 1 | wc -l)" -eq 1 ]]
test ! -e "$TEST_CALLS"
test ! -e "$ROOT/.euryphos-go-licenses-test-$$"
echo "PASS: diagnostic output rejects source overlap and populated paths before tool execution"
