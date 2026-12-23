#!/usr/bin/env bash
set -Eeuo pipefail
trap 'status=$?; printf "FAIL: reporting test line %s: %s (exit %s)\\n" "$LINENO" "$BASH_COMMAND" "$status" >&2; exit "$status"' ERR

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/euryphos-go-licenses-reporting-test.XXXXXXXX")"
trap 'rm -rf -- "$TMP"' EXIT

# Exercise the production driver without downloading tools or changing the
# repository. Tool doubles simulate package, scanner and coverage failures.
fixture="$TMP/source with spaces"
mkdir -p "$fixture/scripts" "$TMP/bin"
cp "$ROOT/scripts/evaluate-go-licenses.sh" "$fixture/scripts/"
export TEST_SOURCE="$fixture"
export TEST_TOOLS="$TMP/bin"
export TEST_CALLS="$TMP/calls"
export PATH="$TEST_TOOLS:$PATH"

cat > "$TEST_TOOLS/go" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
case "$1" in
  env) printf '%s\n' "$TEST_SOURCE/cache" ;;
  install)
    printf 'install\n' >> "$TEST_CALLS"
    grep -Fq 'Evaluation state: in-progress' "$(dirname -- "$GOBIN")/../evaluation-summary.txt"
    if grep -Fq 'Evaluation result:' "$(dirname -- "$GOBIN")/../evaluation-summary.txt"; then exit 94; fi
    if [[ "$TEST_FAILURE" == install ]]; then
      echo 'simulated scanner installation failure' >&2
      exit 28
    fi
    if [[ "$TEST_FAILURE" == interrupted ]]; then
      kill -TERM "$PPID"
      exit 143
    fi
    mkdir -p "$GOBIN" "$GOMODCACHE/github.com/google/go-licenses/v2@v2.0.1"
    printf 'module github.com/google/go-licenses/v2\n' > "$GOMODCACHE/github.com/google/go-licenses/v2@v2.0.1/go.mod"
    cp "$TEST_TOOLS/scanner" "$GOBIN/go-licenses"
    ;;
  version)
    printf 'mod\tgithub.com/google/go-licenses/v2\tv2.0.1\th1:test\n'
    ;;
  list)
    [[ "$2" == "-mod=readonly" ]] || exit 90
    name=go-licenses
    [[ "$PWD" != "$TEST_SOURCE" ]] || name=agent
    printf '%s %s %s\n' "$name" "$GOOS" "$3" >> "$TEST_CALLS"
    if [[ "$3" == "-m" ]]; then
      if [[ "$TEST_FAILURE" == module && "$name" == agent && "$GOOS" == linux ]]; then
        echo 'simulated selected-module inventory failure' >&2
        exit 22
      fi
      printf '{"Path":"example.com/dependency","Version":"v1.0.0"}\n'
    else
      if [[ "$TEST_FAILURE" == package && "$name" == agent && "$GOOS" == windows ]]; then
        echo 'simulated package inventory failure' >&2
        exit 23
      fi
      printf '{"ImportPath":"example.com/dependency/pkg"}\n'
    fi
    ;;
  *) exit 91 ;;
esac
SH

cat > "$TEST_TOOLS/scanner" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$GOFLAGS" == *-mod=readonly* ]] || exit 92
name=go-licenses
[[ "$PWD" != "$TEST_SOURCE" ]] || name=agent
if [[ " $* " == *" --include_tests "* ]]; then
  [[ "$name" == agent ]] || exit 93
  printf '%s %s/%s project-tests\n' "$name" "$GOOS" "$GOARCH" >> "$TEST_CALLS"
else
  printf '%s %s/%s dependency-modules\n' "$name" "$GOOS" "$GOARCH" >> "$TEST_CALLS"
fi
if [[ "$TEST_FAILURE" == scanner && "$name" == agent && "$GOOS" == linux ]]; then
  echo 'simulated scanner package-load failure' >&2
  exit 24
fi
if [[ "$TEST_FAILURE" == scanner-self && "$name" == go-licenses && "$GOOS" == darwin ]]; then
  echo 'simulated scanner dependency-load failure' >&2
  exit 25
fi
printf 'example.com/dependency/pkg,,MIT\\n'
SH

cat > "$TEST_TOOLS/python3" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
case "$1" in
  */go-licenses-module-patterns.py)
    if [[ "$TEST_FAILURE" == patterns && "$*" == *reports/agent/windows/amd64/modules.jsonl* ]]; then
      echo 'simulated module pattern failure' >&2
      exit 27
    fi
    printf 'example.com/dependency/...\n' > "$5"
    ;;
  */check-go-licenses-coverage.py)
    printf '%s\n' "$*" >> "$TEST_CALLS"
    if [[ "$TEST_FAILURE" == coverage && "$*" == *reports/agent/modules.jsonl* ]]; then
      echo 'simulated uncovered module' >&2
      exit 26
    fi
    if [[ "$TEST_FAILURE" == empty-coverage && "$*" == *reports/agent/modules.jsonl* ]]; then
      exit 0
    fi
    while [[ "$1" != --output ]]; do shift; done
    printf '{"status":"candidate-scan-pass-not-authorized"}\n' > "$2"
    ;;
  *) exit 93 ;;
esac
SH

cat > "$TEST_TOOLS/jq" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '{"Path":"example.com/dependency","Version":"v1.0.0"}\n'
SH
chmod +x "$TEST_TOOLS/"*

run_evaluation() {
  if OUTPUT_DIR="$output" bash "$fixture/scripts/evaluate-go-licenses.sh" > "$log" 2>&1; then
    status=0
  else
    status=$?
  fi
}

for failure in module package patterns scanner scanner-self coverage empty-coverage none; do
  export TEST_FAILURE="$failure"
  : > "$TEST_CALLS"
  output="$TMP/output-$failure"
  log="$TMP/$failure.log"
  run_evaluation
  if [[ "$failure" == none ]]; then
    [[ "$status" -eq 0 ]] || { cat "$TMP/$failure.log" >&2; exit 1; }
  else
    [[ "$status" -ne 0 ]] || { echo "Failure was masked: $failure" >&2; exit 1; }
  fi
  for name in agent go-licenses; do
    candidate_status=0
    if [[ "$name" == agent && "$failure" != none && "$failure" != scanner-self ]]; then
      candidate_status=1
      [[ "$failure" != coverage ]] || candidate_status=26
    elif [[ "$name" == go-licenses && "$failure" == scanner-self ]]; then
      candidate_status=1
    fi
    grep -Fxq "Candidate $name exit status: $candidate_status" "$output/evaluation-summary.txt"
    : > "$TMP/expected-status.tsv"
    : > "$TMP/expected-targets.txt"
    for target in linux/amd64 windows/amd64 darwin/arm64; do
      target_status=0
      case "$failure/$name/$target" in
        module/agent/linux/amd64) target_status=22 ;;
        package/agent/windows/amd64) target_status=23 ;;
        scanner/agent/linux/amd64) target_status=24 ;;
        scanner-self/go-licenses/darwin/arm64) target_status=25 ;;
        patterns/agent/windows/amd64) target_status=27 ;;
      esac
      printf '%s\t%s\n' "$target" "$target_status" >> "$TMP/expected-status.tsv"
      if [[ "$target_status" -eq 0 ]]; then
        printf '%s\n' "$target" >> "$TMP/expected-targets.txt"
        test -s "$output/reports/$name/$target/packages.jsonl"
        test -s "$output/reports/$name/$target/combined-inventory.jsonl"
        test -s "$output/reports/$name/$target/module-package-patterns.txt"
        test -s "$output/reports/$name/$target/licenses.csv"
        test -f "$output/reports/$name/$target/project-licenses.csv"
        test -f "$output/reports/$name/$target/dependency-licenses.csv"
        test -f "$output/reports/$name/$target/go-licenses.stderr"
      fi
      if [[ "$failure" != module || "$name" != agent || "$target" != linux/amd64 ]]; then
        test -s "$output/reports/$name/$target/modules.jsonl"
      fi
      grep -Fq "$name ${target%/*} -m" "$TEST_CALLS"
      test -s "$output/reports/$name/${target%/*}-${target#*/}.log"
    done
    cmp "$TMP/expected-status.tsv" "$output/reports/$name/scan-status.tsv"
    cmp "$TMP/expected-targets.txt" "$output/reports/$name/targets.txt"
    if [[ "$candidate_status" -eq 0 ]]; then
      test -s "$output/reports/$name/license-inventory.json"
      test -s "$output/reports/$name/all-packages.jsonl"
      test -s "$output/reports/$name/modules.jsonl"
    else
      test ! -e "$output/reports/$name/license-inventory.json"
    fi
  done
  grep -Fxq "Exit status: $status" "$output/evaluation-summary.txt"
  result=failed
  [[ "$status" -ne 0 ]] || result=completed-not-authorized
  grep -Fxq "Evaluation result: $result" "$output/evaluation-summary.txt"
  case "$failure" in
    module)
      grep -Fq $'linux/amd64\t22' "$output/reports/agent/scan-status.tsv"
      grep -Fq 'simulated selected-module inventory failure' "$output/reports/agent/linux-amd64.log"
      if grep -Fq 'agent linux scanner' "$TEST_CALLS"; then exit 1; fi
      ;;
    package)
      grep -Fq $'windows/amd64\t23' "$output/reports/agent/scan-status.tsv"
      grep -Fq 'simulated package inventory failure' "$output/reports/agent/windows-amd64.log"
      if grep -Fq 'reports/agent/modules.jsonl' "$TEST_CALLS"; then exit 1; fi
      ;;
    scanner)
      grep -Fq $'linux/amd64\t24' "$output/reports/agent/scan-status.tsv"
      grep -Fq 'simulated scanner package-load failure' "$output/reports/agent/linux/amd64/project-go-licenses.stderr"
      if grep -Fq 'reports/agent/modules.jsonl' "$TEST_CALLS"; then exit 1; fi
      ;;
    patterns)
      grep -Fq $'windows/amd64\t27' "$output/reports/agent/scan-status.tsv"
      if grep -Fq 'agent windows scanner' "$TEST_CALLS"; then exit 1; fi
      ;;
    scanner-self)
      grep -Fq $'darwin/arm64\t25' "$output/reports/go-licenses/scan-status.tsv"
      grep -Fq 'Candidate go-licenses exit status: 1' "$output/evaluation-summary.txt"
      ;;
    coverage)
      grep -Fq 'Candidate agent exit status: 26' "$output/evaluation-summary.txt"
      grep -Fq 'simulated uncovered module' "$output/reports/agent.log"
      ;;
    none)
      grep -Fq 'Candidate agent exit status: 0' "$output/evaluation-summary.txt"
      grep -Fq 'Candidate go-licenses exit status: 0' "$output/evaluation-summary.txt"
      [[ "$(wc -l < "$output/reports/agent/targets.txt")" -eq 3 ]]
      for target_os in linux windows darwin; do
        target_arch=amd64
        [[ "$target_os" != darwin ]] || target_arch=arm64
        grep -Fxq "agent ${target_os}/${target_arch} project-tests" "$TEST_CALLS" || {
          echo "Missing Agent project test scan for ${target_os}/${target_arch}; scanner calls were:" >&2
          cat "$TEST_CALLS" >&2
          exit 1
        }
        grep -Fxq "agent ${target_os}/${target_arch} dependency-modules" "$TEST_CALLS"
        grep -Fxq "go-licenses ${target_os}/${target_arch} dependency-modules" "$TEST_CALLS"
        if grep -Fxq "go-licenses ${target_os}/${target_arch} project-tests" "$TEST_CALLS"; then
          echo "Scanner's own test packages must not be part of its dependency audit" >&2
          exit 1
        fi
      done
      ;;
  esac
done

# A populated directory is preserved byte-for-byte, not cleaned or reused.
output="$TMP/output-none"
(cd "$output" && find . -type f -exec sha256sum {} + | sort) > "$TMP/before.sha256"
export TEST_FAILURE=module
: > "$TEST_CALLS"
log="$TMP/reused.log"
run_evaluation
[[ "$status" -ne 0 ]]
grep -Fq 'must be a new or empty directory' "$log"
test ! -s "$TEST_CALLS"
(cd "$output" && find . -type f -exec sha256sum {} + | sort) > "$TMP/after.sha256"
cmp "$TMP/before.sha256" "$TMP/after.sha256"

# The same failure in a fresh directory must produce only current evidence.
output="$TMP/fresh-after-reuse"
log="$TMP/fresh-after-reuse.log"
run_evaluation
[[ "$status" -ne 0 ]]
grep -Fxq $'linux/amd64\t22' "$output/reports/agent/scan-status.tsv"
test ! -e "$output/reports/agent/license-inventory.json"
test -s "$output/reports/go-licenses/license-inventory.json"

for failure in install interrupted; do
  export TEST_FAILURE="$failure"
  : > "$TEST_CALLS"
  output="$TMP/output-$failure"
  log="$TMP/$failure.log"
  run_evaluation
  expected=28
  [[ "$failure" != interrupted ]] || expected=143
  [[ "$status" -eq "$expected" ]] || { cat "$log" >&2; exit 1; }
  grep -Fxq 'Evaluation result: failed' "$output/evaluation-summary.txt"
  grep -Fxq "Exit status: $expected" "$output/evaluation-summary.txt"
  grep -Fxq 'Existing Syft/Grant gate: unchanged and remains authoritative.' "$output/evaluation-summary.txt"
  test -f "$output/tools/install.log"
  if [[ "$failure" == install ]]; then
    grep -Fq 'simulated scanner installation failure' "$output/tools/install.log"
  fi
  test ! -e "$output/reports/agent"
  test ! -e "$output/scanner-binary.sha256"
  [[ "$(cat "$TEST_CALLS")" == install ]]
done

# An explicit empty directory is accepted; implicit runs get different roots.
export TEST_FAILURE=none
output="$TMP/empty-output"
mkdir "$output"
log="$TMP/empty-output.log"
run_evaluation
[[ "$status" -eq 0 ]]
mkdir "$TMP/default-runs"
for run in 1 2; do
  OUTPUT_DIR='' RUNNER_TEMP="$TMP/default-runs" bash "$fixture/scripts/evaluate-go-licenses.sh" > "$TMP/default-$run.log" 2>&1
done
[[ "$(find "$TMP/default-runs" -mindepth 1 -maxdepth 1 -type d | wc -l)" -eq 2 ]]
for output in "$TMP/default-runs/"*; do
  grep -Fxq 'Evaluation result: completed-not-authorized' "$output/evaluation-summary.txt"
  test -s "$output/reports/agent/license-inventory.json"
  test -s "$output/reports/go-licenses/license-inventory.json"
done

# Force both invocations past the empty-directory check before either can claim
# the summary. A start-time race alone could exercise only populated rejection.
export TEST_REAL_FIND="$(command -v find)"
export TEST_RACE_OUTPUT="$TMP/concurrent-output"
export TEST_RACE_GATE="$TMP/concurrent-gate"
mkdir "$TMP/race-bin" "$TEST_RACE_OUTPUT" "$TEST_RACE_GATE"
cat > "$TMP/race-bin/find" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$1" == "$TEST_RACE_OUTPUT" ]]; then
  existing_output="$("$TEST_REAL_FIND" "$@")"
  [[ -z "$existing_output" ]] || exit 95
  : > "$TEST_RACE_GATE/ready-$TEST_RACER"
  for ((attempt = 0; attempt < 200; attempt++)); do
    if [[ -f "$TEST_RACE_GATE/ready-one" && -f "$TEST_RACE_GATE/ready-two" ]]; then
      exit 0
    fi
    sleep 0.05
  done
  echo 'Timed out synchronizing the concurrent output checks' >&2
  exit 96
fi
exec "$TEST_REAL_FIND" "$@"
SH
chmod +x "$TMP/race-bin/find"
: > "$TEST_CALLS"
PATH="$TMP/race-bin:$PATH" TEST_RACER=one OUTPUT_DIR="$TEST_RACE_OUTPUT" \
  bash "$fixture/scripts/evaluate-go-licenses.sh" > "$TMP/concurrent-one.log" 2>&1 &
first_pid=$!
PATH="$TMP/race-bin:$PATH" TEST_RACER=two OUTPUT_DIR="$TEST_RACE_OUTPUT" \
  bash "$fixture/scripts/evaluate-go-licenses.sh" > "$TMP/concurrent-two.log" 2>&1 &
second_pid=$!
if wait "$first_pid"; then
  first_status=0
else
  first_status=$?
fi
if wait "$second_pid"; then
  second_status=0
else
  second_status=$?
fi
if [[ "$first_status" -eq 0 && "$second_status" -ne 0 ]]; then
  rejected_log="$TMP/concurrent-two.log"
elif [[ "$second_status" -eq 0 && "$first_status" -ne 0 ]]; then
  rejected_log="$TMP/concurrent-one.log"
else
  cat "$TMP/concurrent-one.log" "$TMP/concurrent-two.log" >&2
  echo "Expected exactly one concurrent evaluator to succeed: $first_status/$second_status" >&2
  exit 1
fi
test -f "$TEST_RACE_GATE/ready-one"
test -f "$TEST_RACE_GATE/ready-two"
grep -Fq 'evaluation-summary.txt' "$rejected_log"
[[ "$(grep -Fxc install "$TEST_CALLS")" -eq 1 ]]
summary="$TEST_RACE_OUTPUT/evaluation-summary.txt"
[[ "$(grep -c '^Candidate scanner:' "$summary")" -eq 1 ]]
[[ "$(grep -c '^Evaluation result:' "$summary")" -eq 1 ]]
[[ "$(grep -c '^Exit status:' "$summary")" -eq 1 ]]
grep -Fxq 'Evaluation result: completed-not-authorized' "$summary"
grep -Fxq 'Exit status: 0' "$summary"
for name in agent go-licenses; do
  grep -Fxq "Candidate $name exit status: 0" "$summary"
  test -s "$TEST_RACE_OUTPUT/reports/$name/license-inventory.json"
  cmp "$TMP/output-none/reports/$name/scan-status.tsv" "$TEST_RACE_OUTPUT/reports/$name/scan-status.tsv"
done

echo 'PASS: complete fail-closed diagnostics, immutable prior evidence, setup failures, interruption, unique output roots and exclusive concurrent claim'
