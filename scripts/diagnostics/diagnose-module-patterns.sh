#!/usr/bin/env bash
# Readonly package-loader diagnosis; never changes dependencies or license policy.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
candidate="${1:?agent or go-licenses}"
target="${2:?GOOS/GOARCH}"
case "$candidate" in agent|go-licenses) ;; *) exit 2 ;; esac
case "$target" in linux/amd64|windows/amd64|darwin/arm64) ;; *) exit 2 ;; esac
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]]
[[ "$(go version)" == 'go version go1.27.5 linux/amd64' ]]
export GOFLAGS=-mod=readonly GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOSUMDB=sum.golang.org
export PYTHONDONTWRITEBYTECODE=1
EVIDENCE="$(mktemp -d "${RUNNER_TEMP:?}/patterns-$candidate-${target%/*}.XXXXXXXX")"
printf 'Evidence: %s\n' "$EVIDENCE"
export EVIDENCE
printf 'name\tstartedUTC\tendedUTC\texit\touterSeconds\tdeadline\n' > "$EVIDENCE/results.tsv"
source "$ROOT/scripts/diagnostics/record-command.sh"
source="$ROOT"
finish() {
  local status=$?
  trap - EXIT
  (cd "$source" && sha256sum --check "$EVIDENCE/modules-before.sha256") > "$EVIDENCE/modules-after.txt" 2>&1 || status=1
  printf 'Diagnostic exit: %s\nReadonly patterns only; NOT license-gate acceptance.\n' "$status" > "$EVIDENCE/RESULT.txt"
  (cd "$EVIDENCE" && find . -type f ! -name EVIDENCE.sha256 -print0 | sort -z | xargs -0 sha256sum > EVIDENCE.sha256)
  exit "$status"
}
cd "$ROOT"
sha256sum --check scripts/diagnostics/INPUTS.sha256 > "$EVIDENCE/inputs.txt"
git rev-parse HEAD > "$EVIDENCE/source-sha.txt"
if [[ "$candidate" == go-licenses ]]; then
  export GOMODCACHE="$(mktemp -d "${RUNNER_TEMP}/pattern-module-cache.XXXXXXXX")"
  export GOBIN="$(mktemp -d "${RUNNER_TEMP}/pattern-bin.XXXXXXXX")"
  record_command scanner-install "$ROOT" 600 go install github.com/google/go-licenses/v2@v2.0.1
  go version -m "$GOBIN/go-licenses" > "$EVIDENCE/scanner-buildinfo.txt"
  sha256sum "$GOBIN/go-licenses" > "$EVIDENCE/scanner.sha256"
  source="$GOMODCACHE/github.com/google/go-licenses/v2@v2.0.1"
fi
cd "$source"
sha256sum go.mod go.sum > "$EVIDENCE/modules-before.sha256"
trap finish EXIT
export GOOS="${target%/*}" GOARCH="${target#*/}"
record_command modules "$source" 180 bash -c 'go list -mod=readonly -m -json all'
cp "$EVIDENCE/modules.stdout" "$EVIDENCE/modules.jsonl"
python3 "$ROOT/scripts/go-licenses-module-patterns.py" --modules "$EVIDENCE/modules.jsonl" --output "$EVIDENCE/patterns.txt"
printf 'index\tpattern\texit\n' > "$EVIDENCE/pattern-status.tsv"
failed=0
index=0
while IFS= read -r pattern; do
  index=$((index + 1))
  if record_command "pattern-$index" "$source" 90 go list -mod=readonly -deps -test -json=ImportPath,Error,DepsErrors,Module "$pattern"; then status=0; else status=$?; failed=1; fi
  printf '%s\t%s\t%s\n' "$index" "$pattern" "$status" >> "$EVIDENCE/pattern-status.tsv"
done < "$EVIDENCE/patterns.txt"
printf 'Candidate: %s\nTarget: %s\nPatterns: %s\nFailures: %s\n' "$candidate" "$target" "$index" "$failed" > "$EVIDENCE/summary.txt"
exit "$failed"