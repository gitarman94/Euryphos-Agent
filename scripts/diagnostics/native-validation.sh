#!/usr/bin/env bash
# Diagnostic execution only: no merge, deployment or policy acceptance.
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
phase="${1:-core}"
case "$phase" in core|scanner-regressions|scanner-evaluate|authoritative|live) ;; *) exit 2 ;; esac
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]]
[[ "$(go version)" == 'go version go1.27.5 linux/amd64' ]]
for tool in bash python3 jq git timeout sha256sum stat flock ln curl tar; do command -v "$tool" >/dev/null; done
export GOFLAGS=-mod=readonly GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
export GOOS=linux GOARCH=amd64 PYTHONDONTWRITEBYTECODE=1
[[ "$(go env GOSUMDB)" != off ]]
EVIDENCE="$(mktemp -d "${RUNNER_TEMP:?}/native-$phase.XXXXXXXX")"
export EVIDENCE
echo "Evidence: $EVIDENCE"
printf 'name\tstartedUTC\tendedUTC\texit\touterSeconds\tdeadline\n' > "$EVIDENCE/results.tsv"
source "$ROOT/scripts/diagnostics/record-command.sh"
failed=0
run_check() { if record_command "$@"; then :; else failed=1; fi; }
finish() {
  local status=$?
  trap - EXIT
  if ! (cd "$ROOT" && sha256sum --check "$EVIDENCE/source.sha256") > "$EVIDENCE/integrity-after.txt" 2>&1; then status=1; fi
  [[ "$failed" == 0 ]] || status=1
  grep -H -E -- '--- (SKIP|FAIL|PASS):' "$EVIDENCE/"*.stdout > "$EVIDENCE/test-events.txt" || true
  printf 'Phase: %s\nExit: %s\nTEST DIAGNOSTICS ONLY: no license/package, review, host or security-gate acceptance.\n' "$phase" "$status" > "$EVIDENCE/RESULT.txt"
  (cd "$EVIDENCE" && find . -type f ! -name EVIDENCE.sha256 -print0 | sort -z | xargs -0 sha256sum > EVIDENCE.sha256)
  cat "$EVIDENCE/RESULT.txt"
  exit "$status"
}
cd "$ROOT"
git ls-files -z | xargs -0 sha256sum > "$EVIDENCE/source.sha256"
trap finish EXIT
record_command inputs "$ROOT" 30 sha256sum --check scripts/diagnostics/INPUTS.sha256
base="$(jq -er .baseSHA scripts/diagnostics/SOURCE-INFO.json)"
scope="$(jq -er .scope scripts/diagnostics/SOURCE-INFO.json)"
git diff --exit-code "$base" -- go.mod go.sum
[[ -z "$(git status --porcelain --untracked-files=all)" ]]
cp scripts/diagnostics/SOURCE-INFO.json "$EVIDENCE/"
{
  date -u +%Y-%m-%dT%H:%M:%SZ
  git rev-parse HEAD
  git diff --stat "$base"
  uname -a
  cat /etc/os-release
  id
  go version
  go env GOOS GOARCH GOVERSION GOFLAGS GOWORK GOTOOLCHAIN CGO_ENABLED GOSUMDB
  python3 --version
  jq --version
  stat -f -c 'source filesystem: %T' "$ROOT"
} > "$EVIDENCE/environment.txt" 2>&1
record_command recorder-selftest "$ROOT" 30 bash scripts/diagnostics/test-record-command.sh
record_command filesystem "$ROOT" 30 bash -c '
  set -Eeuo pipefail
  d="$(mktemp -d "$1/fs.XXXXXXXX")"
  printf untouched > "$d/file"; chmod 0600 "$d/file"
  [[ "$(stat -c %a "$d/file")" == 600 ]]
  ln "$d/file" "$d/hard"; [[ "$(stat -c %h "$d/file")" == 2 ]]
  ln -s file "$d/sym"; [[ "$(cat "$d/sym")" == untouched ]]
  exec 9<> "$d/file"; flock -n 9
  if flock -n "$d/file" true; then exit 1; fi
  exec 9>&-; flock -n "$d/file" true
' probe "$EVIDENCE"
case "$phase" in
  core)
    if [[ "$scope" == server-crl ]]; then
      run_check crl-repeat "$ROOT" 600 go test ./internal/pki -run 'TestProtectedStore.*CRL' -count=10 -timeout=5m -v
      for name in TestProtectedStoreStoresAndAtomicallyReplacesCRL TestProtectedStoreRejectsInvalidAndSymlinkedCRL TestProtectedStoreSerializesConcurrentCRLReplacement TestProtectedStoreRejectsSymlinkedCRLLockFile TestProtectedStoreCRLWriteLockRemainsExclusiveUntilClosed TestProtectedStoreCRLWriteLockRejectsUnsafeFilesWithoutMutation; do
        [[ "$(grep -c "^--- PASS: $name (" "$EVIDENCE/crl-repeat.stdout" || true)" == 10 ]] || failed=1
      done
    else
      run_check focused "$ROOT" 600 go test ./cmd/euryphos-agent -run 'TestBrokerCA|TestLoadDedicatedBrokerCA|TestAgentNATSTLS|TestNewAgentNATSTLSConfig|TestAgentStateDatabaseWithoutKey' -count=1 -timeout=2m -v
      run_check heartbeat "$ROOT" 420 go test ./cmd/euryphos-agent -run '^TestJobHeartbeatRenewsDeviceAndRunningClaimOverNATSOnly$' -count=100 -timeout=5m -v
      [[ "$(grep -c '^--- PASS: TestJobHeartbeatRenewsDeviceAndRunningClaimOverNATSOnly (' "$EVIDENCE/heartbeat.stdout" || true)" == 100 ]] || failed=1
    fi
    run_check full "$ROOT" 900 go test ./... -count=1 -timeout=5m -v
    run_check vet "$ROOT" 600 go vet ./...
    ;;
  scanner-regressions)
    run_check coverage "$ROOT" 300 python3 scripts/test-check-go-licenses-coverage.py
    run_check patterns "$ROOT" 300 python3 scripts/test-go-licenses-module-patterns.py
    run_check sbom "$ROOT" 600 bash scripts/test-ci-sbom.sh
    for n in 1 2 3; do run_check "reporting-$n" "$ROOT" 300 bash scripts/test-evaluate-go-licenses-reporting.sh; done
    run_check isolation "$ROOT" 300 bash scripts/test-evaluate-go-licenses-isolation.sh
    ;;
  scanner-evaluate)
    run_check evaluate "$ROOT" 1800 env OUTPUT_DIR="$EVIDENCE/evaluator" bash scripts/evaluate-go-licenses.sh
    ;;
  authoritative)
    run_check authoritative "$ROOT" 2100 bash scripts/ci-sbom.sh
    if [[ -d artifacts/supply-chain ]]; then cp -a artifacts/supply-chain "$EVIDENCE/authoritative-reports"; fi
    ;;
  live)
    agent="${EURYPHOS_CANDIDATE_SOURCE:?}"
    nats_dir="$EVIDENCE/nats"
    mkdir "$nats_dir"
    archive="$nats_dir/nats-server-v2.15.3-linux-amd64.tar.gz"
    record_command nats-download "$ROOT" 180 curl --fail --location --retry 3 --silent --show-error https://github.com/nats-io/nats-server/releases/download/v2.15.3/nats-server-v2.15.3-linux-amd64.tar.gz -o "$archive"
    printf '%s  %s\n' 32e18c1e78d7ef4f86e483070eef3abb2647c3d4d67e29668077c7ad81da0797 "$archive" | sha256sum --check - > "$EVIDENCE/nats-archive-check.txt"
    tar -xzf "$archive" -C "$nats_dir"
    export EURYPHOS_NATS_SERVER_BIN="$nats_dir/nats-server-v2.15.3-linux-amd64/nats-server"
    "$EURYPHOS_NATS_SERVER_BIN" --version | tee "$EVIDENCE/nats-version.txt"
    grep -Fxq 'nats-server: v2.15.3' "$EVIDENCE/nats-version.txt"
    candidate_sha="$(git -C "$agent" rev-parse HEAD)"
    [[ "$candidate_sha" == "${EURYPHOS_CANDIDATE_SHA:?}" ]]
    [[ -z "$(git -C "$agent" status --porcelain --untracked-files=all)" ]]
    package="$EVIDENCE/package"
    mkdir -p "$package/bin" "$package/scripts" "$package/deploy" "$EVIDENCE/unpacked"
    record_command agent-build "$agent" 600 go build -trimpath -ldflags "-s -w -X main.agentVersion=diagnostic-${candidate_sha:0:12}" -o "$package/bin/euryphos-agent" ./cmd/euryphos-agent
    cp "$agent/README.md" "$agent/LICENSE" "$package/"
    cp "$agent/scripts/install.sh" "$package/scripts/"
    cp "$agent/deploy/euryphos-agent.service" "$package/deploy/"
    {
      printf 'TEST CANDIDATE ONLY - NOT POLICY ACCEPTED - NOT A RELEASE\nAgent source: %s\nServer source: %s\nPlatform: linux/amd64\nWorkflow: %s/actions/runs/%s\n' "$candidate_sha" "$(git rev-parse HEAD)" "${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}" "$GITHUB_RUN_ID"
      go version
      go version -m "$package/bin/euryphos-agent"
    } > "$package/BUILD-INFO.txt"
    (cd "$package" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$EVIDENCE/euryphos-agent-${candidate_sha}-linux-amd64.tar.gz" -C "$package" .
    sha256sum "$EVIDENCE/"*.tar.gz > "$EVIDENCE/CANDIDATE.sha256"
    tar -xzf "$EVIDENCE/"euryphos-agent-*.tar.gz -C "$EVIDENCE/unpacked"
    (cd "$EVIDENCE/unpacked" && sha256sum --check SHA256SUMS)
    export EURYPHOS_AGENT_BIN="$EVIDENCE/unpacked/bin/euryphos-agent"
    record_command candidate-help "$ROOT" 30 "$EURYPHOS_AGENT_BIN" --help
    run_check agent-live "$agent" 600 go test ./cmd/euryphos-agent -run '^TestAgent(NATSBootstrapEnrollmentAgainstPinnedServer|ForceCancelResultReplaysLocalTombstoneOverPinnedNATS)$' -count=1 -timeout=5m -v
    run_check server-live "$ROOT" 900 go test ./cmd/euryphos-server -run '^TestNATS(BootstrapEndToEndWithAgentBinary|DeviceCertificateRotationControlRequestReply)$' -count=1 -timeout=10m -v
    for name in TestAgentNATSBootstrapEnrollmentAgainstPinnedServer TestAgentForceCancelResultReplaysLocalTombstoneOverPinnedNATS; do grep -q "^--- PASS: $name (" "$EVIDENCE/agent-live.stdout" || failed=1; done
    for name in TestNATSBootstrapEndToEndWithAgentBinary TestNATSDeviceCertificateRotationControlRequestReply; do grep -q "^--- PASS: $name (" "$EVIDENCE/server-live.stdout" || failed=1; done
    if grep -q -- '--- SKIP:' "$EVIDENCE/agent-live.stdout" "$EVIDENCE/server-live.stdout"; then failed=1; fi
    git -C "$agent" diff --exit-code
    ;;
esac