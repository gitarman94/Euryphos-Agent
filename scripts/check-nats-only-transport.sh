#!/usr/bin/env bash
# Enforce the NATS-only Agent-to-Server transport invariant across production
# Agent code and the Linux installer. Test files may use httptest for local
# fixtures; production Agent code must not contain an HTTP client/request path.
set -Eeuo pipefail

REPO_ROOT="${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)}"
AGENT_SOURCE="${REPO_ROOT}/cmd/euryphos-agent"
MAIN_GO="${AGENT_SOURCE}/main.go"
NATS_TRANSPORT="${AGENT_SOURCE}/nats_transport.go"
INSTALLER="${REPO_ROOT}/scripts/install.sh"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$*"
}

[[ -d "$AGENT_SOURCE" ]] || fail "Agent source directory is missing: $AGENT_SOURCE"
[[ -f "$MAIN_GO" && -f "$NATS_TRANSPORT" && -f "$INSTALLER" ]] ||
  fail "required Agent source or installer files are missing"

mapfile -d '' production_go_files < <(
  find "$REPO_ROOT" -type f -name '*.go' ! -name '*_test.go' \
    ! -path "$REPO_ROOT/.git/*" ! -path "$REPO_ROOT/vendor/*" -print0
)
(( ${#production_go_files[@]} > 0 )) || fail "no production Agent Go source files were found"

assert_no_match() {
  local description="$1"
  local pattern="$2"
  shift 2

  local matches status
  set +e
  matches="$(grep -nE -- "$pattern" "$@" 2>&1)"
  status=$?
  set -e

  case "$status" in
    0) fail "$description is present in production source:\n$matches" ;;
    1) pass "$description absent" ;;
    *) fail "could not complete source scan for $description (grep exit $status):\n$matches" ;;
  esac
}

# No Agent production file may define the old Server URL/API URL, trust-file or
# insecure-HTTP configuration surface, or construct an HTTP client/request.
assert_no_match   "retired Agent HTTPS configuration and request symbols"   '(^|[^[:alnum:]_])(ServerURL|AgentAPIURL|ServerCAFile|AllowInsecureHTTP|validateServerURL|newHTTPClient|newHTTPClientWithRoots|newHTTPClientWithCAFile|newDeviceMTLSHTTPClient|requestBase)([^[:alnum:]_]|$)'   "${production_go_files[@]}"

assert_no_match   "net/http imports in production Agent code" '"net/http"'   "${production_go_files[@]}"

assert_no_match   "outbound HTTP client/request APIs"   'http\.(Client|NewRequest|NewRequestWithContext|DefaultClient|Post|PostForm|Get|Head|Put|Delete)([^[:alnum:]_]|$)'   "${production_go_files[@]}"

# A legacy setting may be recognized only to reject it or remove it during
# upgrade. It must not be emitted into the resulting Agent configuration.
grep -Fq 'Legacy Server URL/HTTP options are retired' "$INSTALLER" ||
  fail "installer no longer rejects retired Server URL/HTTP options"
grep -Fq 'Legacy Server URL/HTTP environment variables are retired' "$INSTALLER" ||
  fail "installer no longer rejects retired Server URL/HTTP environment variables"
grep -Fq 'sanitize_existing_agent_config' "$INSTALLER" ||
  fail "installer no longer sanitizes existing Agent configuration"
grep -Fq 'del(.enrollment_token, .server_url, .server_ca_file, .agent_api_url, .allow_insecure_http)' "$INSTALLER" ||
  fail "installer upgrade migration no longer removes every retired HTTP configuration key"
assert_no_match   "retired HTTP configuration serialization keys"   '(server_url|server_ca_file|agent_api_url|allow_insecure_http)[[:space:]]*:'   "$INSTALLER"

grep -Fq 'NATS WSS bootstrap enrollment is required' "$MAIN_GO" ||
  fail "Agent enrollment no longer fails closed without NATS WSS bootstrap"
grep -Fq 'requestAgentNATSBootstrap' "$NATS_TRANSPORT" ||
  fail "NATS bootstrap request implementation is missing"
grep -Fq 'verifyAgentBrokerCertificate' "$NATS_TRANSPORT" ||
  fail "NATS broker certificate verification is missing"
grep -Fq 'tls.SecP384r1MLKEM1024' "$NATS_TRANSPORT" ||
  fail "approved hybrid TLS key-establishment group is missing"

pass "NATS-only enrollment, broker verification and hybrid TLS contract retained"
