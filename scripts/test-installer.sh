#!/usr/bin/env bash
# Exercise the production Agent installer against isolated filesystem roots and
# fake systemctl/Agent binaries. No host services or /etc paths are modified.
set -Eeuo pipefail

[[ $EUID -eq 0 ]] || {
  echo "Run as root (CI invokes this through sudo)." >&2
  exit 1
}
command -v jq >/dev/null 2>&1 || {
  echo "jq is required for installer qualification tests." >&2
  exit 1
}

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TEST_ROOT="$(mktemp -d /tmp/euryphos-agent-installer-test.XXXXXX)"
trap 'rm -rf -- "$TEST_ROOT"' EXIT
BOOTSTRAP_SECRET="B$(printf 'x%.0s' {1..63})"
NATS_URL="wss://broker.example.test:443"
DEPLOYMENT_ID="qualification"
BROKER_IDENTITY="spiffe://euryphos/qualification/broker-01/nats"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

make_case() {
  local name="$1"
  local root="${TEST_ROOT}/$name"
  mkdir -p "$root/source/scripts" "$root/source/deploy" "$root/mockbin" "$root/systemd" "$root/state" "$root/etc/systemd/system"
  cp "$REPO_ROOT/scripts/install.sh" "$root/source/scripts/install.sh"
  cp "$REPO_ROOT/deploy/euryphos-agent.service" "$root/source/deploy/euryphos-agent.service"
  mkdir -p "$root/ca"
  cat > "$root/ca/broker.pem" <<'PEM'
-----BEGIN CERTIFICATE-----
RkFLRS1DQS1DRVJULUZPUi1JTlNUQUxMRVItVEVTVFM=
-----END CERTIFICATE-----
PEM

  # Redirect only the test copy's filesystem roots; production defaults remain
  # hard-coded to the documented installation locations.
  sed -i \
    -e "s|^CONFIG_DIR=\"/etc/euryphos\"$|CONFIG_DIR=\"$root/etc/euryphos\"|" \
    -e "s|^INSTALL_ROOT=\"/opt/euryphos-agent\"$|INSTALL_ROOT=\"$root/opt/euryphos-agent\"|" \
    -e "s|^UNIT_FILE=\"/etc/systemd/system/\${SERVICE_NAME}\"$|UNIT_FILE=\"$root/etc/systemd/system/\${SERVICE_NAME}\"|" \
    -e "s|\[\[ -d /run/systemd/system \]\]|[[ -d \"\${EURYPHOS_AGENT_TEST_SYSTEMD_DIR:-/run/systemd/system}\" ]]|" \
    "$root/source/scripts/install.sh"

  cat > "$root/mockbin/systemctl" <<'SYSTEMCTL'
#!/usr/bin/env bash
set -Eeuo pipefail
command_name="${1:-}"
shift || true
service="${@: -1}"
case "$command_name" in
  daemon-reload|reset-failed|status)
    exit 0
    ;;
  is-active)
    [[ -f "$EURYPHOS_AGENT_TEST_STATE/active" ]]
    ;;
  is-enabled)
    [[ -f "$EURYPHOS_AGENT_TEST_STATE/enabled" ]]
    ;;
  enable)
    : > "$EURYPHOS_AGENT_TEST_STATE/enabled"
    ;;
  disable)
    rm -f "$EURYPHOS_AGENT_TEST_STATE/enabled"
    ;;
  start|restart)
    : > "$EURYPHOS_AGENT_TEST_STATE/active"
    ;;
  stop)
    rm -f "$EURYPHOS_AGENT_TEST_STATE/active"
    ;;
  show)
    printf 'loaded\n'
    ;;
  *)
    printf 'unexpected systemctl invocation: %s %s\n' "$command_name" "$*" >&2
    exit 90
    ;;
esac
SYSTEMCTL
  chmod 0755 "$root/mockbin/systemctl"

  cat > "$root/mockbin/fake-agent" <<'AGENT'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1:-}" == "--help" ]]; then exit 0; fi
config=""
nats_bootstrap=0
enroll_once=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --config) config="$2"; shift 2 ;;
    --enroll-once) enroll_once=1; shift ;;
    --nats-bootstrap) nats_bootstrap=1; shift ;;
    *) printf 'unexpected Agent option: %s\n' "$1" >&2; exit 91 ;;
  esac
done
[[ -n "$config" && -f "$config" ]] || exit 92
[[ "$nats_bootstrap" -eq 1 && "$enroll_once" -eq 1 ]] || {
  echo "installer attempted enrollment without explicit NATS bootstrap" >&2
  exit 93
}
token_present=0
[[ -n "${EURYPHOS_AGENT_BOOTSTRAP_TOKEN:-}" ]] && token_present=1
printf 'nats-bootstrap=yes token-present=%s mode=%s\n' "$token_present" "${FAKE_AGENT_MODE:-success}" >> "$EURYPHOS_AGENT_TEST_LOG"

certificate_file="$(jq -r '.device_certificate_file // empty' "$config")"
[[ -n "$certificate_file" ]] || certificate_file="$(dirname "$config")/agent-device-cert-chain.pem"
if jq -e '(.device_id | type == "string" and length > 0) and (.device_token | type == "string" and length > 0)' "$config" >/dev/null 2>&1; then
  if [[ -s "$certificate_file" ]]; then
    # Mirrors the real resume operation: a previously published certificate is
    # validated locally and does not need another shared bootstrap secret.
    exit 0
  fi
  [[ "$token_present" -eq 1 ]] || {
    echo "missing temporary credential for pending NATS certificate issuance" >&2
    exit 94
  }
  printf 'NATS-issued test certificate\n' > "$certificate_file"
  chmod 0600 "$certificate_file"
  exit 0
fi

[[ "$token_present" -eq 1 ]] || {
  echo "missing temporary credential for initial NATS enrollment" >&2
  exit 95
}
if [[ "${FAKE_AGENT_MODE:-success}" == "fail" ]]; then
  echo "simulated NATS bootstrap outage" >&2
  exit 96
fi

config_dir="$(dirname "$config")"
device_id="3d2f1e5a-4b6c-4d8e-9f10-112233445566"
device_token="$(printf 'a%.0s' {1..64})"
key_file="$config_dir/agent-device-key.pem"
csr_file="$config_dir/agent-device.csr.pem"
jq --arg id "$device_id" --arg token "$device_token" --arg key "$key_file" --arg csr "$csr_file" --arg cert "$certificate_file" \
  '.device_id=$id | .device_token=$token | .device_private_key_file=$key | .device_csr_file=$csr | .device_certificate_file=$cert' \
  "$config" > "$config.tmp"
chmod 0600 "$config.tmp"
mv -f "$config.tmp" "$config"
printf 'test private key placeholder\n' > "$key_file"
printf 'test CSR placeholder\n' > "$csr_file"
chmod 0600 "$key_file" "$csr_file"

case "${FAKE_AGENT_MODE:-success}" in
  partial)
    # Simulate process loss after device allocation and local key/CSR commit,
    # but before Server-issued device certificate publication.
    exit 97
    ;;
  cert-interrupted)
    printf 'NATS-issued test certificate\n' > "$certificate_file"
    chmod 0600 "$certificate_file"
    # Simulate interruption after certificate persistence but before installer
    # receives a successful process exit.
    exit 98
    ;;
  fail)
    exit 99
    ;;
  success)
    printf 'NATS-issued test certificate\n' > "$certificate_file"
    chmod 0600 "$certificate_file"
    ;;
  *)
    exit 100
    ;;
esac
AGENT
  chmod 0755 "$root/mockbin/fake-agent"
  printf '%s\n' "$root"
}

run_install() {
  local root="$1"
  local mode="$2"
  local token="$3"
  local action="${4:-install}"
  env \
    PATH="$root/mockbin:$PATH" \
    EURYPHOS_AGENT_TEST_SYSTEMD_DIR="$root/systemd" \
    EURYPHOS_AGENT_TEST_STATE="$root/state" \
    EURYPHOS_AGENT_TEST_LOG="$root/agent-invocations.log" \
    EURYPHOS_AGENT_BINARY="$root/mockbin/fake-agent" \
    EURYPHOS_NON_INTERACTIVE=1 \
    EURYPHOS_AGENT_NATS_URL="$NATS_URL" \
    EURYPHOS_AGENT_NATS_CA_FILE="$root/ca/broker.pem" \
    EURYPHOS_AGENT_NATS_DEPLOYMENT_ID="$DEPLOYMENT_ID" \
    EURYPHOS_AGENT_NATS_BROKER_IDENTITIES="$BROKER_IDENTITY" \
    EURYPHOS_AGENT_BOOTSTRAP_TOKEN="$token" \
    FAKE_AGENT_MODE="$mode" \
    bash "$root/source/scripts/install.sh" "$action" --non-interactive
}

assert_no_legacy_server_config() {
  local config="$1"
  if jq -e 'has("server_url") or has("server_ca_file") or has("agent_api_url") or has("allow_insecure_http")' "$config" >/dev/null; then
    fail "legacy Server URL/HTTP settings remain in $config"
  fi
}

assert_no_secret_storage() {
  local root="$1"
  local secret="$2"
  local file
  for file in "$root/etc/euryphos/agent.json" "$root/etc/euryphos/agent-nats.env" \
      "$root/etc/systemd/system/euryphos-agent.service"; do
    [[ -f "$file" ]] || continue
    ! grep -Fq -- "$secret" "$file" || fail "bootstrap secret was persisted in $file"
  done
}

# The production installer accepts only the direct NATS WSS/TCP 443 endpoint.
root="$(make_case nonstandard-wss-port)"
valid_nats_url="$NATS_URL"
NATS_URL="wss://broker.example.test:8443"
if run_install "$root" success "$BOOTSTRAP_SECRET" >"$root/output.log" 2>&1; then
  fail "installer accepted a non-standard NATS WSS port"
fi
grep -Fq "Production NATS WSS URL must use TCP port 443." "$root/output.log" ||
  fail "installer rejected a non-443 endpoint for an unexpected reason"
NATS_URL="$valid_nats_url"
pass "non-443 production WSS endpoint rejected"

# Case 1: clean install is explicitly NATS bootstrap and stores no shared secret.
root="$(make_case clean)"
run_install "$root" success "$BOOTSTRAP_SECRET" >"$root/output.log" 2>&1 ||
  { cat "$root/output.log" >&2; fail "clean NATS install failed"; }
jq -e '(.device_id | length > 0) and (.device_token | length > 0)' "$root/etc/euryphos/agent.json" >/dev/null
assert_no_legacy_server_config "$root/etc/euryphos/agent.json"
[[ -s "$root/etc/euryphos/agent-device-cert-chain.pem" ]] || fail "clean install did not publish device certificate"
[[ -f "$root/state/active" && -f "$root/state/enabled" ]] || fail "clean install did not enable/start the service"
assert_no_secret_storage "$root" "$BOOTSTRAP_SECRET"
grep -Fq 'nats-bootstrap=yes token-present=1' "$root/agent-invocations.log" || fail "clean install did not invoke explicit NATS bootstrap"
pass "clean install uses NATS bootstrap and keeps the shared credential out of persistent files"

# Retired Server HTTP flags and environment variables fail closed.
root="$(make_case retired-cli-option)"
for legacy_option in --server-url --server-ca-file --agent-api-url; do
  if env PATH="$root/mockbin:$PATH" EURYPHOS_AGENT_BINARY="$root/mockbin/fake-agent" bash "$root/source/scripts/install.sh" install "$legacy_option" retired-value >"$root/output.log" 2>&1; then
    fail "installer accepted the retired $legacy_option option"
  fi
  grep -Fq "Legacy Server URL/HTTP options are retired" "$root/output.log" || fail "retired CLI option $legacy_option was rejected for an unexpected reason"
done
for legacy_env in EURYPHOS_SERVER_URL EURYPHOS_SERVER_CA_FILE EURYPHOS_AGENT_API_URL EURYPHOS_ALLOW_INSECURE_HTTP; do
  if env PATH="$root/mockbin:$PATH" EURYPHOS_AGENT_BINARY="$root/mockbin/fake-agent" "${legacy_env}=legacy-value" bash "$root/source/scripts/install.sh" install --non-interactive >"$root/env-output.log" 2>&1; then
    fail "installer accepted the retired $legacy_env environment variable"
  fi
  grep -Fq "Legacy Server URL/HTTP environment variables are retired" "$root/env-output.log" || fail "retired environment setting $legacy_env was rejected for an unexpected reason"
done
pass "all retired Server URL/HTTP CLI and environment settings fail closed"

# Start from a valid enrolled installation before exercising in-place upgrade migration.
root="$(make_case legacy-config-migration)"
run_install "$root" success "$BOOTSTRAP_SECRET" >"$root/initial-install.log" 2>&1 ||
  { cat "$root/initial-install.log" >&2; fail "legacy migration fixture initial install failed"; }

# Upgrade migrates legacy settings while preserving the device identity and other configuration.
jq '. + {server_url:"https://legacy.example.test", server_ca_file:"/legacy/ca.pem", agent_api_url:"https://legacy-api.example.test", allow_insecure_http:false}' \
  "$root/etc/euryphos/agent.json" >"$root/etc/euryphos/agent.json.tmp"
mv -f "$root/etc/euryphos/agent.json.tmp" "$root/etc/euryphos/agent.json"
run_install "$root" success "" upgrade >"$root/migration.log" 2>&1 ||
  { cat "$root/migration.log" >&2; fail "legacy config migration on upgrade failed"; }
assert_no_legacy_server_config "$root/etc/euryphos/agent.json"
jq -e '(.device_id | type == "string" and length > 0) and (.device_token | type == "string" and length > 0) and .interval_seconds == 30' "$root/etc/euryphos/agent.json" >/dev/null ||
  fail "legacy migration lost device identity or unrelated settings"
pass "upgrade strips legacy transport config while preserving enrolled identity"

# Existing configuration must never be followed when it is a symlink.
root="$(make_case legacy-config-symlink)"
run_install "$root" success "$BOOTSTRAP_SECRET" >"$root/initial-install.log" 2>&1 ||
  { cat "$root/initial-install.log" >&2; fail "symlink migration fixture initial install failed"; }
external_config="$root/etc/euryphos/external-agent.json"
jq '. + {server_url:"https://legacy.example.test"}' "$root/etc/euryphos/agent.json" >"$external_config"
chmod 0600 "$external_config"
rm -f "$root/etc/euryphos/agent.json"
ln -s "$external_config" "$root/etc/euryphos/agent.json"
if run_install "$root" success "" upgrade >"$root/symlink-migration.log" 2>&1; then
  fail "installer followed and rewrote a symlinked Agent configuration"
fi
grep -Fq "Existing Agent configuration is a symbolic link" "$root/symlink-migration.log" ||
  fail "symlinked Agent configuration was rejected for an unexpected reason"
[[ -L "$root/etc/euryphos/agent.json" ]] || fail "installer replaced the symlinked config path"
jq -e 'has("server_url")' "$external_config" >/dev/null ||
  fail "installer modified the external configuration target while rejecting the symlink"
pass "legacy config migration rejects symlink paths without following or modifying the target"

# The protected configuration directory itself must not be a symlink.
root="$(make_case legacy-config-directory-symlink)"
run_install "$root" success "$BOOTSTRAP_SECRET" >"$root/initial-install.log" 2>&1 ||
  { cat "$root/initial-install.log" >&2; fail "directory-symlink fixture initial install failed"; }
external_dir="$root/etc/external-euryphos"
mv "$root/etc/euryphos" "$external_dir"
# Remove the prior install's settings file so a later appearance proves that
# the attempted upgrade wrote through the symlinked directory.
rm -f "$external_dir/agent-nats.env"
ln -s "$external_dir" "$root/etc/euryphos"
if run_install "$root" success "" upgrade >"$root/directory-symlink.log" 2>&1; then
  fail "installer wrote through a symlinked Agent configuration directory"
fi
grep -Fq "Agent configuration directory is a symbolic link" "$root/directory-symlink.log" ||
  fail "symlinked Agent configuration directory was rejected for an unexpected reason"
[[ -L "$root/etc/euryphos" ]] || fail "installer replaced the symlinked configuration directory"
[[ ! -e "$external_dir/agent-nats.env" ]] ||
  fail "installer wrote NATS configuration through the symlinked directory"
pass "installer rejects a symlinked configuration directory before writing through it"

# Case 2: a NATS/bootstrap failure must stop installation before service start.
root="$(make_case nats-failure)"
if run_install "$root" fail "$BOOTSTRAP_SECRET" >"$root/output.log" 2>&1; then
  fail "simulated NATS failure unexpectedly produced a successful install"
fi
[[ ! -f "$root/state/active" && ! -f "$root/state/enabled" ]] || fail "service was enabled/started after NATS enrollment failure"
[[ ! -e "$root/opt/euryphos-agent/current" ]] || fail "failed initial install left a live current-version link"
grep -Fq 'nats-bootstrap=yes token-present=1' "$root/agent-invocations.log" || fail "failure case did not attempt NATS bootstrap"
pass "NATS bootstrap failure is fail-closed; Agent service is not enabled or started"

# Case 3: recover after device allocation/key+CSR persistence but before cert issuance.
root="$(make_case cert-missing-interruption)"
if run_install "$root" partial "$BOOTSTRAP_SECRET" >"$root/first.log" 2>&1; then
  fail "simulated pre-certificate interruption unexpectedly succeeded"
fi
[[ ! -f "$root/state/active" && ! -f "$root/state/enabled" ]] || fail "interrupted install started the Agent service"
jq -e '(.device_id | length > 0) and (.device_token | length > 0)' "$root/etc/euryphos/agent.json" >/dev/null
[[ ! -e "$root/etc/euryphos/agent-device-cert-chain.pem" ]] || fail "partial case unexpectedly contains a device certificate"
sleep 1
run_install "$root" success "$BOOTSTRAP_SECRET" >"$root/retry.log" 2>&1 ||
  { cat "$root/retry.log" >&2; fail "NATS certificate issuance retry failed"; }
[[ -s "$root/etc/euryphos/agent-device-cert-chain.pem" ]] || fail "retry did not publish the missing device certificate"
[[ -f "$root/state/active" && -f "$root/state/enabled" ]] || fail "retry did not start the Agent service"
assert_no_secret_storage "$root" "$BOOTSTRAP_SECRET"
pass "interrupted enrollment resumes the saved device identity and issues its certificate over NATS"

# Case 4: recover after certificate persistence but before installer completion;
# the already-issued certificate is validated locally with no shared secret.
root="$(make_case cert-published-interruption)"
if run_install "$root" cert-interrupted "$BOOTSTRAP_SECRET" >"$root/first.log" 2>&1; then
  fail "simulated post-certificate interruption unexpectedly succeeded"
fi
[[ -s "$root/etc/euryphos/agent-device-cert-chain.pem" ]] || fail "interruption did not preserve the issued certificate"
sleep 1
run_install "$root" success "" >"$root/retry.log" 2>&1 ||
  { cat "$root/retry.log" >&2; fail "local certificate recovery without bootstrap secret failed"; }
[[ -f "$root/state/active" && -f "$root/state/enabled" ]] || fail "certificate recovery did not start the Agent service"
grep -Fq 'nats-bootstrap=yes token-present=0' "$root/agent-invocations.log" || fail "certificate recovery unnecessarily reused the shared secret"
assert_no_secret_storage "$root" "$BOOTSTRAP_SECRET"
pass "post-certificate interruption recovers locally without reusing the bootstrap credential"

pass "all Agent installer interruption and no-HTTPS-enrollment-fallback harness cases passed"
