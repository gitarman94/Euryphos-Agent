#!/usr/bin/env bash
set -Eeuo pipefail

INSTALLER_REVISION="2026-12-08.1"
SERVICE_NAME="euryphos-agent.service"
CONFIG_DIR="/etc/euryphos"
CONFIG_FILE="${CONFIG_DIR}/agent.json"
NATS_ENV_FILE="${CONFIG_DIR}/agent-nats.env"
INSTALL_ROOT="/opt/euryphos-agent"
VERSIONS_DIR="${INSTALL_ROOT}/versions"
CURRENT_LINK="${INSTALL_ROOT}/current"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}"
# A raw GitHub invocation is supported: bootstrap a temporary source checkout
# when this script was piped to Bash or downloaded on its own. Release bundles
# already contain bin/euryphos-agent and deploy/, so they do not need this path.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
if [[ ! -f "${REPO_ROOT}/go.mod" && ! -x "${REPO_ROOT}/bin/euryphos-agent" && -z "${EURYPHOS_AGENT_BINARY:-}" ]]; then
  command -v curl >/dev/null 2>&1 || {
    printf '[Euryphos-Agent] curl is required for a command-line install. On Debian/Ubuntu, run: apt-get update && apt-get install -y ca-certificates curl\n' >&2
    exit 1
  }
  command -v tar >/dev/null 2>&1 || {
    printf '[Euryphos-Agent] tar is required to unpack the source archive.\n' >&2
    exit 1
  }
  bootstrap_dir="$(mktemp -d)"
  trap 'rm -rf "${bootstrap_dir}"' EXIT
  printf '[Euryphos-Agent] Downloading the public source archive (no Git required)...\n'
  curl -fsSL --retry 3 --retry-delay 2 \
    https://codeload.github.com/gitarman94/Euryphos-Agent/tar.gz/refs/heads/main \
    -o "${bootstrap_dir}/source.tar.gz"
  mkdir "${bootstrap_dir}/source"
  tar --no-same-owner --no-same-permissions -xzf "${bootstrap_dir}/source.tar.gz" \
    --strip-components=1 -C "${bootstrap_dir}/source"
  [[ -f "${bootstrap_dir}/source/go.mod" && -f "${bootstrap_dir}/source/deploy/euryphos-agent.service" ]] || {
    printf '[Euryphos-Agent] Downloaded source archive is incomplete.\n' >&2
    exit 1
  }
  bash "${bootstrap_dir}/source/scripts/install.sh" "$@"
  exit $?
fi
PREBUILT_BINARY=""
ENROLLMENT_BOOTSTRAP_TOKEN=""

ui() { printf '\n== %s ==\n' "$1"; }
ok() { printf '  [OK]   %s\n' "$1"; }
warn() { printf '  [WARN] %s\n' "$1" >&2; }
die() { printf '\n  [ERROR] %s\n' "$1" >&2; exit 1; }

usage() {
  cat <<'EOF'
Euryphos-Agent Linux installer

Usage:
  sudo ./scripts/install.sh install --server-url https://master.example.com \
    --nats-url wss://broker.example.com:443 --nats-ca-file /etc/euryphos/broker-ca.pem \
    --nats-deployment-id production \
    --nats-broker-identities spiffe://euryphos/production/broker-01/nats
  sudo ./scripts/install.sh upgrade
  sudo ./scripts/install.sh repair
  sudo ./scripts/install.sh uninstall
  sudo ./scripts/install.sh uninstall --purge

Actions:
  install       Configure NATS-only enrollment, install and start the Agent.
  upgrade       Build from this checkout and replace the binary; preserve credentials.
  repair        Rebuild/reinstall and ensure the service is enabled and running.
  uninstall     Remove the service and binaries; keep the agent identity/config.
  uninstall --purge
                Also delete local device identity and broker configuration.

Install options:
  --server-url URL              HTTPS Server base URL for remaining device API operations.
  --server-ca-file PATH         Optional PEM CA bundle for a private/customer HTTPS Server.
  --agent-api-url URL            Optional dedicated device mTLS API listener.
  --nats-url WSS_URL              Assigned direct NATS endpoint (wss://host:443); required.
  --nats-server-name DNS_NAME     Optional broker TLS DNS name (defaults to WSS hostname).
  --nats-ca-file PATH             Dedicated PEM trust bundle for the NATS broker; required.
  --nats-deployment-id ID         Approved deployment identity; required.
  --nats-broker-identities LIST   Comma-separated broker SPIFFE URI allowlist; required.
  --non-interactive               Fail instead of prompting when required values are missing.
  -h, --help                      Show this help.

Alternatively supply EURYPHOS_SERVER_URL, EURYPHOS_SERVER_CA_FILE,
EURYPHOS_AGENT_API_URL, EURYPHOS_AGENT_NATS_URL,
EURYPHOS_AGENT_NATS_SERVER_NAME, EURYPHOS_AGENT_NATS_CA_FILE,
EURYPHOS_AGENT_NATS_DEPLOYMENT_ID and EURYPHOS_AGENT_NATS_BROKER_IDENTITIES.
EURYPHOS_AGENT_BOOTSTRAP_TOKEN may be supplied through the environment or entered
at the hidden prompt. It is used only for one-shot NATS enrollment, never placed
in process arguments, the Agent configuration, the systemd environment file or logs.
EOF
}

require_root() {
  [[ "$EUID" -eq 0 ]] || die "Run this installer as root."
}

require_systemd() {
  command -v systemctl >/dev/null 2>&1 || die "systemctl is required."
  [[ -d /run/systemd/system ]] || die "This installer requires a running systemd host."
}

read_os_release() {
  [[ -r /etc/os-release ]] || die "/etc/os-release is missing."
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID,,}"
}

detect_prebuilt_binary() {
  if [[ -n "${EURYPHOS_AGENT_BINARY:-}" ]]; then
    [[ -x "$EURYPHOS_AGENT_BINARY" ]] || die "EURYPHOS_AGENT_BINARY is not an executable file."
    PREBUILT_BINARY="$EURYPHOS_AGENT_BINARY"
  elif [[ ! -f "${REPO_ROOT}/go.mod" && -x "${REPO_ROOT}/bin/euryphos-agent" ]]; then
    PREBUILT_BINARY="${REPO_ROOT}/bin/euryphos-agent"
  fi
}

install_build_dependencies() {
  local missing_go=0 missing_jq=0
  [[ -n "$PREBUILT_BINARY" ]] || { command -v go >/dev/null 2>&1 || missing_go=1; }
  command -v jq >/dev/null 2>&1 || missing_jq=1
  [[ "$missing_go" -eq 0 && "$missing_jq" -eq 0 ]] && return 0

  if [[ "$OS_ID" == "bazzite" ]]; then
    die "Bazzite is image-based. This installer will not layer packages onto the host. Provide Go 1.23+ for a source build or jq for a prebuilt package yourself."
  fi

  ui "Installing build prerequisites"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    local packages=(jq)
    [[ "$missing_go" -eq 0 ]] || packages+=(golang-go)
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
  elif command -v pacman >/dev/null 2>&1; then
    local packages=(jq)
    [[ "$missing_go" -eq 0 ]] || packages+=(go)
    pacman -S --needed --noconfirm "${packages[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    local packages=(jq)
    [[ "$missing_go" -eq 0 ]] || packages+=(golang)
    dnf install -y "${packages[@]}"
  else
    die "jq and, for source builds, Go 1.23+ are required. Install them with this distribution's package manager, then rerun."
  fi

  command -v jq >/dev/null 2>&1 || die "jq installation did not provide jq."
  if [[ "$missing_go" -eq 1 ]]; then
    command -v go >/dev/null 2>&1 || die "Go installation did not provide the go command."
  fi
}

check_source_and_toolchain() {
  [[ -f "${REPO_ROOT}/deploy/euryphos-agent.service" ]] ||
    die "The systemd unit file is missing from this checkout/package."
  if [[ -n "$PREBUILT_BINARY" ]]; then
    "$PREBUILT_BINARY" --help >/dev/null 2>&1 || die "Prebuilt agent binary failed its startup check."
    ok "Prebuilt agent binary validated"
    return 0
  fi
  [[ -f "${REPO_ROOT}/go.mod" && -d "${REPO_ROOT}/cmd/euryphos-agent" ]] ||
    die "Run this script from a complete Euryphos-Agent source checkout or supply a prebuilt binary."
  local version minor
  version="$(cd "$REPO_ROOT" && GOTOOLCHAIN=auto go version 2>&1)" ||
    die "Go could not select a usable toolchain. Install Go 1.23 or newer."
  minor="$(sed -E 's/^go version go1\.([0-9]+).*/\1/' <<<"$version")"
  [[ "$minor" =~ ^[0-9]+$ ]] && (( minor >= 23 )) ||
    die "The source requires Go 1.23 or newer; detected: ${version}."
  ok "Source checkout and Go toolchain: ${version}"
}
validate_server_url() {
  local url="$1" authority
  [[ "$url" == https://* ]] ||
    die "Server URL must start with https://; plaintext HTTP is not supported."
  authority="${url#*://}"
  authority="${authority%/}"
  [[ -n "$authority" && "$authority" != *[\/\?#@[:space:]]* ]] ||
    die "Use a server base URL without a path, credentials, query, or fragment."
}

configure_first_enrollment() {
  local server_url="${EURYPHOS_SERVER_URL:-}"
  local server_ca_file="${EURYPHOS_SERVER_CA_FILE:-}"
  local agent_api_url="${EURYPHOS_AGENT_API_URL:-}"
  local bootstrap_token="${EURYPHOS_AGENT_BOOTSTRAP_TOKEN:-}"
  local non_interactive="${EURYPHOS_NON_INTERACTIVE:-0}"
  local existing_identity=0 cert_file=""
  unset EURYPHOS_AGENT_BOOTSTRAP_TOKEN

  if [[ -f "$CONFIG_FILE" ]]; then
    jq -e '.server_url | type == "string" and length > 0' "$CONFIG_FILE" >/dev/null ||
      die "Existing agent configuration is invalid; refusing to overwrite it."
    # Remove credentials written by older enrollment installers.
    local cleaned
    cleaned="$(mktemp "${CONFIG_DIR}/.agent.json.XXXXXX")"
    jq 'del(.enrollment_token)' "$CONFIG_FILE" >"$cleaned"
    chmod 0600 "$cleaned"
    chown root:root "$cleaned"
    mv -f "$cleaned" "$CONFIG_FILE"
    chmod 0600 "$CONFIG_FILE"
    chown root:root "$CONFIG_FILE"

    if jq -e '(.device_id | type == "string" and length > 0) and (.device_token | type == "string" and length > 0)' "$CONFIG_FILE" >/dev/null; then
      existing_identity=1
      server_url="$(jq -r '.server_url' "$CONFIG_FILE")"
      [[ -n "$server_ca_file" ]] || server_ca_file="$(jq -r '.server_ca_file // ""' "$CONFIG_FILE")"
      [[ -n "$agent_api_url" ]] || agent_api_url="$(jq -r '.agent_api_url // ""' "$CONFIG_FILE")"
      cert_file="$(jq -r '.device_certificate_file // ""' "$CONFIG_FILE")"
      [[ -n "$cert_file" ]] || cert_file="${CONFIG_DIR}/agent-device-cert-chain.pem"
      if [[ -s "$cert_file" ]]; then
        ENROLLMENT_BOOTSTRAP_TOKEN=""
        ok "Existing device identity retained; NATS certificate recovery will validate the saved certificate"
        return 0
      fi
      ok "Saved device identity found without its certificate; installer will resume certificate issuance over NATS"
    else
      [[ -n "$server_url" ]] || server_url="$(jq -r '.server_url' "$CONFIG_FILE")"
      [[ -n "$server_ca_file" ]] || server_ca_file="$(jq -r '.server_ca_file // ""' "$CONFIG_FILE")"
      [[ -n "$agent_api_url" ]] || agent_api_url="$(jq -r '.agent_api_url // ""' "$CONFIG_FILE")"
    fi
  fi

  if [[ "$existing_identity" -eq 1 ]]; then
    :
  else
    ui "First-time enrollment configuration"
    if [[ -z "$server_url" ]]; then
      [[ "$non_interactive" != "1" ]] || die "--server-url or EURYPHOS_SERVER_URL is required in non-interactive mode."
      [[ -r /dev/tty ]] || die "No interactive terminal is available; supply --server-url."
      read -r -p "Euryphos server base URL (for example https://euryphos.example.com): " server_url </dev/tty
    fi
    server_url="${server_url%/}"
    validate_server_url "$server_url"
    if [[ -n "$agent_api_url" ]]; then
      agent_api_url="${agent_api_url%/}"
      validate_server_url "$agent_api_url"
    fi
  fi

  if [[ -z "$bootstrap_token" ]]; then
    [[ "$non_interactive" != "1" ]] || die "EURYPHOS_AGENT_BOOTSTRAP_TOKEN is required to perform or resume NATS bootstrap enrollment in non-interactive mode."
    [[ -r /dev/tty ]] || die "No interactive terminal is available; supply EURYPHOS_AGENT_BOOTSTRAP_TOKEN."
    read -r -s -p "Euryphos deployment Agent bootstrap credential (input hidden): " bootstrap_token </dev/tty
    printf '\n' >/dev/tty
  fi
  [[ "${#bootstrap_token}" -ge 32 && "${#bootstrap_token}" -le 256 ]] ||
    die "The deployment Agent bootstrap credential must contain 32 to 256 characters."
  [[ "$bootstrap_token" != *[[:space:]]* ]] ||
    die "The deployment Agent bootstrap credential must not contain whitespace."

  ENROLLMENT_BOOTSTRAP_TOKEN="$bootstrap_token"
  bootstrap_token=""
  if [[ "$existing_identity" -eq 1 ]]; then
    ok "Existing device ID/token preserved; pending NATS certificate issuance will be resumed"
    return 0
  fi

  install -d -o root -g root -m 0700 "$CONFIG_DIR"
  local temporary
  temporary="$(mktemp "${CONFIG_DIR}/.agent.json.XXXXXX")"
  jq -n --arg server_url "$server_url" --arg server_ca_file "$server_ca_file" --arg agent_api_url "$agent_api_url" '{
    server_url: $server_url,
    interval_seconds: 30,
    inventory_interval_seconds: 900,
    job_timeout_seconds: 14400,
    privacy: {gps_collection_enabled: false}
  } + (if $server_ca_file == "" then {} else {server_ca_file: $server_ca_file} end)
    + (if $agent_api_url == "" then {} else {agent_api_url: $agent_api_url} end)' >"$temporary"
  chmod 0600 "$temporary"
  chown root:root "$temporary"
  mv -f "$temporary" "$CONFIG_FILE"
  ok "Server configuration saved; shared bootstrap credential remains memory-only"
}

read_nats_environment_value() {
  local key="$1"
  [[ -r "$NATS_ENV_FILE" ]] || return 0
  awk -v key="$key" '
    index($0, key "=") == 1 {
      print substr($0, length(key) + 2)
      found = 1
      exit
    }
    END { if (!found) exit 1 }
  ' "$NATS_ENV_FILE" 2>/dev/null || true
}

configure_nats_transport() {
  local non_interactive="${EURYPHOS_NON_INTERACTIVE:-0}"
  local nats_url="${EURYPHOS_AGENT_NATS_URL:-}"
  local nats_server_name="${EURYPHOS_AGENT_NATS_SERVER_NAME:-}"
  local nats_ca_file="${EURYPHOS_AGENT_NATS_CA_FILE:-}"
  local nats_deployment_id="${EURYPHOS_AGENT_NATS_DEPLOYMENT_ID:-}"
  local nats_broker_identities="${EURYPHOS_AGENT_NATS_BROKER_IDENTITIES:-}"
  local port value identity
  local -a identities

  [[ -n "$nats_url" ]] || nats_url="$(read_nats_environment_value EURYPHOS_AGENT_NATS_URL)"
  [[ -n "$nats_server_name" ]] || nats_server_name="$(read_nats_environment_value EURYPHOS_AGENT_NATS_SERVER_NAME)"
  [[ -n "$nats_ca_file" ]] || nats_ca_file="$(read_nats_environment_value EURYPHOS_AGENT_NATS_CA_FILE)"
  [[ -n "$nats_deployment_id" ]] || nats_deployment_id="$(read_nats_environment_value EURYPHOS_AGENT_NATS_DEPLOYMENT_ID)"
  [[ -n "$nats_broker_identities" ]] || nats_broker_identities="$(read_nats_environment_value EURYPHOS_AGENT_NATS_BROKER_IDENTITIES)"

  if [[ -z "$nats_url" ]]; then
    [[ "$non_interactive" != "1" ]] || die "--nats-url or EURYPHOS_AGENT_NATS_URL is required in non-interactive mode."
    [[ -r /dev/tty ]] || die "No terminal is available; provide the assigned NATS WSS URL."
    read -r -p "Assigned NATS broker WSS URL (wss://broker.example.com:443): " nats_url </dev/tty
  fi
  if [[ -z "$nats_ca_file" ]]; then
    [[ "$non_interactive" != "1" ]] || die "--nats-ca-file or EURYPHOS_AGENT_NATS_CA_FILE is required in non-interactive mode."
    [[ -r /dev/tty ]] || die "No terminal is available; provide the NATS broker CA bundle path."
    read -r -p "NATS broker CA bundle path: " nats_ca_file </dev/tty
  fi
  if [[ -z "$nats_deployment_id" ]]; then
    [[ "$non_interactive" != "1" ]] || die "--nats-deployment-id or EURYPHOS_AGENT_NATS_DEPLOYMENT_ID is required in non-interactive mode."
    [[ -r /dev/tty ]] || die "No terminal is available; provide the approved deployment identity."
    read -r -p "Approved deployment identity: " nats_deployment_id </dev/tty
  fi
  if [[ -z "$nats_broker_identities" ]]; then
    [[ "$non_interactive" != "1" ]] || die "--nats-broker-identities or EURYPHOS_AGENT_NATS_BROKER_IDENTITIES is required in non-interactive mode."
    [[ -r /dev/tty ]] || die "No terminal is available; provide the broker SPIFFE URI allowlist."
    read -r -p "Comma-separated broker SPIFFE URI allowlist: " nats_broker_identities </dev/tty
  fi

  [[ "$nats_url" =~ ^wss://[a-z0-9][a-z0-9.-]*\.[a-z0-9.-]+:[0-9]{1,5}$ ]] ||
    die "NATS URL must be wss://broker-fqdn:port with no credentials, path, query or fragment."
  port="$(printf '%s' "$nats_url" | sed 's/.*://')"
  (( 10#$port >= 1 && 10#$port <= 65535 )) || die "NATS WSS port must be between 1 and 65535."
  [[ "$port" == "443" ]] || die "Production NATS WSS URL must use TCP port 443."
  [[ "$nats_ca_file" =~ ^/[A-Za-z0-9._/-]+$ && -f "$nats_ca_file" && -r "$nats_ca_file" ]] ||
    die "NATS broker CA path must be an absolute, readable PEM file without whitespace."
  grep -q -- '-----BEGIN CERTIFICATE-----' "$nats_ca_file" ||
    die "NATS broker CA file does not contain a PEM certificate."
  [[ "$nats_deployment_id" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] ||
    die "Deployment identity must be a canonical token of at most 64 characters."
  [[ -n "$nats_broker_identities" && "$nats_broker_identities" != ,* &&
     "$nats_broker_identities" != *, && "$nats_broker_identities" != *,,* ]] ||
    die "At least one non-empty broker SPIFFE URI is required."
  IFS=',' read -r -a identities <<< "$nats_broker_identities"
  (( ${#identities[@]} >= 1 && ${#identities[@]} <= 4096 )) ||
    die "Broker SPIFFE URI allowlist must contain between 1 and 4096 entries."
  for identity in "${identities[@]}"; do
    [[ "$identity" == spiffe://* && "$identity" != *[[:space:]]* ]] ||
      die "Every broker identity must be a whitespace-free spiffe:// URI."
  done

  for value in "$nats_url" "$nats_server_name" "$nats_ca_file" "$nats_deployment_id" "$nats_broker_identities"; do
    case "$value" in
      *[[:space:]]*|*'"'*|*"'"*|*'\'*)
        die "NATS configuration values cannot contain whitespace, quotes or backslashes."
        ;;
    esac
  done
  if [[ -n "$nats_server_name" ]]; then
    [[ "$nats_server_name" =~ ^[a-z0-9][a-z0-9.-]*$ ]] ||
      die "NATS TLS server name must be a lowercase DNS name."
  fi

  install -d -o root -g root -m 0700 "$CONFIG_DIR"
  local temporary
  temporary="$(mktemp "${CONFIG_DIR}/.agent-nats.env.XXXXXX")"
  {
    printf 'EURYPHOS_AGENT_NATS_URL=%s\n' "$nats_url"
    printf 'EURYPHOS_AGENT_NATS_SERVER_NAME=%s\n' "$nats_server_name"
    printf 'EURYPHOS_AGENT_NATS_CA_FILE=%s\n' "$nats_ca_file"
    printf 'EURYPHOS_AGENT_NATS_DEPLOYMENT_ID=%s\n' "$nats_deployment_id"
    printf 'EURYPHOS_AGENT_NATS_BROKER_IDENTITIES=%s\n' "$nats_broker_identities"
  } > "$temporary"
  chmod 0600 "$temporary"
  chown root:root "$temporary"
  mv -f "$temporary" "$NATS_ENV_FILE"

  export EURYPHOS_AGENT_NATS_URL="$nats_url"
  export EURYPHOS_AGENT_NATS_SERVER_NAME="$nats_server_name"
  export EURYPHOS_AGENT_NATS_CA_FILE="$nats_ca_file"
  export EURYPHOS_AGENT_NATS_DEPLOYMENT_ID="$nats_deployment_id"
  export EURYPHOS_AGENT_NATS_BROKER_IDENTITIES="$nats_broker_identities"
  ok "NATS broker trust and deployment settings saved in a root-only environment file"
  ok "Shared bootstrap credential is not stored in the environment file"
}

configure_dedicated_agent_api_url() {
  local agent_api_url="${EURYPHOS_AGENT_API_URL:-}"
  [[ -n "$agent_api_url" ]] || return 0
  agent_api_url="${agent_api_url%/}"
  validate_server_url "$agent_api_url"
  local temporary
  temporary="$(mktemp "${CONFIG_DIR}/.agent.json.XXXXXX")"
  jq --arg agent_api_url "$agent_api_url" '. + {agent_api_url: $agent_api_url}' "$CONFIG_FILE" >"$temporary"
  chmod 0600 "$temporary"
  chown root:root "$temporary"
  mv -f "$temporary" "$CONFIG_FILE"
}

validate_existing_config_transport() {
  local server_url
  server_url="$(jq -er '.server_url | select(type == "string" and length > 0)' "$CONFIG_FILE")" ||
    die "Existing agent configuration has no valid server URL."
  validate_server_url "$server_url"
  case "$server_url" in
    https://*) ;;
    *)
      die "Existing agent configuration must use HTTPS. The legacy allow_insecure_http setting is ignored."
      ;;
  esac
}
build_agent() {
  local source_id build_id stage_dir release_dir
  source_id="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || printf 'source')"
  build_id="${source_id}-$(date -u +%Y%m%d%H%M%S)"
  stage_dir="$(mktemp -d "${VERSIONS_DIR}/.staging.XXXXXX")"
  release_dir="${VERSIONS_DIR}/${build_id}"
  mkdir -p "${stage_dir}/bin"
  if [[ -n "$PREBUILT_BINARY" ]]; then
    install -o root -g root -m 0755 "$PREBUILT_BINARY" "${stage_dir}/bin/euryphos-agent"
  elif ! (cd "$REPO_ROOT" && GOTOOLCHAIN=auto go build -trimpath \
      -ldflags "-s -w -X main.agentVersion=${source_id}" \
      -o "${stage_dir}/bin/euryphos-agent" ./cmd/euryphos-agent); then
    rm -rf "$stage_dir"
    die "Agent build failed; the currently installed version was not changed."
  fi
  chmod 0755 "${stage_dir}/bin/euryphos-agent"
  chmod 0755 "$stage_dir" "${stage_dir}/bin"
  mv "$stage_dir" "$release_dir"
  printf '%s\n' "$release_dir"
}

switch_current_link() {
  local release_dir="$1" temporary_link="${CURRENT_LINK}.new.$$"
  ln -s "$release_dir" "$temporary_link"
  mv -Tf "$temporary_link" "$CURRENT_LINK"
}

restore_previous_version() {
  local previous_target="$1" was_active="$2" was_enabled="$3"
  if [[ -n "$previous_target" ]]; then
    local restore_link="${CURRENT_LINK}.restore.$$"
    ln -s "$previous_target" "$restore_link"
    mv -Tf "$restore_link" "$CURRENT_LINK"
  else
    rm -f "$CURRENT_LINK"
  fi
  systemctl daemon-reload || true
  if [[ "$was_enabled" -eq 1 ]]; then
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
  else
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi
  if [[ "$was_active" -eq 1 ]]; then
    systemctl restart "$SERVICE_NAME" || true
  else
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi
}

show_completion() {
  printf '\n'
  ok "Agent service: $(systemctl is-active "$SERVICE_NAME" 2>/dev/null || true)"
  printf '  Service:  systemctl status %s\n' "$SERVICE_NAME"
  printf '  Logs:     journalctl -u %s -f\n' "$SERVICE_NAME"
  printf '  Config:   %s (root-only; contains device credential)\n' "$CONFIG_FILE"
  if jq -e '.device_id | type == "string" and length > 0' "$CONFIG_FILE" >/dev/null 2>&1; then
    printf '  Device:   enrolled and approved\n'
  else
    warn "Enrollment is not confirmed. Rerun install with the NATS broker settings and deployment credential; the service will not start without a device credential."
  fi
}

uninstall_agent() {
  local purge="$1"
  ui "Uninstall Euryphos-Agent"
  if [[ "$purge" == "1" ]]; then
    local confirmation
    warn "Purge permanently deletes this endpoint's server URL, device ID, and device bearer token."
    read -r -p "Type DELETE EURYPHOS AGENT DATA to continue: " confirmation </dev/tty
    [[ "$confirmation" == "DELETE EURYPHOS AGENT DATA" ]] || die "Purge confirmation did not match."
  fi

  systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 || true
  rm -f "$UNIT_FILE"
  systemctl daemon-reload
  systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
  rm -rf "$INSTALL_ROOT"

  if [[ "$purge" == "1" ]]; then
    rm -f "$CONFIG_FILE" "$NATS_ENV_FILE"
    rmdir "$CONFIG_DIR" >/dev/null 2>&1 || true
    ok "Agent binary, service, and local device credentials removed"
  else
    ok "Agent binary and service removed; device identity/configuration retained"
  fi
}

run_install_or_upgrade() {
  local mode="$1" previous_target="" was_active=0 was_enabled=0 release_dir=""
  detect_prebuilt_binary
  install_build_dependencies
  if [[ "$mode" == "install" ]]; then
    [[ ! -e "$CURRENT_LINK" ]] || die "Agent is already installed. Use 'upgrade' or 'repair'."
    configure_nats_transport
    configure_first_enrollment
  else
    [[ -f "$CONFIG_FILE" ]] || die "No agent configuration exists. Use 'install' for first enrollment."
    [[ -e "$CURRENT_LINK" ]] || die "No installed agent binary exists. Use 'install' to create a new installation."
    configure_nats_transport
  fi

  configure_dedicated_agent_api_url
  validate_existing_config_transport

  check_source_and_toolchain
  previous_target="$(readlink "$CURRENT_LINK" 2>/dev/null || true)"
  systemctl is-active --quiet "$SERVICE_NAME" && was_active=1 || true
  systemctl is-enabled --quiet "$SERVICE_NAME" && was_enabled=1 || true

  ui "Building Euryphos-Agent"
  install -d -o root -g root -m 0755 "$INSTALL_ROOT" "$VERSIONS_DIR"
  release_dir="$(build_agent)"
  ok "Built ${release_dir##*/}"

  ui "Installing service"
  install -o root -g root -m 0644 "${REPO_ROOT}/deploy/euryphos-agent.service" "$UNIT_FILE"
  switch_current_link "$release_dir"
  systemctl daemon-reload

  if [[ "$mode" == "install" ]]; then
    ui "Authenticating or recovering restricted NATS endpoint enrollment"
    if ! EURYPHOS_AGENT_BOOTSTRAP_TOKEN="$ENROLLMENT_BOOTSTRAP_TOKEN" \
      "$CURRENT_LINK/bin/euryphos-agent" --config "$CONFIG_FILE" --enroll-once --nats-bootstrap; then
      ENROLLMENT_BOOTSTRAP_TOKEN=""
      restore_previous_version "$previous_target" "$was_active" "$was_enabled"
      die "Restricted NATS endpoint enrollment/certificate recovery failed. The shared bootstrap credential was not written to the agent configuration."
    fi
    ENROLLMENT_BOOTSTRAP_TOKEN=""
    jq -e '(.device_id | type == "string" and length > 0) and (.device_token | type == "string" and length > 0)' "$CONFIG_FILE" >/dev/null 2>&1 ||
      die "Enrollment completed without returning a device identity; service startup was blocked."
    chmod 0600 "$CONFIG_FILE"
    chown root:root "$CONFIG_FILE"
    ok "Endpoint enrolled; only its unique device credential was retained"
  fi

  if [[ "$mode" == "upgrade" ]]; then
    if [[ "$was_enabled" -eq 1 ]]; then
      systemctl enable "$SERVICE_NAME" >/dev/null
    else
      systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
  else
    systemctl enable "$SERVICE_NAME" >/dev/null
  fi

  if [[ ( "$mode" == "upgrade" || "$mode" == "repair" ) && "$was_active" -eq 1 ]]; then
    if ! systemctl restart "$SERVICE_NAME"; then
      restore_previous_version "$previous_target" "$was_active" "$was_enabled"
      die "Agent failed to restart; previous version restored where available."
    fi
  elif [[ "$mode" == "upgrade" && "$was_active" -eq 0 ]]; then
    ok "Previous service was stopped; upgrade preserved its stopped state"
  else
    if ! systemctl start "$SERVICE_NAME"; then
      restore_previous_version "$previous_target" "$was_active" "$was_enabled"
      die "Agent service could not start; previous version restored where available."
    fi
  fi

  if [[ "$mode" == "upgrade" && "$was_active" -eq 0 ]]; then
    local load_state
    load_state="$(systemctl show "$SERVICE_NAME" -p LoadState --value 2>/dev/null || true)"
    if [[ "$load_state" != "loaded" ]]; then
      restore_previous_version "$previous_target" "$was_active" "$was_enabled"
      die "Agent systemd unit is not loaded after upgrade; previous version restored where available."
    fi
    ok "Previous service was stopped; new binary installed and stopped state preserved"
  else
    local attempt
    for attempt in $(seq 1 20); do
      systemctl is-active --quiet "$SERVICE_NAME" && break
      sleep 1
    done
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
      restore_previous_version "$previous_target" "$was_active" "$was_enabled"
      journalctl -u "$SERVICE_NAME" -n 40 --no-pager >&2 || true
      die "Agent service did not remain active; previous version restored where available."
    fi
  fi

  if [[ "$mode" != "upgrade" ]]; then
    local wait_count
    for wait_count in $(seq 1 45); do
      jq -e '.device_id | type == "string" and length > 0' "$CONFIG_FILE" >/dev/null 2>&1 && break
      sleep 1
    done
  fi

  show_completion
}

main() {
  local mode=""
  local purge=0
  [[ "$#" -gt 0 ]] || { usage; return 0; }
  mode="$1"
  shift
  while [[ "$#" -gt 0 ]]; do
    case "$1" in
      --server-url)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--server-url requires a value."
        export EURYPHOS_SERVER_URL="$2"
        shift 2
        ;;
      --server-ca-file)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--server-ca-file requires a value."
        export EURYPHOS_SERVER_CA_FILE="$2"
        shift 2
        ;;
      --agent-api-url)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--agent-api-url requires a value."
        export EURYPHOS_AGENT_API_URL="$2"
        shift 2
        ;;
      --nats-url)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--nats-url requires a value."
        export EURYPHOS_AGENT_NATS_URL="$2"
        shift 2
        ;;
      --nats-server-name)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--nats-server-name requires a value."
        export EURYPHOS_AGENT_NATS_SERVER_NAME="$2"
        shift 2
        ;;
      --nats-ca-file)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--nats-ca-file requires a value."
        export EURYPHOS_AGENT_NATS_CA_FILE="$2"
        shift 2
        ;;
      --nats-deployment-id)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--nats-deployment-id requires a value."
        export EURYPHOS_AGENT_NATS_DEPLOYMENT_ID="$2"
        shift 2
        ;;
      --nats-broker-identities)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--nats-broker-identities requires a value."
        export EURYPHOS_AGENT_NATS_BROKER_IDENTITIES="$2"
        shift 2
        ;;
      --non-interactive|-y|--yes)
        export EURYPHOS_NON_INTERACTIVE=1
        shift
        ;;
      -h|--help)
        usage
        return 0
        ;;
      --purge)
        purge=1
        shift
        ;;
      *)
        die "Unknown option: $1"
        ;;
    esac
  done

  if [[ -n "${EURYPHOS_SERVER_CA_FILE:-}" && ( "$mode" == "upgrade" || "$mode" == "repair" ) ]]; then
    die "--server-ca-file is for first enrollment only. For an existing agent, update server_ca_file in $CONFIG_FILE and restart the service."
  fi

  require_root
  require_systemd
  read_os_release

  case "$mode" in
    install|upgrade|repair) ;;
    uninstall)
      uninstall_agent "$purge"
      return 0
      ;;
    -h|--help|help|"") usage; return 0 ;;
    *) usage; die "Unknown action: $mode" ;;
  esac

  ui "Euryphos-Agent Linux installer ${INSTALLER_REVISION}"
  printf '  Distribution: %s\n' "$OS_ID"
  printf '  Source:       %s\n' "$REPO_ROOT"
  run_install_or_upgrade "$mode"
  ok "Installation workflow finished"
}

main "$@"
