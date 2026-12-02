#!/usr/bin/env bash
set -Eeuo pipefail

INSTALLER_REVISION="2026-12-02.2"
SERVICE_NAME="euryphos-agent.service"
CONFIG_DIR="/etc/euryphos"
CONFIG_FILE="${CONFIG_DIR}/agent.json"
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
ENROLLMENT_USERNAME=""
ENROLLMENT_PASSWORD=""

ui() { printf '\n== %s ==\n' "$1"; }
ok() { printf '  [OK]   %s\n' "$1"; }
warn() { printf '  [WARN] %s\n' "$1" >&2; }
die() { printf '\n  [ERROR] %s\n' "$1" >&2; exit 1; }

usage() {
  cat <<'EOF'
Euryphos-Agent Linux installer

Usage:
  sudo ./scripts/install.sh install --server-url https://euryphos.example.com
  sudo ./scripts/install.sh upgrade
  sudo ./scripts/install.sh repair
  sudo ./scripts/install.sh uninstall
  sudo ./scripts/install.sh uninstall --purge

Actions:
  install       Build from this checkout, configure enrollment, install and start.
  upgrade       Build from this checkout and replace the binary; preserve credentials.
  repair        Rebuild/reinstall and ensure the service is enabled and running.
  uninstall     Remove the service and binaries; keep the agent identity/config.
  uninstall --purge
                Also delete /etc/euryphos/agent.json and its device credential.

Install options:
  --server-url URL          Server base URL (scheme, host, optional port; no path).
  --server-ca-file PATH     Optional PEM CA bundle for a private/customer HTTPS server.
  --enrollment-username USER Enrollment account name (password is requested through hidden input).
  --allow-http              Explicitly permit unencrypted HTTP without a prompt.
  --non-interactive         Fail instead of prompting when required values are missing.
  -h, --help                Show this help.

Alternatively supply EURYPHOS_SERVER_URL, EURYPHOS_SERVER_CA_FILE,
EURYPHOS_ENROLLMENT_USERNAME, and EURYPHOS_ENROLLMENT_PASSWORD in the environment. Passwords are passed only to
the one-shot enrollment process and are never written to the agent configuration.
For unattended HTTP installs, also set --allow-http or EURYPHOS_ALLOW_INSECURE_HTTP=1.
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
  [[ "$url" == https://* || "$url" == http://* ]] ||
    die "Server URL must start with https:// or http://."
  authority="${url#*://}"
  authority="${authority%/}"
  [[ -n "$authority" && "$authority" != *[\/\?#@[:space:]]* ]] ||
    die "Use a server base URL without a path, credentials, query, or fragment."
}

configure_first_enrollment() {
  local server_url="${EURYPHOS_SERVER_URL:-}"
  local server_ca_file="${EURYPHOS_SERVER_CA_FILE:-}"
  local enrollment_username="${EURYPHOS_ENROLLMENT_USERNAME:-}"
  local enrollment_password="${EURYPHOS_ENROLLMENT_PASSWORD:-}"
  local allow_http="${EURYPHOS_ALLOW_INSECURE_HTTP:-}"
  local allow_insecure_http=false
  local non_interactive="${EURYPHOS_NON_INTERACTIVE:-0}"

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
      ok "Existing agent identity/configuration preserved"
      return 0
    fi
    [[ -n "$server_url" ]] || server_url="$(jq -r '.server_url' "$CONFIG_FILE")"
    [[ -n "$server_ca_file" ]] || server_ca_file="$(jq -r '.server_ca_file // ""' "$CONFIG_FILE")"
  fi

  ui "First-time enrollment configuration"
  if [[ -z "$server_url" ]]; then
    [[ "$non_interactive" != "1" ]] || die "--server-url or EURYPHOS_SERVER_URL is required in non-interactive mode."
    [[ -r /dev/tty ]] || die "No interactive terminal is available; supply --server-url."
    read -r -p "Euryphos server base URL (for example https://euryphos.example.com): " server_url </dev/tty
  fi
  server_url="${server_url%/}"
  validate_server_url "$server_url"

  if [[ "$server_url" == http://* ]]; then
    warn "HTTP sends enrollment passwords and device credentials without transport encryption."
    warn "Use HTTP only on an isolated trusted LAN for initial testing; configure HTTPS for normal use."
    if [[ "$allow_http" != "1" ]]; then
      [[ "$non_interactive" != "1" ]] || die "HTTP requires --allow-http or EURYPHOS_ALLOW_INSECURE_HTTP=1 in non-interactive mode."
      local confirmation
      read -r -p "Type YES to continue with unencrypted HTTP: " confirmation </dev/tty
      [[ "$confirmation" == "YES" ]] || die "HTTP enrollment was not confirmed."
    fi
    allow_insecure_http=true
  fi

  if [[ -z "$enrollment_username" ]]; then
    [[ "$non_interactive" != "1" ]] || die "--enrollment-username or EURYPHOS_ENROLLMENT_USERNAME is required in non-interactive mode."
    [[ -r /dev/tty ]] || die "No interactive terminal is available; supply --enrollment-username."
    read -r -p "Euryphos enrollment username: " enrollment_username </dev/tty
  fi
  [[ -n "$enrollment_username" ]] || die "An enrollment username is required."
  if [[ -z "$enrollment_password" ]]; then
    [[ "$non_interactive" != "1" ]] || die "EURYPHOS_ENROLLMENT_PASSWORD is required in non-interactive mode."
    [[ -r /dev/tty ]] || die "No interactive terminal is available; supply EURYPHOS_ENROLLMENT_PASSWORD."
    read -r -s -p "Euryphos account password (input hidden): " enrollment_password </dev/tty
    printf '\n' >/dev/tty
  fi
  [[ -n "$enrollment_password" ]] || die "An enrollment password is required."

  ENROLLMENT_USERNAME="$enrollment_username"
  ENROLLMENT_PASSWORD="$enrollment_password"
  # Drop any exported input credentials from the installer environment immediately.
  unset EURYPHOS_ENROLLMENT_USERNAME EURYPHOS_ENROLLMENT_PASSWORD
  install -d -o root -g root -m 0700 "$CONFIG_DIR"
  local temporary
  temporary="$(mktemp "${CONFIG_DIR}/.agent.json.XXXXXX")"
  jq -n --arg server_url "$server_url" --arg server_ca_file "$server_ca_file" --argjson allow_insecure_http "$allow_insecure_http" '{
    server_url: $server_url,
    allow_insecure_http: $allow_insecure_http,
    interval_seconds: 30,
    inventory_interval_seconds: 900,
    job_timeout_seconds: 14400,
    privacy: {gps_collection_enabled: false}
  } + (if $server_ca_file == "" then {} else {server_ca_file: $server_ca_file} end)' >"$temporary"
  chmod 0600 "$temporary"
  chown root:root "$temporary"
  mv -f "$temporary" "$CONFIG_FILE"
  unset enrollment_username enrollment_password
  ok "Server configuration saved; account credentials remain memory-only"
}

validate_existing_config_transport() {
  local server_url allow_insecure_http temporary
  server_url="$(jq -er '.server_url | select(type == "string" and length > 0)' "$CONFIG_FILE")" ||
    die "Existing agent configuration has no valid server URL."
  validate_server_url "$server_url"

  case "$server_url" in
    https://*)
      allow_insecure_http=false
      ;;
    http://*)
      if jq -e '.allow_insecure_http == true' "$CONFIG_FILE" >/dev/null 2>&1; then
        return 0
      fi
      [[ "${EURYPHOS_ALLOW_INSECURE_HTTP:-}" == "1" ]] ||
        die "Existing agent configuration uses HTTP without recorded consent. Re-run with --allow-http only for an isolated test LAN."
      allow_insecure_http=true
      ;;
    *)
      die "Existing agent configuration must use HTTPS; HTTP requires an explicit --allow-http exception."
      ;;
  esac

  temporary="$(mktemp "${CONFIG_DIR}/.agent.json.XXXXXX")"
  if ! jq --argjson allow_insecure_http "$allow_insecure_http" \
    '.allow_insecure_http = $allow_insecure_http' "$CONFIG_FILE" >"$temporary"; then
    rm -f "$temporary"
    die "Could not update agent transport permission in the configuration."
  fi
  chmod 0600 "$temporary"
  chown root:root "$temporary"
  mv -f "$temporary" "$CONFIG_FILE"
  chmod 0600 "$CONFIG_FILE"
  chown root:root "$CONFIG_FILE"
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
    printf '  Device:   enrolled; awaiting administrator approval if still pending\n'
  else
    warn "Enrollment is not confirmed. Rerun install with an authorized account; the service will not start without a device credential."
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
    rm -f "$CONFIG_FILE"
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
    configure_first_enrollment
  else
    [[ -f "$CONFIG_FILE" ]] || die "No agent configuration exists. Use 'install' for first enrollment."
    [[ -e "$CURRENT_LINK" ]] || die "No installed agent binary exists. Use 'install' to create a new installation."
  fi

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

  if [[ "$mode" == "install" ]] && ! jq -e '(.device_id | type == "string" and length > 0) and (.device_token | type == "string" and length > 0)' "$CONFIG_FILE" >/dev/null 2>&1; then
    ui "Authenticating endpoint enrollment"
    if ! EURYPHOS_ENROLLMENT_USERNAME="$ENROLLMENT_USERNAME" EURYPHOS_ENROLLMENT_PASSWORD="$ENROLLMENT_PASSWORD" \
      "$CURRENT_LINK/bin/euryphos-agent" --config "$CONFIG_FILE" --enroll-once; then
      unset ENROLLMENT_USERNAME ENROLLMENT_PASSWORD
      restore_previous_version "$previous_target" "$was_active" "$was_enabled"
      die "Endpoint enrollment failed. No account password was written to the agent configuration."
    fi
    unset ENROLLMENT_USERNAME ENROLLMENT_PASSWORD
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

  if [[ "$mode" == "upgrade" && "$was_active" -eq 1 ]]; then
    if ! systemctl restart "$SERVICE_NAME"; then
      restore_previous_version "$previous_target" "$was_active" "$was_enabled"
      die "New agent failed to restart; previous version restored."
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
      --enrollment-username)
        [[ "$#" -ge 2 && -n "$2" ]] || die "--enrollment-username requires a value."
        export EURYPHOS_ENROLLMENT_USERNAME="$2"
        shift 2
        ;;
      --allow-http)
        export EURYPHOS_ALLOW_INSECURE_HTTP=1
        shift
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
