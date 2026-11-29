# Euryphos-Agent

**The separately installed Go endpoint client for Euryphos.**

Euryphos-Agent runs on managed Windows and Linux computers and communicates outbound to a central [Euryphos Server](https://github.com/gitarman94/Euryphos). This repository contains endpoint code only. It does not contain the management server, operator console, SQLite database, or server deployment.

> **Development status: early development — not production-ready.** The agent now has an initial Linux systemd installer for source checkouts and packaged Linux binaries. It has not yet completed a real endpoint-to-server qualification on Linux or Windows. Patch deployment, software deployment, configuration enforcement, signed self-update, Windows service installation, and full recovery/security hardening are not complete. Do not deploy it to production fleets.

## Two-repository architecture

| Repository | Responsibility |
|---|---|
| [Euryphos](https://github.com/gitarman94/Euryphos) | Central Go server, HTTP API, SQLite persistence, migrations, browser console, server deployment |
| **Euryphos-Agent** (this repository) | Standalone Go endpoint client, platform inventory providers, typed endpoint actions and client installers as implemented |

Install the server once in a central environment. Install this client separately on each endpoint. It does not require a local database or server process.

## Current implementation

The current Go agent provides:

- Enrollment using a server URL and enrollment token; stores the issued device ID and device bearer token in a restricted config file.
- Lightweight heartbeat and job polling every 30 seconds by default.
- Full system, network, storage, services and software inventory upload every 15 minutes by default; `inventory.refresh` requests an immediate upload.
- Initial Linux and Windows system/hardware, network, storage, service and installed-software providers.
- Job-result reporting for supported/unsupported actions.
- An initial typed `service.control` executor for Linux/systemd and Windows services: start, stop, restart, enable and disable, with strict service-name/operation validation and bounded execution.

Most job actions remain unsupported. Patch discovery and installation, software install/uninstall, configuration enforcement, reboot/shutdown, and signed self-update are not implemented. The Linux installer and initial enrollment retry behavior are new and still require a real endpoint test. Actual Linux/Windows service-control runtime tests remain outstanding. No distribution or Windows release is certified for production.

## Build from source

Requirements: Go 1.23 or later. The agent currently uses only Go standard-library packages and has no SQLite or server runtime dependency.

```bash
git clone https://github.com/gitarman94/Euryphos-Agent.git
cd Euryphos-Agent
go test ./...
go vet ./...
go build -trimpath -o euryphos-agent ./cmd/euryphos-agent
```

Example cross-builds:

```bash
GOOS=linux GOARCH=amd64 go build -o euryphos-agent-linux-amd64 ./cmd/euryphos-agent
GOOS=windows GOARCH=amd64 go build -o euryphos-agent-windows-amd64.exe ./cmd/euryphos-agent
GOOS=darwin GOARCH=arm64 go build -o euryphos-agent-darwin-arm64 ./cmd/euryphos-agent
```

A cross-build only proves that Go can produce a target binary. It does not establish runtime compatibility, inventory correctness, service operation, installer behavior, signing, or production support. macOS is a later native-client phase; it is not currently implemented.

## Linux systemd installation (initial testing path)

The repository includes an initial source-build installer for systemd-based Linux endpoints. The installer supports Debian/Ubuntu/Mint-family hosts using apt, Arch-family hosts using pacman, and Fedora/Nobara-family hosts using dnf when Go 1.23+ and jq can be installed by those package managers. On Arch/CachyOS, update the rolling system normally before installing; the script does not force a partial `pacman -Sy` upgrade. It builds from the checked-out source, installs a versioned binary under `/opt/euryphos-agent`, and creates `euryphos-agent.service`.

The repository is public, so Linux endpoints do not need GitHub credentials or Git. On Debian/Ubuntu/Mint, log in as root (or prefix the package commands with `sudo` if you are not root), then run:

```bash
apt-get update && apt-get install -y ca-certificates curl && curl -fsSL https://raw.githubusercontent.com/gitarman94/Euryphos-Agent/main/scripts/install.sh | bash -s -- install
```

The one-line installer bootstraps a temporary source archive directly from GitHub, then installs any remaining prerequisites (including Go 1.23+ and jq), builds the agent, and configures systemd. It does not require Git. On Fedora/Nobara or Arch/CachyOS, install `curl` and `ca-certificates` with the distribution package manager first, then run the same `curl | bash` command as root.

By default, the installer prompts for the Euryphos API base URL and enrollment token; token input is hidden. It also supports unattended parameters. For example, once the server API is exposed on standard HTTP port 80, this installs without prompts (replace the token locally):

```bash
export EURYPHOS_ENROLLMENT_TOKEN='replace-with-the-enrollment-token'
curl -fsSL https://raw.githubusercontent.com/gitarman94/Euryphos-Agent/main/scripts/install.sh | bash -s -- install --server-url http://192.168.0.202 --allow-http --non-interactive
unset EURYPHOS_ENROLLMENT_TOKEN
```

Supported options are `--server-url URL`, `--enrollment-token TOKEN`, `--allow-http`, and `--non-interactive`. The token flag is convenient but can expose the secret in process listings and shell history; the environment variable is preferred. `--non-interactive` fails immediately if the URL/token is missing or if HTTP has not been explicitly allowed. The server base URL must point to the API listener, not the Web UI listener. Until the server's planned port separation is deployed, use its currently configured API listener (`http://192.168.0.202:8080`) rather than port 80. Use HTTPS for normal operation and never expose unencrypted HTTP to an untrusted network.

The agent service runs as root in this initial implementation because system-wide inventory and the current Linux service-control executor require elevated access. This is a deliberate early integration compromise, not the final least-privilege design. The configuration is stored at `/etc/euryphos/agent.json`, owned by root and mode 0600; it contains the device bearer credential and must not be shared.

The server creates a **pending** device during enrollment. An administrator must approve it in the Euryphos console before normal heartbeat, inventory, and job operations are accepted. Initial enrollment now retries with bounded backoff when the server is temporarily unreachable; it does not print the enrollment or device token.

After pulling newer source, upgrade the installed agent without replacing its identity:

```bash
git pull --ff-only
sudo ./scripts/install.sh upgrade
```

Repair rebuilds/reinstalls from the current checkout and ensures the service is enabled and running:

```bash
sudo ./scripts/install.sh repair
```

Uninstall the agent but retain its identity and configuration:

```bash
sudo ./scripts/install.sh uninstall
```

Permanently remove its local device credentials as well (requires the exact interactive confirmation phrase):

```bash
sudo ./scripts/install.sh uninstall --purge
```

The installer keeps the previous versioned binary available and restores its symlink if a new service binary cannot start. Upgrades preserve the prior service enabled/active state and never rewrite the agent configuration.

**Bazzite/Atomic hosts:** the installer will not layer Go or jq onto an image-based host. Provide those tools yourself for source builds, or use the prebuilt Linux package when available; this path still needs platform-specific validation. The tag-triggered release workflow now prepares Linux amd64/arm64 and Windows amd64 packages, but no versioned release has been published yet. Windows currently has no installer/service setup.

These are initial deployment scripts, not certified OS support. The actual install, enrollment, service lifecycle, inventory upload, and upgrade must be tested on each supported distribution and release before production use.

## Development enrollment

Provide the server URL and enrollment secret:

```bash
export EURYPHOS_SERVER_URL="https://euryphos.example.com"
export EURYPHOS_ENROLLMENT_TOKEN="replace-with-the-enrollment-secret"
go run ./cmd/euryphos-agent --enroll --config ./agent.json
```

The server creates a pending device. An administrator must approve it before normal device-authenticated operations succeed. The agent stores the issued device token in the configuration file; protect that file as a credential.

Default config paths are `/etc/euryphos/agent.json` on Linux and `%ProgramData%\Euryphos\agent.json` on Windows. An explicit writable development path is recommended when running from source.

Optional inventory cadence and privacy configuration:

```json
{
  "interval_seconds": 30,
  "inventory_interval_seconds": 900,
  "privacy": {
    "gps_collection_enabled": false
  }
}
```

Full inventory cadence has a minimum accepted interval of 60 seconds. GPS coordinates are not collected; the local setting defaults to false and cannot be overridden remotely.

## Platform direction

Planned targets:
- Arch Linux and CachyOS; later EndeavourOS/Manjaro.
- Debian, Ubuntu, Linux Mint and LMDE.
- Fedora and Nobara.
- Bazzite and other Fedora Atomic systems using image-aware rpm-ostree workflows.
- Windows workstations and servers.
- macOS for Intel and Apple Silicon in a later phase.

All are roadmap targets, not certified support. Each OS/release/architecture must pass installation, service lifecycle, inventory, server communication, job execution, update, rollback and security tests before it is declared supported.

An initial Linux systemd installer is present as described above. There is no Windows installer yet. Legacy CommandPilot-Agent scripts are not compatible Euryphos installers and must not be reused without a full source and behavior audit.

## Project continuation

The detailed endpoint implementation, inventory providers, API contract, security/privacy rules, known limitations, CI evidence, platform matrix, licensing provenance, and prioritized remaining work are maintained in one document:

**[Agent Project Context and Continuation Handoff](docs/PROJECT_HANDOFF.md)**

Read it before continuing development after losing chat history. Do not recreate separate status, API, telemetry, support, installer, or licensing-audit Markdown documents.

## Licensing

Euryphos-Agent is source-available under the custom **Euryphos Personal Use License (EPUL) 1.0** only for material the applicable rights holder is authorized to license. It is not OSI-approved open source. Prior GPL-3.0 and third-party rights remain in force; the historical CommandPilot-Agent source-provenance audit is not complete. Read [LICENSE](LICENSE) and the licensing section of the project handoff.
