# Euryphos-Agent

**The separately installed Go endpoint client for Euryphos.**

Euryphos-Agent runs on managed Windows and Linux computers and communicates outbound to a central [Euryphos Server](https://github.com/gitarman94/Euryphos). This repository contains endpoint code only. It does not contain the management server, operator console, SQLite database, or server deployment.

> **Development status: early development — not production-ready.** The current agent is an inventory/protocol foundation with an initial service-control executor. It does not yet provide production installers, patch deployment, software deployment, configuration enforcement, signed self-update, or full recovery/security hardening. Do not deploy it to production fleets.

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

Most job actions remain unsupported. Patch discovery and installation, software install/uninstall, configuration enforcement, reboot/shutdown, and signed self-update are not implemented. The current agent main commit passed CI tests, vet, Linux build, and Windows/macOS cross-builds; actual Linux/Windows service-control runtime tests remain outstanding. No distribution or Windows release is certified for production.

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

There are no supported Linux or Windows installer scripts in this repository yet. Legacy CommandPilot-Agent scripts are not compatible Euryphos installers and must not be reused without a full source and behavior audit.

## Project continuation

The detailed endpoint implementation, inventory providers, API contract, security/privacy rules, known limitations, CI evidence, platform matrix, licensing provenance, and prioritized remaining work are maintained in one document:

**[Agent Project Context and Continuation Handoff](docs/PROJECT_HANDOFF.md)**

Read it before continuing development after losing chat history. Do not recreate separate status, API, telemetry, support, installer, or licensing-audit Markdown documents.

## Licensing

Euryphos-Agent is source-available under the custom **Euryphos Personal Use License (EPUL) 1.0** only for material the applicable rights holder is authorized to license. It is not OSI-approved open source. Prior GPL-3.0 and third-party rights remain in force; the historical CommandPilot-Agent source-provenance audit is not complete. Read [LICENSE](LICENSE) and the licensing section of the project handoff.
