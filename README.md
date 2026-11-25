# Euryphos-Agent

**The separately installable Go endpoint client for Euryphos.**

Euryphos-Agent runs on managed endpoints and communicates outbound to a central [Euryphos Server](https://github.com/gitarman94/Euryphos). This repository contains client code only. It does not contain the management server, server-side administration interface, or SQLite database.

> [!WARNING]
> **Early development — not production-ready.** The current agent is a protocol/inventory foundation. It is not a complete endpoint-management agent, and its Linux/Windows installers, service integration, patch executors, and release process are not finished. Do not deploy it to production fleets.

## Role in the Euryphos platform

| Project | Purpose |
|---|---|
| [Euryphos](https://github.com/gitarman94/Euryphos) | Central Go server, HTTP API, SQLite persistence, migrations, and server deployment |
| **Euryphos-Agent** (this repository) | Endpoint-only Go client, local inventory collection, endpoint service/install/update lifecycle |

Install the server once on a central host. Install this agent separately on each managed workstation or server. The client initiates outbound requests; managed endpoints do not host the server or a database.

## Current implementation

The current Go agent provides an initial foundation for:

- Reading server URL and enrollment credentials from environment variables or a JSON configuration file.
- Requesting enrollment and persisting the issued device ID and token in a restricted config file.
- Sending heartbeats after administrator approval.
- Collecting Linux DMI identity, CPU/RAM, uptime/last boot, physical block devices, mounted volumes, root filesystem, systemd services, battery data, interfaces/IP/MAC/DNS/gateway, systemd-networkd DHCP leases where available, OS distribution/kernel, and SSSD/realmd directory domain/OU data where configured; Windows CIM/Storage/PowerShell providers collect hardware/BIOS/CPU/memory, physical disks, logical volumes, Windows services, network DHCP/DNS, OS build, and AD domain/OU data where available. Software inventory is collected from DPKG, RPM, pacman, and the Windows uninstall registry.
- Uploading categorized inventory to the Euryphos API.
- Polling for an available job and reporting a result.
- An initial typed `service.control` executor: Linux uses `systemctl`; Windows uses constrained PowerShell service cmdlets. Supported operations are start, stop, restart, enable, and disable. The service name and operation are allowlisted, and the job result is reported back to the server.

Most job executors are **not implemented**. `inventory.refresh` triggers a full inventory upload before success, and `service.control` has an initial Linux/Windows implementation. Patch discovery/installation, software install/uninstall, configuration enforcement, reboot/shutdown, and signed self-update remain unsupported. The new service-control path still requires successful CI and runtime validation on actual Linux and Windows endpoints. Inventory remains incomplete and no distribution is currently certified. Linux directory discovery uses SSSD/realmd configuration; Windows uses native CIM/PowerShell and directory APIs. These providers are initial collectors, not full platform certification.

## Requirements

- Go 1.23 or later to build from source.
- Network access from the endpoint to the Euryphos server over a trusted connection.
- A server URL and enrollment secret supplied by an administrator.
- Administrator approval of the new device before normal device-authenticated operations are accepted.

The module uses only the Go standard library and has no SQLite or server runtime dependency.

## Build from source

```bash
git clone https://github.com/gitarman94/Euryphos-Agent.git
cd Euryphos-Agent
go test ./...
go vet ./...
mkdir -p bin
go build -trimpath -o bin/euryphos-agent ./cmd/euryphos-agent
```

Cross-compile examples:

```bash
mkdir -p dist
GOOS=linux GOARCH=amd64 go build -o dist/euryphos-agent-linux-amd64 ./cmd/euryphos-agent
GOOS=windows GOARCH=amd64 go build -o dist/euryphos-agent-windows-amd64.exe ./cmd/euryphos-agent
GOOS=darwin GOARCH=arm64 go build -o dist/euryphos-agent-darwin-arm64 ./cmd/euryphos-agent
```

Cross-compilation only proves that Go can produce a target binary. It does not establish OS compatibility, service operation, installer correctness, signing, notarization, or functional inventory and update support.

## Development configuration

The agent reads the server URL and enrollment token from these environment variables. An optional inventory cadence and privacy section can be added to the JSON config:

```json
{
  "interval_seconds": 30,
  "inventory_interval_seconds": 900,
  "privacy": {
    "gps_collection_enabled": false
  }
}
```

GPS coordinates are not collected in this implementation; the setting defaults to false and is not remotely overridable.

The agent reads the server URL and enrollment token from these environment variables:

```bash
export EURYPHOS_SERVER_URL="https://euryphos.example.com"
export EURYPHOS_ENROLLMENT_TOKEN="replace-with-the-enrollment-secret"
```

Then run the agent with an explicit writable development config path:

```bash
go run ./cmd/euryphos-agent --enroll --config ./agent.json
```

The server issues a device ID and per-device bearer token. The agent saves those values to the configuration file and clears the enrollment token from the saved configuration. The default config path is `/etc/euryphos/agent.json` on Linux/macOS and `%ProgramData%\Euryphos\agent.json` on Windows; writing the default path may require elevated permissions. Use an explicit path for development.

After enrollment, an administrator must approve the device. The agent sends a lightweight heartbeat and polls for jobs every 30 seconds by default. Full system, network, storage, services, and software inventory uploads occur every 15 minutes by default, and an `inventory.refresh` job triggers an immediate upload. The server keeps the latest payload but appends history for relevant fact changes rather than every poll; volatile uptime, free-space, available-memory, and battery-charge readings refresh current values without producing full history snapshots. Set `inventory_interval_seconds` in the config file to change the full-inventory interval (minimum accepted value: 60 seconds). Keep the config file secret: it contains the endpoint credential.

## API compatibility

The current agent targets the early Euryphos API endpoints documented in [`docs/API_PROTOCOL.md`](docs/API_PROTOCOL.md). The API may change before a stable protocol version is released. The protocol has not yet passed a full end-to-end test against a production server deployment.

## Platform and installer roadmap

The endpoint roadmap includes:

- **Arch family:** Arch Linux, CachyOS, and later EndeavourOS/Manjaro; pacman-based inventory and update provider.
- **Debian family:** Debian, Ubuntu, Linux Mint (Ubuntu-based editions), and LMDE; apt/dpkg inventory and update provider.
- **Fedora family:** Fedora Workstation/Server and Nobara; dnf/dnf5 and RPM provider.
- **Image-based Linux:** Bazzite and other Fedora Atomic systems through image-aware rpm-ostree workflows.
- **Windows:** native service integration, inventory providers, signed installers, upgrade, repair, and rollback.
- **macOS (planned later):** Intel and Apple Silicon builds, launchd, Keychain, signed/notarized PKG, MDM deployment, and Apple-native inventory/update providers.

These are roadmap targets, not certified support claims. The matrix and acceptance criteria are tracked in [`docs/SUPPORT_MATRIX.md`](docs/SUPPORT_MATRIX.md).

Client installers are intended to live in this repository, but the current archive does not yet include supported Linux or Windows installer scripts. The former `CommandPilot-Agent` scripts require a source audit and full migration to the current Euryphos protocol before reuse. Do not use legacy scripts as Euryphos installers.

## Security notes

- Always use HTTPS with normal certificate verification; do not disable certificate checks.
- Use a unique enrollment secret and rotate it according to server policy.
- Protect the agent configuration file; it contains a device bearer credential.
- The current client has not yet implemented enterprise CA configuration, robust retry/backoff, a privilege-separated helper model, or comprehensive credential rotation.
- Do not enable arbitrary command execution. Implement only typed, narrowly allowlisted job executors with authorization and audit evidence.

## Documentation

- [`docs/API_PROTOCOL.md`](docs/API_PROTOCOL.md) — current early server/agent API contract.
- [`docs/TELEMETRY_COLLECTION_SPEC.md`](docs/TELEMETRY_COLLECTION_SPEC.md) — endpoint telemetry field catalog, platform providers, and mandatory GPS opt-in controls.
- [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) — what is implemented and what is not.
- [`docs/SUPPORT_MATRIX.md`](docs/SUPPORT_MATRIX.md) — planned platform targets and acceptance status.
- [`docs/INSTALLER_ROADMAP.md`](docs/INSTALLER_ROADMAP.md) — client installer and service requirements.
- [`docs/LICENSING_AUDIT.md`](docs/LICENSING_AUDIT.md) — personal/corporate license scope and historical source-provenance requirements.

## License and commercial use

Euryphos-Agent is source-available under the **Euryphos Personal Use License (EPUL) 1.0** for material the applicable rights holder is authorized to license. Individuals may use and modify it free of charge for their own personal devices, home labs, hobbies, and self-directed learning. Use by or on behalf of a company, corporation, or other business—including managing its endpoints—requires a separate written commercial license. Other institutional situations are addressed in [`LICENSE`](LICENSE).

This is **not an OSI-approved open-source license**. Read [`LICENSE`](LICENSE) and [`COMMERCIAL-LICENSING.md`](COMMERCIAL-LICENSING.md). The historical `CommandPilot-Agent` project previously indicated GPL-3.0. Any code covered by a prior GPL-3.0 grant remains subject to that license; this policy does not revoke or narrow those rights. File-level provenance must be audited before treating the entire agent source tree as subject only to EPUL.


## Directory and device identity facts

The current server stores the common directory contract in typed fields: `directory_type`, `directory_domain`, `organizational_unit`, and `directory_site`. The Linux provider reports AD/LDAP context from SSSD and realmd where configured. The Windows provider uses native computer/OS/BIOS/CPU CIM data and attempts computer-object OU discovery when the endpoint is AD joined and the directory API is available. These values are included in the system inventory payload and can drive dynamic machine groups. The collection remains best-effort and must be validated on each supported domain configuration before compatibility is claimed.
