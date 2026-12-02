# Euryphos-Agent

**The separately installed Go endpoint client for Euryphos.**

Euryphos-Agent runs on managed Windows and Linux computers and communicates outbound to a central [Euryphos Server](https://github.com/gitarman94/Euryphos). This repository contains endpoint code only. It does not contain the management server, operator console, SQLite database, or server deployment.

> **Development status: early development — not production-ready.** Device certificate issuance is implemented. The server's dedicated mTLS listener and matching Agent mTLS transport are merged (server PR #49, Agent PR #9). The opt-in Debian 13 qualification harness is merged (Agent PR #10) and CI-validated, but actual CT execution is still required; the server listener remains disabled by default. Server-side staged certificate renewal is merged (server PR #50). Agent-side staging is implemented in open PR #11 and current CI passed, but it is not merged. Safe activation, overlap, old-certificate revocation/CRL publication, expired-device recovery, fleet expiry monitoring and native Windows/macOS key storage remain future work. See the [certificate renewal flow and gap audit](https://github.com/gitarman94/Euryphos/blob/main/docs/CERTIFICATE_RENEWAL_FLOW.md). The agent now has an initial Linux systemd installer for source checkouts and packaged Linux binaries. It has not yet completed a real endpoint-to-server qualification on Linux or Windows. Patch deployment, software deployment, configuration enforcement, signed self-update, Windows service installation, and full recovery/security hardening are not complete. Do not deploy it to production fleets.

## Certificate lifecycle flow

See the [Euryphos endpoint certificate renewal flow and production gap audit](https://github.com/gitarman94/Euryphos/blob/main/docs/CERTIFICATE_RENEWAL_FLOW.md) for the current Mermaid diagrams, implementation status and prioritized missing functionality.

## Two-repository architecture

| Repository | Responsibility |
|---|---|
| [Euryphos](https://github.com/gitarman94/Euryphos) | Central Go server, HTTP API, SQLite persistence, migrations, browser console, server deployment |
| **Euryphos-Agent** (this repository) | Standalone Go endpoint client, platform inventory providers, typed endpoint actions and client installers as implemented |

Install the server once in a central environment. Install this client separately on each endpoint. It does not require a local database or server process.

## Planned endpoint state, telemetry and connection architecture

The endpoint remains a native operating-system service. Linux currently has an initial systemd service/installer; Windows service installation and macOS launchd support are still roadmap work. The service must remain running, recover after restart, and operate when the server is temporarily unreachable.

The local JSON configuration is the authoritative location for endpoint settings (not a client database). It is protected by administrator/root permissions and will hold the server/connector URL and trust configuration, reconnect/backoff settings, local data-retention days, sampling/collection settings, data directory, and privacy controls. Server policy may add desired state, but it must not override local security/privacy restrictions such as GPS being disabled locally.

The client data store will use encrypted flat-file segments for queued policies/commands, offline results, boot events, and performance telemetry. Samples will be rolled up from live/second-level data into minute, hour, day and month buckets. Rollups should preserve count, minimum, maximum, average and first/last observations where applicable; averaging alone would hide short performance spikes. Discrete events such as boots, service changes and job results remain event records and are not averaged. Local retention is independently configurable in the protected client config.

The planned file encryption uses authenticated encryption with per-segment data keys. Each data key will be protected for local agent access and wrapped to a dedicated server data-encryption certificate, allowing the server to decrypt uploaded segments. The server private key never belongs on endpoints. The transport certificate for TLS/mutual TLS is a separate trust function from the data-encryption certificate. The client uses server certificate/CA validation or pinning; device credentials/certificates are unique per endpoint and revocable.

Local file encryption protects data from ordinary unprivileged users and offline disk access. It cannot make data on a machine inaccessible to that machine's fully privileged root/Administrator: such an administrator can inspect the agent process, take ownership of files, or access keys available to the service. TPM/OS key storage can raise the bar, but cannot promise absolute secrecy from a fully privileged host owner.

For low-latency control, the agent will maintain a persistent outbound NATS connection to the Euryphos connection service, using TLS or secure WebSocket (WSS) on TCP 443 according to customer network requirements. NATS Server holds the device subscription and routes messages from the Euryphos master. The same connection carries commands, acknowledgements, results and policy notifications. NATS can start on the master host and later scale into a cluster; a custom socket-gateway tier is not required initially. The old heartbeat-and-poll loop becomes reconnect synchronization and a fallback, not the primary command path. Durable jobs and policies remain stored by Euryphos so missed broker notifications are recovered after reconnect. The 300,000-endpoint target requires representative load and failover tests.

The agent connects to the configured logical Euryphos connection service. It does not connect directly to the database and does not need to know whether the customer runs Master, NATS and the database on one machine or on separate infrastructure.

## Current implementation

The current Go agent provides:

- Enrollment using an individual server username/password once; stores only the issued device ID and unique device bearer credential in a restricted config file.
- After enrollment, Linux creates a unique P-256 endpoint private key and a CSR whose only SAN is `urn:euryphos:device:<device-id>`. The key is stored outside JSON in an owner-only 0600 file under the protected agent config directory; the CSR is stored separately and both are validated on every startup. After administrator approval, P5.1.3b submits that CSR over bearer-authenticated HTTPS and stores the server-issued public certificate chain in a separate owner-only file. Private key material never leaves the endpoint. Windows/macOS local key and certificate storage are deferred until DPAPI/Keychain-backed protection is implemented.
- After the device is approved, Linux submits its stored CSR to `POST /api/v1/devices/{id}/identity/certificate` using the existing per-device bearer credential over HTTPS. The agent validates the returned leaf/intermediate chain, exact device URI SAN, client-auth EKU, certificate validity, and that the public key matches its locally stored P-256 private key. It writes the public certificate chain to a separate owner-only 0600 file and never sends the private key. Retries are idempotent; an invalid stored certificate fails closed and a different CSR is not silently accepted.
- Lightweight heartbeat and job polling every 30 seconds by default.
- Full system, network, storage, services and software inventory upload every 15 minutes by default; `inventory.refresh` requests an immediate upload.
- Initial Linux and Windows system/hardware, network, storage, service and installed-software providers.
- Job-result reporting for supported/unsupported actions.
- Runtime transport validation requires HTTPS by default. Unencrypted HTTP is accepted only when the local config contains `allow_insecure_http: true`, which the Linux installer writes only after an explicit `--allow-http` or interactive confirmation for isolated test-LAN use. Legacy HTTP configurations without recorded consent fail closed and require HTTPS migration or an explicit `upgrade --allow-http`.
- For private/customer HTTPS endpoints, the optional `server_ca_file` config value points to a local PEM bundle of CA signing certificates. The agent appends these roots to the operating-system trust store; it does not disable chain or hostname verification. The bundle must be a regular non-symlink file, no larger than 1 MiB, contain only valid CA certificates, and not be group/world writable on Unix. The config and bundle should be provisioned through a trusted administrator-controlled channel.
- An initial typed `service.control` executor for Linux/systemd and Windows services: start, stop, restart, enable and disable, with strict service-name/operation validation and bounded execution.

Agent PR #4 (P5.1.3a) and PR #5 (P5.1.3b) are merged. Linux now generates a protected endpoint key/CSR and, after device approval, requests and stores its server-issued client certificate over HTTPS. This does not activate mTLS: heartbeat, inventory and job requests still use the existing bearer credential until the dedicated server listener (P5.1.3c) is ready. Windows and macOS still use bearer identity and do not create a local client private-key file; their native protected-key work remains outstanding.

Most job actions remain unsupported. Patch discovery and installation, software install/uninstall, configuration enforcement, reboot/shutdown, and signed self-update are not implemented. The Linux installer and one-shot user-based enrollment are new and still require a real endpoint test. If the server is unreachable during enrollment, the installer exits without starting the service; correct connectivity and rerun installation. Actual Linux/Windows service-control runtime tests remain outstanding. No distribution or Windows release is certified for production.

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

By default, the installer prompts for the Euryphos API base URL, username, and hidden account password. Use an administrator or, preferably, an account with the `enroller` role created in the server console's **Access** section. Enrollment credentials are used for one request only and are never written into the agent configuration. The server issues a separate device-specific credential, which the agent stores root-only.

For unattended installation, the installer accepts environment variables. For a private-CA HTTPS server, provision the CA PEM file on the endpoint first, then use the HTTPS origin and provide its path before the first enrollment request:

```bash
sudo ./scripts/install.sh install --server-url https://euryphos.example.com --server-ca-file /etc/euryphos/pki/server-roots.pem
```

The equivalent environment variable is `EURYPHOS_SERVER_CA_FILE`. The Linux installer writes the path into the protected configuration before enrollment starts. For an already enrolled agent, update `server_ca_file` in `/etc/euryphos/agent.json` and restart the service.

The HTTP command below is a test-LAN-only example, not the recommended deployment:

```bash
export EURYPHOS_ENROLLMENT_USERNAME='euryphos-enroller'
read -r -s -p "Euryphos account password: " EURYPHOS_ENROLLMENT_PASSWORD; echo
export EURYPHOS_ENROLLMENT_PASSWORD
curl -fsSL https://raw.githubusercontent.com/gitarman94/Euryphos-Agent/main/scripts/install.sh | bash -s -- install --server-url http://192.168.0.202 --allow-http --non-interactive
unset EURYPHOS_ENROLLMENT_USERNAME EURYPHOS_ENROLLMENT_PASSWORD
```

Supported options are `--server-url URL`, `--server-ca-file PATH`, `--enrollment-username USER`, `--allow-http`, and `--non-interactive`. `--server-ca-file` and `EURYPHOS_SERVER_CA_FILE` seed the initial configuration before the first enrollment request; the file must already exist on the endpoint. For an existing installation, add or change `server_ca_file` in the protected agent config and restart the service. For unattended enrollment, provide `EURYPHOS_ENROLLMENT_USERNAME` and `EURYPHOS_ENROLLMENT_PASSWORD` in the environment; there is deliberately no password command-line argument. `--non-interactive` fails immediately if the URL or credentials are missing or if HTTP has not been explicitly allowed. The server base URL is the origin serving the API. When the server's `EURYPHOS_HTTPS_ENABLED=true` listener is configured, it serves both the browser console and `/api/` routes over HTTPS (default TCP 443); use that HTTPS origin for normal agent operation. The separate compatibility API listener defaults to TCP 80 and remains plaintext for legacy clients and the verified-SSH Setup tunnel. HTTP sends enrollment credentials and device credentials without transport encryption; restrict it to an isolated trusted LAN and never expose it to an untrusted network.

The agent service runs as root in this initial implementation because system-wide inventory and the current Linux service-control executor require elevated access. This is a deliberate early integration compromise, not the final least-privilege design. The configuration is stored at `/etc/euryphos/agent.json`, owned by root and mode 0600; it contains the device bearer credential and must not be shared.

The server creates a **pending** device during enrollment. An administrator must approve it in the Euryphos console before normal heartbeat, inventory, and job operations are accepted. The enrollment username/password are not persisted and are removed from the one-shot enrollment process environment before the request is made. If the server is unavailable or rejects the credentials, the installer reports the failure and exits; correct the issue and rerun it. Neither the account password nor the issued device token is printed.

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

**Bazzite/Atomic hosts:** the installer will not layer Go or jq onto an image-based host. Provide those tools yourself for source builds, or use the prebuilt Linux package when available; this path still needs platform-specific validation. The tag-triggered release workflow prepares Linux amd64/arm64 and Windows amd64 packages and now generates GitHub artifact attestations for the release archives and checksums. The current installer does not yet verify those attestations or provide a signed self-update/rollback path, and no versioned release has been published yet. Windows currently has no installer/service setup.

These are initial deployment scripts, not certified OS support. The actual install, enrollment, service lifecycle, inventory upload, and upgrade must be tested on each supported distribution and release before production use.

## Development enrollment

For a development run, provide the server URL and an account permitted to enroll. This runs enrollment once and exits after saving the unique device credential:

```bash
export EURYPHOS_SERVER_URL="https://euryphos.example.com"
export EURYPHOS_ENROLLMENT_USERNAME="euryphos-enroller"
read -r -s -p "Euryphos account password: " EURYPHOS_ENROLLMENT_PASSWORD; echo
export EURYPHOS_ENROLLMENT_PASSWORD
go run ./cmd/euryphos-agent --enroll-once --config ./agent.json
unset EURYPHOS_ENROLLMENT_USERNAME EURYPHOS_ENROLLMENT_PASSWORD
```

The server creates a pending device. An administrator must approve it before normal device-authenticated operations succeed. The agent stores the issued device token in the configuration file; protect that file as a credential. The enrollment account password is not included in the config.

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
