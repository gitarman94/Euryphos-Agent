# Euryphos-Agent

**The headless endpoint service for [Euryphos](https://github.com/gitarman94/Euryphos).**

Euryphos-Agent runs on managed computers, collects inventory and performs supported management actions. It runs as an operating-system service and communicates directly with the Euryphos Server. It does not use a browser, browser session or administrator console.

> **Development status: early development — not production-ready.** Linux and Windows code exists, but end-to-end host qualification and several essential management and recovery capabilities remain incomplete.

## How it fits into Euryphos

1. Install the Euryphos Server once.
2. Configure the server's HTTPS certificate and establish trust.
3. Install this Agent on each endpoint, using the server's HTTPS address.
4. Approve the pending device in the Server Console.
5. View inventory and manage the device from the Server Console.

The Agent is not a second server. It does not need a local database or browser. Its job is to collect endpoint information, check in with the server, execute supported authorized actions and report results.

## Security and connection requirements

**OWNER-APPROVED:** Agent-to-server communication must use HTTPS from enrollment onward. Euryphos must not expose port 80 or provide a plaintext HTTP fallback.

HTTP is rejected by the Agent in every configuration, including legacy configuration files that contain the retired `allow_insecure_http` field. The server's console, browser API, enrollment, machine API, health checks and Setup handoffs must all use the same HTTPS-only application origin.

For a server using a customer/private CA, provision the CA root bundle. For the standalone self-signed fallback, provision the exact public server certificate as the Agent's explicit pin using `--server-ca-file`. The Agent continues to validate the certificate lifetime and hostname/SAN during the TLS handshake. A pin is not a verification bypass. Never disable verification or accept certificate warnings as a workaround.

The current Agent mTLS transport exists but is optional and depends on matching server configuration. Whether mTLS becomes mandatory for normal device traffic remains an owner decision. HTTPS is mandatory regardless of that decision.

## Current capabilities

The current Go Agent includes:
- Linux and Windows inventory-provider foundations for system, network, storage, services and installed software.
- HTTPS enrollment and direct machine-API communication.
- Device-specific credentials and Linux endpoint key/CSR/certificate foundations.
- Heartbeat and job polling, with result reporting.
- Initial typed service-control actions (start, stop, restart, enable and disable).
- Linux systemd installation, upgrade, repair and uninstall foundations.
- A local configuration file protected by operating-system permissions.
- A client-side GPS collection control; GPS collection is currently disabled.

These are implementation foundations, not a claim that every operating system, installer or action is production-qualified.

## Not yet complete

- Live-host qualification of the HTTPS-only server and Agent transport migration.
- Complete end-to-end enrollment, identity and certificate rotation/recovery qualification.
- Patch assessment and deployment.
- Software installation and removal.
- Desired-state configuration and drift remediation.
- Reboot/shutdown and broader typed management actions.
- Signed Agent update and rollback.
- Complete Windows service installation and lifecycle.
- macOS Agent.
- Full least-privilege service design and platform-specific key protection.
- Real-host qualification for each supported OS and release.

See the [server lifecycle flows](https://github.com/gitarman94/Euryphos/blob/main/docs/SYSTEM_LIFECYCLE_FLOWS.md), [certificate lifecycle](https://github.com/gitarman94/Euryphos/blob/main/docs/CERTIFICATE_RENEWAL_FLOW.md) and [Agent project handoff](docs/PROJECT_HANDOFF.md) for detailed engineering status.

## Build from source

Requirements: Go 1.23 or later.

~~~bash
git clone https://github.com/gitarman94/Euryphos-Agent.git
cd Euryphos-Agent
go test ./...
go vet ./...
go build -trimpath -o euryphos-agent ./cmd/euryphos-agent
~~~

Cross-compiling a binary does not qualify the target operating system. Each OS/release/architecture needs installation, service, inventory, communication, action and recovery tests before it can be declared supported.

## Linux installation — development/testing path

An initial systemd installer is available for selected Linux distributions. It is not yet a production-qualified installer.

For Debian, Ubuntu or Linux Mint, the current source installer can be started with:

~~~bash
apt-get update && apt-get install -y ca-certificates curl
curl -fsSL https://raw.githubusercontent.com/gitarman94/Euryphos-Agent/main/scripts/install.sh | bash -s -- install
~~~

The installer prompts for the Euryphos Server HTTPS address and an enrollment account. Use an account with the enroller role where available. The server creates a pending device; an administrator must approve it before normal device operations are accepted.

For a private/self-signed server certificate, provision the trusted CA certificate on the endpoint first, then supply its path during installation:

~~~bash
sudo ./scripts/install.sh install --server-url https://euryphos.example.com --server-ca-file /etc/euryphos/pki/server-roots.pem
~~~

The PEM file must already exist and be provisioned through a trusted administrative channel. It may contain customer CA roots or the exact standalone self-signed server leaf certificate. The Agent validates certificate trust and the server hostname; it never skips verification.

The installer also has initial paths for selected Arch- and Fedora-family distributions. Bazzite/Atomic systems require separate image-aware validation. Treat all distribution paths as development/testing paths until real-host qualification is complete.

## Configuration and privacy

Default configuration paths:
- Linux: /etc/euryphos/agent.json
- Windows: %ProgramData%/Euryphos/agent.json

Protect this file as a credential. It contains the Agent's server identity/configuration and must not be shared.

GPS collection is disabled by default in the current implementation. The client must retain a local control to disable GPS collection; a server policy must not silently override a local privacy restriction.

## Platform status

| Platform | Current status |
|---|---|
| Debian/Ubuntu/Mint Linux | Initial Agent and installer foundations; real-host qualification required |
| Arch/CachyOS | Initial installer path; qualification required |
| Fedora/Nobara | Initial installer path; qualification required |
| Bazzite/Atomic | Special image-aware support required; not qualified |
| Windows | Agent foundations; complete service installer/lifecycle not complete |
| macOS | Future development |

No listed platform should be treated as production-certified based solely on a successful build or CI run.

## Project continuation

The [Agent Project Handoff](docs/PROJECT_HANDOFF.md) contains detailed implementation facts, source paths, decisions, validation evidence and remaining work. The [server repository](https://github.com/gitarman94/Euryphos) contains the administrator console, database, server deployment and system lifecycle documentation.

## Licensing

Euryphos-Agent is source-available under the custom **Euryphos Personal Use License (EPUL) 1.0** only for material the applicable rights holder is authorized to license. It is not OSI-approved open source. Prior GPL-3.0 and third-party rights remain in force; review [LICENSE](LICENSE) and the licensing section of the project handoff.
