# Euryphos-Agent

**The headless endpoint service for [Euryphos](https://github.com/gitarman94/Euryphos).**

Euryphos-Agent runs on managed computers, collects inventory and performs supported management actions. It runs as an operating-system service and communicates through the Euryphos NATS broker tier. It does not use a browser, browser session or administrator console.

> **Development status: early development — not production-ready.** Linux and Windows code exists, but end-to-end host qualification and several essential management and recovery capabilities remain incomplete.

## How it fits into Euryphos

1. Install Euryphos Server and configure its NATS broker endpoint(s).
2. Provision the Agent's restricted enrollment bootstrap credential and dedicated NATS trust root.
3. Deploy this Agent independently on each endpoint.
4. The Agent establishes its outbound persistent NATS/TLS connection and completes authenticated enrollment.
5. View inventory and manage the device from the Server Console.

The Agent is not a second server. It does not need a local database or browser. Its job is to collect endpoint information, check in with the server, execute supported authorized actions and report results.

## Security and connection requirements

**OWNER-APPROVED TARGET (DEC-053):** the Agent uses a persistent outbound NATS connection secured by TLS. Normal endpoint management traffic does not use the Master HTTPS listener. The Agent never accepts inbound connections and does not poll the Master API for jobs.

The Agent validates the NATS broker certificate against a dedicated, locally provisioned NATS trust root: certificate chain, validity and server-authentication purpose are checked; DNS hostname matching is intentionally not performed. Do not bypass chain validation or use Go's `InsecureSkipVerify`. Do not reuse the browser HTTPS CA as the NATS broker root. The broker authenticates each Agent using a unique revocable device identity and enforces per-device publish/subscribe permissions.

**CURRENT IMPLEMENTATION:** this Agent branch still uses HTTPS enrollment and request/response polling. Persistent NATS transport, bootstrap, device-to-subject mapping, broker trust distribution and reconnect delivery are not implemented. The current HTTPS transport is transitional; it is not the target architecture. The old HTTP test exception and server port-80 paths remain security defects under DEC-052 for the web/HTTP surfaces.

## Current capabilities

The current Go Agent includes:
- Linux and Windows inventory-provider foundations for system, network, storage, services and installed software.
- Current HTTPS enrollment and direct machine-API communication (transitional; target NATS transport is not implemented).
- Device-specific credentials and Linux endpoint key/CSR/certificate foundations.
- Heartbeat, periodic job polling and result reporting (current behavior; target is broker-pushed delivery).
- Initial typed service-control actions (start, stop, restart, enable and disable).
- Linux systemd installation, upgrade, repair and uninstall foundations.
- A local configuration file protected by operating-system permissions.
- A client-side GPS collection control; GPS collection is currently disabled.

These are implementation foundations, not a claim that every operating system, installer or action is production-qualified.

## Not yet complete

- Implement the NATS/TLS Agent transport, including authenticated bootstrap, broker trust, per-device subject permissions, durable delivery/reconnect and removal of legacy HTTP polling. Enforce HTTPS-only on browser, administrator and Setup web surfaces.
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

The current installer prompts for the legacy Euryphos Server HTTPS address and enrollment account. Current code creates a pending device and requires approval; this conflicts with the owner-directed no-manual-approval policy and will be removed with the NATS bootstrap implementation. This is not the final installation flow.

For a private/self-signed server certificate, provision the trusted CA certificate on the endpoint first, then supply its path during installation:

~~~bash
sudo ./scripts/install.sh install --server-url https://euryphos.example.com --server-ca-file /etc/euryphos/pki/server-roots.pem
~~~

This option configures the legacy HTTPS API's CA trust and retains normal hostname/chain verification. It is not the trust configuration for the target NATS connection. The future NATS client must use a dedicated NATS server trust root and validate chain, validity and server-auth purpose without hostname matching.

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
