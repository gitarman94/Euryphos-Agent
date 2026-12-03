# Euryphos Agent

**The headless endpoint service behind Euryphos fleet management.**

Collect endpoint facts. Receive controlled work. Report what happened.

Euryphos Agent is a separate Go service for managed Windows and Linux computers. It collects inventory and performs supported, typed actions locally—without a browser or an unrestricted remote shell.

<sub>Early development · Not production-ready · Platform and end-to-end qualification remain incomplete</sub>

## What it brings to the fleet

- **Endpoint visibility** — system, network, storage, services and installed software.
- **Local execution** — constrained management actions such as supported service controls.
- **Device identity** — per-device identity and protected key/CSR foundations.
- **Privacy boundary** — GPS collection is currently disabled; a client-side control remains required.

## How it connects

~~~mermaid
flowchart LR
    Agent["Euryphos Agent<br/>on each endpoint"] -.->|"Approved target: outbound NATS/TLS"| NATS["NATS broker tier"]
    NATS -.->|"Inventory, liveness,<br/>jobs and results"| Server["Euryphos Server"]
    Server <--> DB[("Server-owned database")]
~~~

**Approved target (DEC-053):** each Agent maintains an outbound TLS connection to its assigned NATS broker and can receive server-published commands. It does not poll the Master API or accept inbound connections.

**Current implementation:** the Agent still uses legacy HTTPS enrollment, heartbeat, inventory upload and job polling. Persistent NATS transport, broker trust distribution, per-device subject permissions and reconnect delivery are not implemented yet.

## Current capabilities

- Linux and Windows inventory-provider foundations.
- Systemd service install/upgrade/repair/uninstall foundations for selected Linux distributions.
- Device-specific credential and Linux certificate/CSR foundations.
- Heartbeat, periodic inventory, job polling and result reporting (legacy HTTP path).
- Initial typed service-control actions.
- Protected local configuration and a client-side GPS collection setting.

**Not yet complete:** NATS messaging, secure bootstrap/recovery, patching, software deployment, desired-state configuration, high-frequency telemetry, signed self-update, full Windows service lifecycle, macOS and real-host qualification.

## Platform status

| Platform | Current state |
|---|---|
| Debian / Ubuntu / Mint | Initial Agent and installer foundations; real-host qualification required |
| Arch / CachyOS | Initial installer path; qualification required |
| Fedora / Nobara | Initial installer path; qualification required |
| Bazzite / Atomic | Image-aware support required; not qualified |
| Windows | Agent foundations; complete service lifecycle not complete |
| macOS | Future development |

## Build from source

Requires Go 1.23 or later.

~~~bash
git clone https://github.com/gitarman94/Euryphos-Agent.git
cd Euryphos-Agent
go test ./...
go vet ./...
go build -trimpath -o euryphos-agent ./cmd/euryphos-agent
~~~

A successful build does not qualify the target operating system. Service installation, inventory, communication, action execution and recovery must be tested on each supported OS/release/architecture.

## Linux installation — development/testing only

An initial systemd installer is available for selected Linux distributions. It is not production-qualified.

For Debian, Ubuntu or Linux Mint:

~~~bash
apt-get update && apt-get install -y ca-certificates curl
curl -fsSL https://raw.githubusercontent.com/gitarman94/Euryphos-Agent/main/scripts/install.sh | bash -s -- install
~~~

The current installer still prompts for the legacy HTTPS API URL and enrollment account; current code creates a pending device requiring approval. Both the HTTP polling transport and the manual approval gate conflict with the approved target and will be replaced by authenticated NATS bootstrap.

Legacy HTTPS trust options configure only the existing API path. The future NATS connection must use a dedicated broker trust root, validate chain/validity/server-auth purpose, and avoid DNS hostname matching without disabling certificate validation.

## Configuration and privacy

- Linux config: `/etc/euryphos/agent.json`
- Windows config: `%ProgramData%/Euryphos/agent.json`
- Protect configuration and identity material with operating-system permissions.
- GPS collection is disabled by default in the current implementation. A server policy must not silently override a local privacy restriction.

## Further detail

- [Server product and operator manual](https://github.com/gitarman94/Euryphos/blob/main/docs/PRODUCT_MANUAL.md)
- [System component lifecycle diagrams](https://github.com/gitarman94/Euryphos/blob/main/docs/SYSTEM_LIFECYCLE_FLOWS.md)
- [Certificate lifecycles](https://github.com/gitarman94/Euryphos/blob/main/docs/CERTIFICATE_RENEWAL_FLOW.md)
- [Agent engineering handoff](docs/PROJECT_HANDOFF.md)

## Licensing

Euryphos-Agent is source-available under the custom **Euryphos Personal Use License (EPUL) 1.0** only for material the applicable rights holder is authorized to license. It is not OSI-approved open source. Prior GPL-3.0 and third-party rights remain in force; see [LICENSE](LICENSE).
