# Euryphos Agent

**The privileged endpoint service behind Euryphos fleet management.**

Collect system facts. Enforce policies. Make controlled changes. Report what happened.

Euryphos Agent is a separate Go service for managed Windows and Linux computers. The target service runs as root on Linux and SYSTEM on Windows, without interactive user prompts. It is being built to collect broad OS-specific information, monitor system events, enforce server-authored policies and perform endpoint management work.

<sub>Early development · Not production-ready · Platform and end-to-end qualification remain incomplete</sub>

## What it brings to the fleet

- **Endpoint visibility** — broad OS-specific system, registry, kernel, hardware, network, storage, service and installed-software facts.

- **Action boundary:** general application installation/removal (`software.install` / `software.uninstall`) is not a supported Agent action. Linux OS patch scanning/installation is implemented for apt-get, dnf and pacman; Windows/macOS patch executors are not yet implemented.
- **Continuous policy enforcement** — the Agent evaluates policies targeted to its device directly or through optional groups, and works to keep the endpoint in its required state.
- **System-level management** — privileged background operation without interrupting the endpoint user.
- **Protected state** — the Agent has an encrypted local SQLite journal for pending job execution state; broader policy, result-retention and cancellation state still need to be added.

## How it connects

~~~mermaid
flowchart LR
    Agent["Euryphos Agent<br/>on each endpoint"] -.->|"Approved target: outbound NATS WSS/TLS · TCP 443"| NATS["NATS broker tier"]
    NATS -.->|"Inventory, liveness,<br/>jobs and results"| Server["Euryphos Server"]
    Server <--> DB[("Server-owned database")]
~~~

**Approved target (DEC-053/DEC-085):** each Agent maintains a persistent outbound NATS WSS/TLS connection to its assigned broker on TCP 443 and can receive server-published commands. NATS remains the connection switch; the Agent does not poll the Master API or accept inbound connections.

**Selected transport:** the Agent maintains a persistent outbound NATS WSS/TLS connection to its assigned broker on TCP 443 under DEC-085. WSS starts with an HTTPS-style HTTP Upgrade and then carries the NATS protocol over an encrypted, full-duplex WebSocket; it is not ordinary HTTPS request/response traffic. NATS remains the connection switch; the Agent does not poll the Master API or accept inbound connections. The proposed broker identity model validates the certificate chain, validity, ServerAuth EKU and exact provisioned SPIFFE URI against a dedicated NATS trust bundle, with a unique device certificate for mutual TLS. A configured DNS hostname would be sent as TLS SNI for routing only, not certificate-name matching. This verifier is not integrated into the persistent Agent transport and is not approved: its Go implementation requires InsecureSkipVerify=true with a mandatory custom verifier, conflicting with the currently recorded InsecureSkipVerify=false rule. Draft PR #13 is blocked pending an explicit owner security decision. Do not deploy or treat this proposal as an approved trust-policy change.

**Current implementation:** the Agent repository contains initial inventory, service-control, installer and certificate foundations. Agent WSS/NATS messaging, JetStream delivery, and end-to-end bootstrap are not implemented. The existing HTTPS polling path is transitional. The Agent now rejects plaintext HTTP unconditionally; the legacy `allow_insecure_http` configuration field is accepted only for JSON compatibility and cannot enable HTTP. Implementation progress and test evidence are maintained in the engineering handoff.

**Target identity and synchronization:** installation supplies the public NATS broker trust chain, XML Agent configuration and a reusable shared bootstrap credential. Its exact scope (recommended: one credential per Euryphos Server deployment) remains an owner decision. The same package supports Configuration Manager distribution, manual installation and non-domain-joined machines; no CM-to-Server API integration or per-machine secret delivery is required. Treat the credential as extractable: it can create a new Server-assigned device UUID only and is not a normal Agent credential. The Agent creates its private key locally, submits a CSR for that UUID and receives an individual Server-issued certificate. Normal NATS WSS/TLS then uses that certificate with per-device permissions: the Agent validates the broker certificate chain, validity and server-authentication purpose against its provisioned NATS root CA without DNS hostname/SAN matching, reports its own data and receives work assigned to its device identity.

**Device groups and targeting:** every successfully enrolled device is connected and visible in the fleet independently of group membership. Groups are optional collections—static or rule-based—that make it easier to target policies, information queries/questions and tasks/actions. Operators can also target an individual device directly. Group membership does not change connection state or grant permissions.

Newly assigned policies and Server requests are pushed immediately; logical check-in reconciles requests, policy revisions, renewal status, device facts and queued results.

## Current capabilities

- Linux and Windows inventory-provider foundations.
- Systemd service install/upgrade/repair/uninstall foundations for selected Linux distributions.
- Device-specific credential and Linux certificate/CSR foundations.
- Heartbeat, periodic inventory, job polling and result reporting (legacy HTTP path; transitional, not the approved target).
- Initial typed service-control actions.
- Linux patch scanning and installation through native apt-get, dnf and pacman package managers; patch installation requires the Agent to run as root. Windows/macOS patch execution is not yet implemented.
- Protected local configuration, an encrypted SQLite pending-job journal with AES-GCM, and a client-side GPS collection setting.

## Agent operating model

The Agent maintains its device identity, connects outbound to the assigned NATS broker, collects endpoint information and receives authorized work. The approved storage model uses a separate encrypted local SQLite database for policy state and operational data that must survive disconnects and restarts. Policies can evaluate at service start and on system events, and can continuously enforce the desired state defined by the Server. The Agent supports privileged machine-level operation as Linux root or Windows SYSTEM, with policy actions able to use the logged-in user context where appropriate. The policy language/runtime remains an owner-deferred design choice. macOS remains outside the current endpoint platform scope.

## Platform targets

| Platform | Current state |
|---|---|
| Debian family (Debian, Ubuntu, Mint and derivatives) | Initial Agent foundations; qualification is performed per release and architecture |
| Arch family (including CachyOS and derivatives) | Initial installer foundations; qualification is performed per release and architecture |
| Fedora family (including Nobara, Bazzite and derivatives) | Initial installer foundations; Atomic/image-based variants receive their own qualification |
| Windows 10+ and Windows Server 2016+ | Initial Agent foundations; service lifecycle is a platform qualification priority |
| macOS | Outside the current platform target |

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

The development installer currently uses the legacy HTTPS enrollment configuration. The target installation provisions the NATS broker address, public broker trust chain, XML configuration and reusable shared bootstrap credential. Valid authorized enrollment connects the device to the fleet without a separate approval step.

Legacy HTTPS trust options configure only the existing API path and retain normal hostname verification. The proposed NATS WSS/TLS verifier uses a separate broker trust bundle and checks the PKIX chain, validity, ServerAuth-only EKU and exact SPIFFE URI against an explicit broker-node allowlist. The public DNS hostname would be sent as TLS SNI for routing only, not certificate-name verification. Go requires `InsecureSkipVerify=true` to suppress built-in DNS/IP name matching in this design, paired with a mandatory `VerifyConnection` callback. This conflicts with the currently recorded `InsecureSkipVerify=false` requirement. The proposal is confined to draft PR #13 and is blocked pending explicit owner approval; it is not an approved or deployable trust policy.

**Check-in cadence:** heartbeat/check-in intervals are customer-configurable in the Agent configuration file and expressed in seconds. The `random_stagger_seconds` setting defaults to 600 seconds (10 minutes); recommend 900 seconds (15 minutes) or greater for larger deployments. The Agent draws one independent startup/enrollment offset from zero through the configured stagger window. This establishes a distributed per-Agent phase for all subsequent routine check-ins without extending the configured interval. Failed cycles use bounded exponential retry backoff with equal jitter. Set the value to 0 to disable added staggering and retry jitter. The target design separates lightweight liveness, full inventory refresh and policy synchronization. The current legacy HTTP implementation still combines liveness heartbeat and job polling in one routine cycle; inventory refresh has its own interval, while policy synchronization and persistent NATS/WSS/TLS push are not implemented yet. The current HTTP cycle retains the existing customer-configured seconds-based interval; the default remains 30 seconds for compatibility, while the 600-second stagger spreads initial startup and reconnect activity.

## Supply-chain tooling

Server and Agent release pipelines use a FOSS baseline: Syft (Apache-2.0) for SPDX/CycloneDX SBOM generation, Grant (Apache-2.0) for component-license review, and govulncheck (BSD-3-Clause) for Go vulnerability analysis. Go vulnerability database records are CC-BY 4.0 and require attribution. Grype (Apache-2.0) is conditional on auditing and limiting its upstream vulnerability feeds to commercially compatible sources. Exact tool versions, release verification and full transitive-license checks remain release-pipeline work. These tools are not Agent runtime dependencies.

## Configuration and privacy

- Linux config: `/etc/euryphos/agent.json`
- Windows config: `%ProgramData%/Euryphos/agent.json`
- Protect configuration and identity material with operating-system permissions.
- A client-level control to disable GPS/location collection is required. The current implementation has GPS disabled by default; the final default and remote-policy precedence still require owner confirmation.

## Further detail

- [Server product and operator manual](https://github.com/gitarman94/Euryphos/blob/main/docs/PRODUCT_MANUAL.md)
- [System component lifecycle diagrams](https://github.com/gitarman94/Euryphos/blob/main/docs/SYSTEM_LIFECYCLE_FLOWS.md)
- [Certificate lifecycles](https://github.com/gitarman94/Euryphos/blob/main/docs/CERTIFICATE_RENEWAL_FLOW.md)
- [Agent engineering handoff](docs/PROJECT_HANDOFF.md)

## Licensing

Euryphos-Agent is source-available under the custom **Euryphos Personal Use License (EPUL) 1.0** only for material the applicable rights holder is authorized to license. It is not OSI-approved open source. Prior GPL-3.0 and third-party rights remain in force; see [LICENSE](LICENSE).


## Instruction expiry and force cancellation — approved target

Delivery TTL applies only before an instruction is received/accepted by the Agent. If the deadline passes before receipt, the Agent rejects the instruction. Once received/accepted before the deadline, the instruction remains valid even if it has not started and remains locally queued. It may execute and finish after delivery TTL expiry and must return its output; result retention has a separate TTL.

The Server provides fleet-wide Force cancel for an instruction. Connected Agents attempt to stop matching running processes and report the outcome. An offline Agent may continue running because it cannot receive the request. On reconnect, the Agent checks outstanding cancellations before ordinary queued work, stops matching work still running, prevents canceled pending work from starting, and reports already-completed work without rerunning it.

**Not implemented in the current Agent:** NATS WSS/TLS business messaging, JetStream delivery, delivery TTL validation, force-cancel handling, reconnect-priority cancellation reconciliation, per-instruction delivery TTL state, durable cancellation tombstones/reconciliation and process-tree termination. PendingJob state is now journaled in encrypted SQLite; the legacy HTTP polling path remains transitional.


### Encrypted local execution journal

Pending job execution state is stored in a separate encrypted SQLite database, not in the JSON configuration. Journal payloads use AES-256-GCM with random nonces and per-record authenticated data; SQLite runs in WAL mode with full synchronization. Linux/Unix key files are owner-only (0600) inside a private directory (0700); Windows uses current-service-identity DPAPI protection. The pure-Go SQLite driver and Windows system package are BSD-3-Clause licensed. This journal covers the pending-job record and claim-retirement tombstones, with server-confirmed claim reconciliation before ordinary job polling. These tombstones are not Force-cancel records. Policy state and collected-data persistence remain in progress.
