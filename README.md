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
- **Protected state** — the Agent maintains an encrypted local SQLite journal for pending execution and durable Force Cancel tombstones; broader policy-state and result-retention still need to be added.

## How it connects

~~~mermaid
flowchart LR
    Agent["Euryphos Agent<br/>on each endpoint"] -.->|"Approved target: outbound NATS WSS/TLS · TCP 443"| NATS["NATS broker tier"]
    NATS -.->|"Inventory, liveness,<br/>jobs and results"| Server["Euryphos Server"]
    Server <--> DB[("Server-owned database")]
~~~

**Approved target (DEC-053/DEC-088):** each Agent maintains a persistent outbound NATS WSS/TLS connection to its assigned broker on TCP 443 and receives work through its device-scoped identity. NATS is the fleet connection switch; Agents do not accept inbound Server connections. Routine Agent management traffic is intended to use this connection rather than poll the Master API.

**Selected transport:** the Agent maintains a persistent outbound NATS WSS/TLS connection to its assigned broker on TCP 443 under DEC-053. WSS starts with an HTTPS-style HTTP Upgrade and then carries the NATS protocol over an encrypted, full-duplex WebSocket; it is not ordinary HTTPS request/response traffic. NATS remains the connection switch; the Agent does not poll the Master API or accept inbound connections. Under DEC-088, the Agent must perform standard PKIX chain, validity, server-authentication-purpose and DNS SAN verification against the configured broker endpoint, plus an exact provisioned SPIFFE URI SAN check. The Agent presents its unique device certificate for mutual TLS; `InsecureSkipVerify=false` remains mandatory.

**Current implementation:** the Agent has an opt-in NATS bootstrap path (`--enroll-once --nats-bootstrap`) that performs restricted enrollment and UUID-bound CSR/certificate issuance over outbound WSS/TLS; the live pinned-NATS Server/Agent integration test passes. The Linux installer has **not yet switched to that path** and still invokes transitional HTTPS bootstrap by default. The normal service can maintain a device-certificate-authenticated persistent NATS session. It receives device-scoped work notifications, persists/deduplicates inbox messages in encrypted SQLite before acknowledging them, and sends correlated terminal results, running-job lease heartbeats and execution progress with durable local retry and HTTPS recovery. These flows are live-qualified against pinned NATS Server 2.15.3, including broker restart and duplicate/lost-receipt recovery. Claim acquisition, start acknowledgement, ordinary presence heartbeat and inventory synchronization still use the transitional HTTPS API. Signed delivery-expiry manifests are verified against independently synchronized signer trust before first durable acceptance and are persisted for safe restart recovery; the Server independently enforces expiry and signer status at acceptance. The Agent rejects plaintext HTTP unconditionally; the legacy `allow_insecure_http` setting is compatibility-only. See the engineering handoff for qualification evidence.

**Target identity and synchronization:** installation supplies the public NATS broker trust chain, XML Agent configuration and a reusable shared bootstrap credential. Its exact scope (recommended: one credential per Euryphos Server deployment) remains an owner decision. The same package supports Configuration Manager distribution, manual installation and non-domain-joined machines; no CM-to-Server API integration or per-machine secret delivery is required. Treat the credential as extractable: it can create a new Server-assigned device UUID only and is not a normal Agent credential. The Agent creates its private key locally, submits a CSR for that UUID and receives an individual Server-issued certificate. Normal NATS WSS/TLS then uses that certificate with per-device permissions: the Agent validates the broker certificate chain, validity and server-authentication purpose against its provisioned NATS root CA with standard DNS SAN verification and exact SPIFFE URI verification, reports its own data and receives work assigned to its device identity.

**Device groups and targeting:** every successfully enrolled device is connected and visible in the fleet independently of group membership. Groups are optional collections—static or rule-based—that make it easier to target policies, information queries/questions and tasks/actions. Operators can also target an individual device directly. Group membership does not change connection state or grant permissions.

Newly assigned policies and Server requests are pushed immediately; logical check-in reconciles requests, policy revisions, renewal status, device facts and queued results.

## Current capabilities

- Linux and Windows inventory-provider foundations.
- Systemd service install/upgrade/repair/uninstall foundations for selected Linux distributions.
- Device-specific credential and Linux certificate/CSR foundations.
- Ordinary device-presence heartbeat, periodic inventory, claim acquisition and start acknowledgement still use the transitional HTTPS API; terminal results, progress and running-job lease heartbeats can use the persistent NATS session.
- Initial typed service-control actions.
- Linux patch scanning and installation through native apt-get, dnf and pacman package managers; patch installation requires the Agent to run as root. Windows/macOS patch execution is not yet implemented.
- Protected local configuration, an encrypted SQLite pending-job journal with AES-GCM, durable Force Cancel tombstones and outcome reporting, and a client-side GPS collection setting.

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

## Supply-chain validation

CI generates SPDX JSON and CycloneDX JSON SBOMs with pinned FOSS Syft, checks dependency licenses with pinned FOSS Grant, and runs govulncheck. Reports are retained as workflow artifacts. License checks fail closed on missing or unapproved licenses; vulnerability findings are currently report-only pending baseline review. This CI tooling is not installed on managed endpoints.

## Build from source

Requires Go 1.27.0 or later; the repository pins toolchain Go 1.27.4 for the required hybrid PQC TLS groups.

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

The current Linux installer still invokes the transitional HTTPS bootstrap endpoint by default. It accepts the deployment's shared bootstrap credential through `EURYPHOS_AGENT_BOOTSTRAP_TOKEN` or a hidden interactive prompt, passes it only to the one-shot enrollment process and never writes it to the Agent configuration. The Server assigns a new device identity without a separate administrator approval step. The Agent can also use the implemented NATS bootstrap path through `--enroll-once --nats-bootstrap`; the live integration test validates that path against pinned NATS Server 2.15.3. **Installer integration/default selection remains open:** carry the broker WSS endpoint, public trust material and shared bootstrap credential through the supported install/package configuration, invoke the NATS path by default and fail closed without falling back to HTTPS. Track this in Server issue #53, which remains open for installer/package wiring and end-to-end qualification.

When the Server's dedicated device mTLS listener is enabled, configure it during installation with `--agent-api-url https://agent-api.example.com:8443` (or `EURYPHOS_AGENT_API_URL`). The URL is stored as non-secret Agent configuration. The Agent requests its individual Server-issued device certificate over the HTTPS enrollment origin, then requires that certificate for device API traffic through the dedicated TLS 1.3 / P-384 + ML-KEM-1024 mTLS listener. Once this setting is configured, device API traffic does not fall back to bearer authentication if the certificate is missing or rejected. For a private PKI, install the matching public CA bundle with `--server-ca-file`. This option is Linux-only until native Windows machine-key protection and mTLS are implemented.

The HTTPS API and NATS WSS/TLS clients retain standard certificate verification. NATS WSS client/runtime and device mTLS authentication are implemented and integration-tested; public DNS/external ingress and full deployment qualification remain separate gates. DEC-088 requires standard DNS SAN/PKIX verification against the configured broker endpoint plus the exact provisioned SPIFFE URI SAN, with `InsecureSkipVerify=false`. The former PR #13 custom-verifier prototype sets `InsecureSkipVerify=true` and is rejected; it is not an approved implementation or a pending owner choice.

**Check-in cadence:** heartbeat/check-in and inventory intervals are customer-configurable in seconds. The `random_stagger_seconds` setting currently defaults to 600 seconds (10 minutes); the owner recommended 900 seconds (15 minutes) or greater for larger deployments. Each Agent independently randomizes startup/enrollment delay across the full configured window. Successful routine check-ins add a fresh random offset capped at 25% of the configured heartbeat interval, preserving the liveness envelope. Full inventory refresh uses an independent delay of the configured inventory interval plus a fresh random offset across the full stagger window; the first full inventory is not immediately due after every restart. Failed cycles use bounded equal-jitter exponential retry backoff. Set the stagger to 0 to disable added jitter. These 30-second heartbeat and 900-second inventory defaults remain legacy compatibility values, not approved fleet-wide defaults. The ordinary device-presence heartbeat, inventory sync, claim and start flow still use the transitional HTTPS cycle. The persistent NATS path already carries work notifications, progress, lease heartbeats and terminal results. Logical check-in, policy revision synchronization, event-driven policy evaluation and final XML configuration are not implemented; urgent notifications use the persistent NATS path when configured.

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

**Current implementation boundary:** the Agent has opt-in persistent device-certificate-authenticated NATS WSS/TLS; SQL/Core NATS work wake-ups; encrypted inbox deduplication; correlated result, progress and running-lease heartbeat delivery; durable claim acceptance; signed delivery-expiry verification/persistence; synchronized signer trust; and device-scoped Force Cancel with encrypted tombstones and managed process-tree termination. The Agent persists the exact claimed payload and stable acceptance identity in encrypted SQLite before requesting acceptance; Server confirms that receipt idempotently and does not requeue accepted work when the old receive lease expires. The legacy HTTPS installer bootstrap, claim/start, ordinary presence and inventory paths remain transitional. **Not yet implemented:** NATS bootstrap as the installer default, logical check-in/policy/event synchronization, final XML configuration, first-class Instructions/Tasks/Actions/Policies and persistent policy state, package-content distribution, and full public WSS/deployment qualification. Signer Setup activation, maximum offline trust age, delivery-expiry boundary/replay qualification and staged certificate renewal remain open.


### Encrypted local execution journal

Pending job execution state, exact claimed payloads, stable acceptance IDs/timestamps, pending progress/results and cancellation records are stored in the separate encrypted local SQLite database, not in JSON configuration. Journal payloads use AES-256-GCM with random nonces and per-record authenticated data; SQLite runs in WAL mode with full synchronization. Linux/Unix key files are owner-only (0600) inside a private directory (0700); Windows uses current-service-identity DPAPI protection. The pure-Go SQLite driver and Windows system package are BSD-3-Clause licensed. Claim-retirement tombstones and Force Cancel tombstones are separate durable record types. Policy state and broader collected/requested-data persistence remain future work; the encrypted journal currently protects execution, acceptance, result/progress and cancellation state.
