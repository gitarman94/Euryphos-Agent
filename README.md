# Euryphos Agent

**The privileged endpoint service behind Euryphos fleet management.**

Collect system facts. Enforce policies. Make controlled changes. Report what happened.

Euryphos Agent is a separate Go service for managed Windows and Linux computers. The target service runs as root on Linux and SYSTEM on Windows, without interactive user prompts. It is being built to collect broad OS-specific information, monitor system events, enforce server-authored policies and perform endpoint management work.

<sub>Early development · Not production-ready · Platform and end-to-end qualification remain incomplete</sub>

## What it brings to the fleet

- **Endpoint visibility** — broad OS-specific system, registry, kernel, hardware, network, storage, service and installed-software facts.

- **Action boundary:** general application installation/removal (`software.install` / `software.uninstall`) is not a supported Agent action. Linux OS patch scanning/installation is implemented for apt-get, dnf and pacman; Windows/macOS patch executors are not yet implemented.
- **Continuous policy enforcement** — the Server resolves direct-device selections and optional static/dynamic groups into device-scoped assignments. The Agent evaluates only work delivered to its own device; group membership never expands its authority.
- **System-level management** — privileged background operation without interrupting the endpoint user.
- **Protected state** — the Agent maintains an encrypted local SQLite journal for pending execution and durable Force Cancel tombstones; broader policy-state and result-retention still need to be added.

## How it connects

~~~mermaid
flowchart LR
    Agent["Euryphos Agent<br/>on each endpoint"] -.->|"Approved target: outbound NATS WSS/TLS · TCP 443"| NATS["NATS broker tier"]
    NATS -.->|"Inventory, liveness,<br/>jobs and results"| Server["Euryphos Server"]
    Server <--> DB[("Server-owned database")]
~~~

**Target transport (DEC-053/DEC-088):** NATS is a required broker in every supported Euryphos deployment, including the all-in-one profile where it runs on the same host as the Master and SQLite. There is no brokerless small-deployment mode. Each Agent maintains an outbound NATS WSS/TLS connection to its assigned broker on TCP 443. After the WebSocket upgrade, the connection carries the NATS protocol. The Agent presents its individual device certificate and verifies the broker's PKIX chain, certificate purpose and DNS SAN, plus the exact provisioned SPIFFE URI; `InsecureSkipVerify=false` is mandatory. Qualified paths use TLS 1.3 with the approved hybrid group. Agents do not poll the Master API or accept inbound connections.

**Current implementation gap:** the Linux installer now selects the NATS-only bootstrap path (`--enroll-once --nats-bootstrap`) and requires the broker WSS endpoint, dedicated CA bundle, deployment ID and broker SPIFFE identity allowlist. It stores only these non-secret settings in a root-only systemd environment file; the bootstrap credential is kept out of process arguments, Agent configuration, persistent environment files and logs. The pinned-NATS integration still validates the Agent protocol independently of installer/package qualification, which remains open under Server #53 together with the Setup-provisioned broker activation tracked by #22. Normal device presence, inventory, claim/start, signer-trust refresh and other device API requests still use transitional HTTPS/device mTLS; the approved design has no normal Agent-to-Master HTTPS data plane and P3.1.1e owns those migrations. The persistent NATS service receives device-scoped work notifications and delivers terminal results, lease heartbeats and progress with local retry/replay. Signed delivery-expiry manifests are verified against synchronized signer trust before first durable acceptance and are rechecked after restart; the Server independently enforces expiry and signer status. Server #118/#120 qualify live Setup-driven signer revocation, device-mTLS trust refresh and stale-claim rejection after an actual Agent restart. Server #96 remains open for Debian 13 Setup qualification and the owner decision on maximum offline trust age. The Agent rejects plaintext HTTP unconditionally; the legacy `allow_insecure_http` setting is compatibility-only. See the engineering handoff for qualification evidence.

**Target identity and synchronization:** installation supplies the public NATS broker trust chain, XML Agent configuration and a reusable shared bootstrap credential. Its exact scope (recommended: one credential per Euryphos Server deployment) remains an owner decision. The same package supports Configuration Manager distribution, manual installation and non-domain-joined machines; no CM-to-Server API integration or per-machine secret delivery is required. Treat the credential as extractable: it can create a new Server-assigned device UUID only and is not a normal Agent credential. The Agent creates its private key locally, submits a CSR for that UUID and receives an individual Server-issued certificate. Normal NATS WSS/TLS then uses that certificate with per-device permissions: the Agent validates the broker certificate chain, validity and server-authentication purpose against its provisioned NATS root CA with standard DNS SAN verification and exact SPIFFE URI verification, reports its own data and receives work assigned to its device identity.

**Device groups and targeting:** every successfully enrolled device is connected and visible in the fleet independently of group membership. Groups are optional collections—static or rule-based—that make it easier to target policies, information queries/questions and tasks/actions. Operators can also target an individual device directly. Group membership does not change connection state or grant permissions.

Newly assigned policies and Server requests are pushed immediately; logical check-in reconciles requests, policy revisions, renewal status, device facts and queued results.

## Current capabilities

- Linux and Windows inventory-provider foundations.
- Systemd service install/upgrade/repair/uninstall foundations for selected Linux distributions.
- Device-specific credentials and Linux certificate/CSR foundations, including staged renewal over device mTLS: separate protected replacement key/CSR/chain/rotation metadata, Server-controlled eligibility, validated prior-certificate binding and idempotent recovery. Active identity cutover/revocation remain separate.
- Ordinary device-presence heartbeat, periodic inventory, claim acquisition, start acknowledgement and some trust/renewal requests still use transitional HTTPS/device-mTLS routes; terminal results, progress and running-job lease heartbeats use the persistent NATS session. All these Agent operations must move to NATS; HTTPS remains for browser/admin/Setup ingress only.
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
curl -fsSL https://raw.githubusercontent.com/gitarman94/Euryphos-Agent/main/scripts/install.sh | bash -s -- install \
  --server-url https://master.example.com \
  --nats-url wss://broker.example.com:443 \
  --nats-ca-file /etc/euryphos/broker-ca.pem \
  --nats-deployment-id production \
  --nats-broker-identities spiffe://euryphos/production/broker-01/nats
~~~

The installer requires the assigned broker WSS URL, dedicated broker CA bundle, deployment ID and broker SPIFFE URI allowlist. These can be supplied with the `--nats-*` options or corresponding `EURYPHOS_AGENT_NATS_*` variables. The Server URL is retained for transitional device API calls; it is not used as an enrollment fallback. Supply the reusable deployment bootstrap credential through `EURYPHOS_AGENT_BOOTSTRAP_TOKEN` or the hidden interactive prompt. It is passed only to the one-shot NATS enrollment process and never written to the Agent configuration, systemd environment file or command-line arguments. The Server assigns a new device identity without a separate administrator approval step. Broker settings are preserved on upgrade/repair and removed only by `uninstall --purge`. Server issue #53 remains open for installer/package qualification and the Setup-provisioned broker activation workflow (#22); do not treat the installer change as reference-host qualification.

The current `--agent-api-url` / `EURYPHOS_AGENT_API_URL` option configures a transitional device-mTLS HTTPS API used by some remaining Agent operations. It is not the target management transport and must be retired as P3.1.1e migrates those operations to NATS. Do not deploy it as a second/alternate control plane. For development compatibility only, it currently requires the device certificate and a verified Server CA; it does not fall back to bearer authentication when the certificate is missing or rejected.

The HTTPS admin/API and NATS WSS/TLS clients retain standard certificate verification. NATS WSS client/runtime and device mTLS authentication are implemented and integration-tested; public DNS/external ingress and full deployment qualification remain separate gates. The device-mTLS HTTPS API is transitional and is not an approved alternative to NATS. DEC-088 requires standard DNS SAN/PKIX verification against the configured broker endpoint plus the exact provisioned SPIFFE URI SAN, with `InsecureSkipVerify=false`. The former PR #13 custom-verifier prototype sets `InsecureSkipVerify=true` and is rejected; it is not an approved implementation or a pending owner choice.

**Check-in cadence:** heartbeat/check-in and inventory intervals are customer-configurable in seconds. The `random_stagger_seconds` setting currently defaults to 600 seconds (10 minutes); the owner recommended 900 seconds (15 minutes) or greater for larger deployments. Service startup is randomized across the configured window; one-shot installer enrollment skips that delay so installation does not pause for fleet staggering. Successful routine check-ins add a fresh random offset capped at 25% of the configured heartbeat interval, preserving the liveness envelope. Full inventory refresh uses an independent delay of the configured inventory interval plus a fresh random offset across the full stagger window; the first full inventory is not immediately due after every restart. Failed cycles use bounded equal-jitter exponential retry backoff. Set the stagger to 0 to disable added jitter. These 30-second heartbeat and 900-second inventory defaults remain legacy compatibility values, not approved fleet-wide defaults. The ordinary device-presence heartbeat, inventory sync, claim and start flow still use the transitional HTTPS cycle. The persistent NATS path already carries work notifications, progress, lease heartbeats and terminal results. Logical check-in, policy revision synchronization, event-driven policy evaluation and final XML configuration are not implemented. The target requires these operations on NATS without an HTTPS fallback; urgent notifications must use NATS and must not wait for periodic check-in.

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

**Current implementation boundary:** durable acceptance, signed expiry verification, synchronized signer trust, Setup-controlled signer lifecycle and NATS work/results/progress/lease messaging are implemented. P0.3.1 is complete and Server issue #95 is closed. Server #118/#120 prove live Setup-driven revocation and stale-claim rejection after an Agent restart. Remaining P0.3.2 acceptance is Debian 13 Setup qualification and the owner decision on maximum offline trust age (Server [#96](https://github.com/gitarman94/Euryphos/issues/96)). The Linux installer now uses NATS-only bootstrap; claim/start/presence/inventory and other routine data flows still use transitional HTTPS until P3.1.1e.


### Encrypted local execution journal

Pending job execution state, exact claimed payloads, stable acceptance IDs/timestamps, pending progress/results and cancellation records are stored in the separate encrypted local SQLite database, not in JSON configuration. Journal payloads use AES-256-GCM with random nonces and per-record authenticated data; SQLite runs in WAL mode with full synchronization. Linux/Unix key files are owner-only (0600) inside a private directory (0700); Windows uses current-service-identity DPAPI protection. The pure-Go SQLite driver and Windows system package are BSD-3-Clause licensed. Claim-retirement tombstones and Force Cancel tombstones are separate durable record types. Policy state and broader collected/requested-data persistence remain future work; the encrypted journal currently protects execution, acceptance, result/progress and cancellation state.
