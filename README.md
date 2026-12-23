# Euryphos Agent

**The privileged endpoint service behind Euryphos fleet management.**

Collect system facts. Enforce policies. Make controlled changes. Report what happened.

Euryphos Agent is a separate Go service for managed Windows and Linux computers. The target service runs as root on Linux and SYSTEM on Windows, without interactive user prompts. It is being built to collect broad OS-specific information, monitor system events, enforce server-authored policies and perform endpoint management work.

<sub>Early development · Not production-ready · Platform and end-to-end qualification remain incomplete</sub>

## What it brings to the fleet

- **Endpoint visibility** — broad OS-specific system, registry, kernel, hardware, network, storage, service and installed-software facts.

- **Instruction execution:** one-time Questions/queries, Actions and Task steps are device-scoped instructions dispatched through the same Job/NATS execution lifecycle. Questions collect/evaluate information; Actions perform operations; Tasks sequence them. The current inventory Question uses `inventory.refresh`; only explicitly registered Agent action handlers and validated parameters are executed. No arbitrary UI-supplied code is accepted.
- **Action boundary:** general application installation/removal (`software.install` / `software.uninstall`) is not a supported Agent action. Linux OS patch scanning/installation is implemented for apt-get, dnf and pacman; Windows/macOS patch executors are not yet implemented.
- **Continuous policy enforcement target** — the Server resolves direct-device selections and optional static/dynamic groups into device-scoped assignments. Assignment snapshots and assignment-change wake notifications use NATS; the Agent currently stores/synchronizes opaque revisions but Policy evaluation/enforcement is not implemented. Group membership never expands the Agent's authority.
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

**Current implementation status:** The Linux installer performs restricted NATS bootstrap and requires the assigned broker WSS endpoint, dedicated CA bundle, deployment ID and broker SPIFFE identity allowlist. It keeps bootstrap credentials out of process arguments, Agent configuration, persistent environment files and logs. The persistent runtime uses authenticated device-certificate NATS WSS/TLS for device-scoped work notifications, presence, Job lifecycle, inventory, progress, results, Force Cancel, Policy snapshot/wake, certificate renewal/rotation and signed CRL bootstrap/refresh. NATS is mandatory; broker failure is handled by durable local state and NATS retry, never HTTPS fallback. Agent PR [#87](https://github.com/gitarman94/Euryphos-Agent/pull/87) removes the production Agent Server HTTP request/client path and ServerURL/AgentAPIURL configuration. Its repository-wide CI guard scans production Go files (excluding tests, vendored code and Git metadata) and fails on net/http imports, retired Server URL/API symbols and outbound HTTP request/client APIs. Installer tests verify rejection of retired URL flags/environment values and removal of obsolete JSON keys during repair while preserving device identity. The code-bearing Agent source/test revision is `8f0bd4d`; Agent PR/push validation on that revision ([#50501330769](https://github.com/gitarman94/Euryphos-Agent/actions/runs/50501330769), [#50501327014](https://github.com/gitarman94/Euryphos-Agent/actions/runs/50501327014)) passed Go tests/vet, installer migration tests, the transport guard, pinned-broker enrollment, Linux/Windows/macOS builds, Linux packaging, Windows process-tree checks and supply-chain validation. The handoff-only Agent revision `29f1ad8` passed exact-head PR/push validation ([#50503423390](https://github.com/gitarman94/Euryphos-Agent/actions/runs/50503423390), [#50503416996](https://github.com/gitarman94/Euryphos-Agent/actions/runs/50503416996)); the later README/handoff refresh at current head `c6744527` also passed exact-head PR/push validation ([#50504539931](https://github.com/gitarman94/Euryphos-Agent/actions/runs/50504539931), [#50504536018](https://github.com/gitarman94/Euryphos-Agent/actions/runs/50504536018)). Both documentation commits leave Agent runtime and installer source unchanged. Server PR [#194](https://github.com/gitarman94/Euryphos/pull/194) removes the separate Agent mTLS listener and device HTTP routes while retaining administrator/browser/Setup HTTPS. Its legacy-state upgrade cleanup is root-only in systemd pre-start and rejects special permission bits in addition to unsafe type/owner/mode/path conditions. The paired Server/NATS lifecycle test [#50503669858](https://github.com/gitarman94/Euryphos/actions/runs/50503669858) passed with Server head `c51817b` and exact Agent head `29f1ad8`. Both PRs remain open/draft/unmerged. Owner-workstation trust import/removal and Setup restart/reconnect, independent review, full-system Debian 13/systemd/SELinux-Enforcing VM or bare-metal qualification and external Agent WSS enrollment remain outstanding under Server issues [#173](https://github.com/gitarman94/Euryphos/issues/173), [#22](https://github.com/gitarman94/Euryphos/issues/22) and [#53](https://github.com/gitarman94/Euryphos/issues/53). CRL freshness and established-session behavior remain owner decisions under [#107](https://github.com/gitarman94/Euryphos/issues/107). The Agent is not production-qualified.

**Target identity and synchronization:** installation supplies the public NATS broker trust chain, XML Agent configuration and a reusable shared bootstrap credential. Its exact scope (recommended: one credential per Euryphos Server deployment) remains an owner decision. The same package supports Configuration Manager distribution, manual installation and non-domain-joined machines; no CM-to-Server API integration or per-machine secret delivery is required. Treat the credential as extractable: it can create a new Server-assigned device UUID only and is not a normal Agent credential. The Agent creates its private key locally, submits a CSR for that UUID and receives an individual Server-issued certificate. Normal NATS WSS/TLS then uses that certificate with per-device permissions: the Agent validates the broker certificate chain, validity and server-authentication purpose against its provisioned NATS root CA with standard DNS SAN verification and exact SPIFFE URI verification, reports its own data and receives work assigned to its device identity.

**Device groups and targeting:** every successfully enrolled device is connected and visible in the fleet independently of group membership. Groups are optional collections—static or rule-based—that make it easier to target policies, information queries/questions and tasks/actions. Operators can also target an individual device directly. Group membership does not change connection state or grant permissions.

Policy assignment and withdrawal changes wake the Agent immediately over NATS so it can fetch the authoritative revision-pinned snapshot. UI-originated Questions/queries are one-time typed instructions on the shared Job/NATS lifecycle, not a separate request protocol. Broader device-fact and queued-result reconciliation remains unfinished.

## Current capabilities

- Linux and Windows inventory-provider foundations.
- Systemd service install/upgrade/repair/uninstall foundations for selected Linux distributions.
- Device-specific credentials and Linux certificate/CSR foundations, including NATS-only staged renewal:
- NATS paths merged on both mains include device-presence heartbeat, Job claim acquisition, durable acceptance, execution-start acknowledgement, all current inventory category uploads/history, work notifications, terminal results, progress, running-job lease heartbeats, Force Cancel, Policy assignment/withdrawal wake/snapshot sync, renewal staging, activation/rollback/finalization and signed Server CRL bootstrap/refresh.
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

The Agent is maintained as one Go module and one shared runtime implementation. Build artifacts for Windows and Linux targets are produced from this same source tree by selecting `GOOS` and `GOARCH`; there is no separate Windows Agent fork or duplicated runtime. Build-tagged files are limited to operating-system primitives that genuinely differ, such as service/process control, protected key storage and filesystem permission/ACL checks. Transport, authorization and job lifecycle remain in shared code. Cross-builds prove compilation only; native OS tests and host qualification are still required before claiming runtime support.

## Supply-chain validation

CI generates SPDX JSON and CycloneDX JSON SBOMs with pinned FOSS Syft, checks dependency licenses with pinned FOSS Grant, and runs govulncheck. Reports are retained as workflow artifacts. License checks fail closed on missing or unapproved licenses; vulnerability findings are currently report-only pending baseline review. This CI tooling is not installed on managed endpoints.

## Build from source

Requires Go 1.27.0 or later; the repository pins toolchain Go 1.27.5 for the required hybrid PQC TLS groups.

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
  --nats-url wss://broker.example.com:443 \
  --nats-ca-file /etc/euryphos/broker-ca.pem \
  --nats-deployment-id production \
  --nats-broker-identities spiffe://euryphos/production/broker-01/nats
~~~

The installer requires only the assigned broker WSS URL, dedicated broker CA bundle, deployment ID and broker SPIFFE URI allowlist for transport configuration. These can be supplied with the `--nats-*` options or corresponding `EURYPHOS_AGENT_NATS_*` variables; no Server URL or device API URL is accepted or written to Agent configuration. Existing installations have those retired settings removed during upgrade/repair while device identity and unrelated Agent settings are retained. The Agent's control, data, enrollment and certificate lifecycle traffic uses authenticated NATS WSS/TLS only, with no HTTPS client or fallback. The paired Server PR [#194](https://github.com/gitarman94/Euryphos/pull/194) removes the dedicated Agent listener and its device HTTP routes. It also removes Setup activation/recovery routes, the mTLS provisioning UI and the obsolete PKI listener helper. PKI now rejects `Service=agent` internal-service server/client identities; Agent endpoints use endpoint-device certificates. Existing Server installs clean stale legacy listener variables and activation journals at service pre-start through an idempotent PKI migration command. Server Go and pinned-NATS checks must pass on the current PR head before paired acceptance. Supply the reusable deployment bootstrap credential through `EURYPHOS_AGENT_BOOTSTRAP_TOKEN` or the hidden interactive prompt. It is passed only to the one-shot NATS enrollment process and never written to the Agent configuration, systemd environment file or command-line arguments. The Server assigns a new device identity without a separate administrator approval step. Broker settings are preserved on upgrade/repair and removed only by `uninstall --purge`. Server issue #53 remains open for installer/package qualification and the Setup-provisioned broker activation workflow (#22); do not treat the installer change as reference-host qualification.

Agent-side Server URL/API settings, the general HTTP request/client path and device-mTLS HTTP client are removed. Server PR #194 removes the dedicated Agent mTLS listener and device HTTP routes; the browser/admin/Setup HTTPS plane remains for human access.

The Server's browser/admin/Setup HTTPS ingress remains available, but the Agent has no HTTPS API client: all Agent management and data traffic uses authenticated NATS WSS/TLS. NATS WSS client/runtime and device certificate authentication are implemented and integration-tested; public DNS/external ingress and full deployment qualification remain separate gates. The Server's separate Agent mTLS listener/routes and Setup/PKI provisioning plane are removed by Server PR #194. This does not alter the browser/admin/Setup HTTPS ingress and does not provide an Agent HTTP fallback. DEC-088 requires standard DNS SAN/PKIX verification against the configured broker endpoint plus the exact provisioned SPIFFE URI SAN, with `InsecureSkipVerify=false`. The former PR #13 custom-verifier prototype sets `InsecureSkipVerify=true` and is rejected; it is not an approved implementation or a pending owner choice.

**Check-in cadence:**

## Supply-chain tooling

Server and Agent release pipelines use a FOSS baseline: Syft (Apache-2.0) for SPDX/CycloneDX SBOM generation, Grant (Apache-2.0) for component-license review, and govulncheck (BSD-3-Clause) for Go vulnerability analysis. Go vulnerability database records are CC-BY 4.0 and require attribution. Grype (Apache-2.0) is conditional on auditing and limiting its upstream vulnerability feeds to commercially compatible sources. Exact tool versions, release verification and full transitive-license checks remain release-pipeline work. These tools are not Agent runtime dependencies.

## Configuration and privacy

- Linux config: `/etc/euryphos/agent.json`
- Windows config: `%ProgramData%/Euryphos/agent.json`
- Protect configuration and identity material with operating-system permissions.
- A client-level control to disable GPS/location collection is required. The current implementation has GPS disabled by default; the final default and remote-policy precedence still require owner confirmation.

## Further detail

- [Server README and product overview](https://github.com/gitarman94/Euryphos/blob/main/README.md)
- [Canonical implementation backlog and owner-approved requirements](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md)
- [Server continuation handoff and architecture boundaries](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md)
- [Agent engineering handoff](docs/PROJECT_HANDOFF.md)

## Licensing

Euryphos-Agent is source-available under the custom **Euryphos Personal Use License (EPUL) 1.0** only for material the applicable rights holder is authorized to license. It is not OSI-approved open source. Prior GPL-3.0 and third-party rights remain in force; see [LICENSE](LICENSE).


## Instruction expiry and force cancellation — approved target

Delivery TTL applies only before an instruction is received/accepted by the Agent. If the deadline passes before receipt, the Agent rejects the instruction. Once received/accepted before the deadline, the instruction remains valid even if it has not started and remains locally queued. It may execute and finish after delivery TTL expiry and must return its output; result retention has a separate TTL.

The Server provides fleet-wide Force cancel for an instruction. Connected Agents attempt to stop matching running processes and report the outcome. An offline Agent may continue running because it cannot receive the request. The Server retains each device-scoped NATS control in its SQL outbox until the Agent's correlated NATS outcome is acknowledged. On reconnect, the Server replays the control over NATS; the Agent reconciles its encrypted local tombstone before ordinary queued work, stops matching work still running, prevents canceled pending work from starting, and reports already-completed work without rerunning it. No HTTPS cancellation poll or outcome fallback is used.

**Current implementation boundary:**


### Encrypted local execution journal

Pending job execution state, exact claimed payloads, stable acceptance IDs/timestamps, pending progress/results and cancellation records are stored in the separate encrypted local SQLite database, not in JSON configuration. Journal payloads use AES-256-GCM with random nonces and per-record authenticated data; SQLite runs in WAL mode with full synchronization. Linux/Unix key files are owner-only (0600) inside a private directory (0700); Windows uses current-service-identity DPAPI protection. The pure-Go SQLite driver and Windows system package are BSD-3-Clause licensed. Claim-retirement tombstones and Force Cancel tombstones are separate durable record types. Policy state and broader collected/requested-data persistence remain future work; the encrypted journal currently protects execution, acceptance, result/progress and cancellation state.

## Certificate Recovery Safe Mode

If the Agent's device certificate expires, is confirmed revoked, or cannot be used for normal authentication, the Agent must enter persistent **Certificate Recovery Safe Mode** rather than become permanently unreachable. Safe Mode disables normal Policy and Instruction/Job handling, arbitrary command/script execution and ordinary device messaging authority. It permits only independently authenticated, Server-authorized recovery communication: identity/health and certificate diagnostics, replacement certificate receipt and installation, proof-of-possession, and a narrowly defined allowlist of repair operations.

The recovery credential must be independent of the failed certificate. Recovery operations are bounded, replay-resistant and audited; a revoked certificate is never reinstated. Normal operation resumes only after the replacement identity is verified and a new normal session is established. Safe Mode is not a guarantee against an attacker with full OS/root control of the endpoint.

## Agent security requirements: PKI, PQC and protective states

The Agent must implement the cross-repository [Security, PKI and post-quantum cryptography blueprint](https://github.com/gitarman94/Euryphos#security-pki-and-post-quantum-cryptography-blueprint) as a mandatory design constraint. It must not claim FIPS validation or government authorization based only on using an approved algorithm.

- Preserve Agent-generated unique device private keys and per-device certificates. Keep the exceptional recovery credential and trust hierarchy independent of the normal device certificate and issuing intermediate.
- Prefer non-exportable hardware-backed key storage where available and qualified; provide a documented least-privilege software-protected fallback. Assume a live OS/root compromise may invoke keys even if they are non-exportable.
- Support versioned, policy-controlled cryptographic profiles and crypto-agile protocol/certificate handling. PQC requirements must distinguish ML-KEM key establishment from ML-DSA/SLH-DSA signatures. Do not add proprietary crypto or silently downgrade when the Server requires PQ/hybrid mode.
- Validate TLS/NATS, certificate-chain, update-signature, recovery-authentication and platform-library support separately. Protect signed updates and recovery artifacts against replay, substitution and rollback.
- Persist Certificate Recovery Safe Mode and Device Protective Mode independently across service restarts/upgrades/reboots as specified by the approved policy. Safe Mode permits only fixed-purpose, Server-authorized recovery operations; Protective Mode enforces the configured containment profile. Both require authenticated release, bounded behavior, audit and tested rollback/recovery.
- Treat TPM, Secure Boot, OS firewall, user-session lock and BIOS/UEFI controls as platform-specific capabilities. Report support and enforcement evidence accurately; never imply that Agent-local controls defeat a fully privileged OS attacker.
- Provide tests for crypto negotiation, downgrade rejection, key protection, certificate expiry/revocation, recovery hierarchy failure, replay/rollback, offline recovery, Protective Mode persistence and platform-specific failure handling.

## Owner decision: PQC-first architecture

**Decision: Euryphos is to be designed and implemented as a post-quantum-first system from the development stage.** PQC is the target architecture for new cryptographic capabilities, not an optional future enhancement and not something deferred until production.

- Use standardized NIST post-quantum algorithms as the primary target: FIPS 203 ML-KEM for key establishment and FIPS 204 ML-DSA / FIPS 205 SLH-DSA for signatures, selecting parameter sets and signature schemes by the applicable security profile and interoperability requirements. Track NIST's ongoing evaluation and standards updates; do not assume today's standards will never change.
- Design TLS, NATS, device PKI, recovery PKI, enrollment, certificate renewal/revocation, code/package signing, update verification and stored-data key management around PQC capability from the outset. New protocol and storage designs must not hard-wire RSA/ECDSA-only assumptions.
- Prefer PQC-capable operation as the normal target. Classical public-key cryptography is permitted only as a documented, time-bounded interoperability transition or exception where a required dependency cannot yet support the selected PQC profile. Such exceptions require explicit policy, inventory, risk owner, compensating controls and a retirement milestone. No silent downgrade or automatic classical-only fallback.
- Where interoperability requires it, use standards-based hybrid classical-plus-PQC key establishment during transition. Hybrid mode must be explicitly negotiated, downgrade-resistant, tested and observable. It is a migration bridge, not a reason to postpone PQC deployment.
- For new Euryphos-controlled trust and signing components, require PQC-ready certificate/key formats and signing/verification architecture. Deploy PQ signatures when supported by the actual PKI, certificate profile, protocol, libraries and target platforms; where not yet interoperable, preserve crypto-agile interfaces and record the exact blocker and migration gate. Do not invent proprietary certificate formats or algorithms.
- Treat cryptographic agility as mandatory: algorithm identifiers, parameter sets, key sizes, certificate profiles, trust anchors, protocol capabilities and persisted metadata must be versioned and replaceable. Define minimum strengths, allowed/denied algorithms, downgrade prevention, deprecation and emergency algorithm replacement.
- Target the strictest intended deployment profile, including a separately governed NSA CNSA 2.0 profile for National Security Systems where required. CNSA 2.0 is not interchangeable with a generic NIST/FIPS profile; verify exact algorithm, protocol, product and validation requirements for the deployment.
- PQC does not replace conventional security engineering. Retain defense in depth, secure randomness, key custody, validated cryptographic modules where mandated, certificate identity and revocation checks, least privilege, signed updates, audit integrity, threat modeling and independent review.
- Do not claim FIPS 140-3 validation, NIST SP 800-53 compliance, FedRAMP authorization or CNSA 2.0 compliance without the required exact module/product/deployment evidence. Algorithm selection alone is not validation or authorization.

**Implementation gate:** before production, demonstrate PQC-capable TLS/NATS and PKI interoperability on every supported platform; PQ/hybrid negotiation and downgrade rejection; device and recovery key lifecycle; PQ-capable signing and update verification; performance/resource behavior at fleet scale; rotation and emergency algorithm replacement; and a documented exception register for every remaining classical dependency. If a mandatory PQC path is not available in a dependency, mark that capability as a release/security qualification blocker rather than silently weakening the profile.

**Threat context:** AI-assisted cryptanalysis and quantum computing increase the urgency to migrate, but public claims about an immediately practical break of deployed RSA/ECC or standardized PQC must be evaluated against independently reviewed evidence. NIST's 2026 statement reports confidence in its PQC standards while calling for accelerated migration and continued reassessment. The architecture must be adaptable as evidence and standards evolve.

