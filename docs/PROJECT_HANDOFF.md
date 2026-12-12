# Euryphos-Agent — Continuation Handoff

**Snapshot:** 2026-12-12  
**Repository:** [gitarman94/Euryphos-Agent](https://github.com/gitarman94/Euryphos-Agent)  
**Server:** [gitarman94/Euryphos](https://github.com/gitarman94/Euryphos)  
**Maturity:** early development; not production-ready.

This file is the Agent continuation note. The Server [Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) is the cross-repository source of truth for scope, decisions, dependencies and active work. Keep implementation history in GitHub.

## NEXT DEVELOPMENT PRIORITY — PQC FOUNDATION (P0.0; START HERE)

**The next development increment must begin with mandatory PQC Gate 0, then proceed directly to Gate 1. Do not select a lower-priority feature first.**

1. Read Server issue [#183](https://github.com/gitarman94/Euryphos/issues/183) and the canonical [Server Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md).
2. The initial Agent-specific Gate 0 source inventory is recorded below and the cross-repository inventory is in the [Server continuation handoff](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md#gate-0-initial-cross-repository-inventory-2026-12-11). Server PR #184 and Agent PR #79 were merged after their Go validation, supply-chain and Windows process-tree checks passed. Close the unresolved direct WSS TCP 443 listener/certificate topology, deployed broker verification, full exception register and broker downgrade evidence before declaring Gate 0 complete.
3. Then implement the Gate 1 disposable pinned-NATS proof: hybrid ML-KEM TLS 1.3 on Agent-to-NATS WSS/TCP 443, observable negotiated group, explicit PQC-required fail-closed behavior, downgrade rejection, reconnect/restart/rotation/renewal/CRL regressions and Linux/Windows performance evidence.
4. Keep Agent changes paired with Server changes where required. Update #183 and both handoffs with evidence, blockers and the exact next step. Do not change live certificate/key storage, trust hierarchy or NATS identity formats before interoperability and rollback are proven.


### Agent-specific Gate 0 findings — 2026-12-11

- Agent declares Go 1.27.0 / toolchain 1.27.4 and uses nats.go v1.48.0, nkeys v0.4.17 and jwt/v2 v2.8.3.
- newAgentNATSTLSConfig in cmd/euryphos-agent/nats_transport.go restricts TLS to 1.3 and SecP384r1MLKEM1024, verifies broker certificate/identity and current signed CRL, and uses the configured device certificate for mTLS after enrollment. Existing TestAgentNATSTLSHandshakeVerifiesDNSAndNegotiatesHybridPQC completes an in-process socket TLS handshake and asserts the negotiated TLS 1.3 group. The new TestAgentNATSTLSRejectsClassicalOnlyBroker adds a classical-only X25519 peer negative case (CI pending). The separate Server workflow `.github/workflows/nats-agent-server-e2e.yml` downloads the SHA-256-pinned NATS Server v2.15.3 binary and runs the Agent binary through real WSS enrollment and a later certificate-authenticated device session. The Agent TLS config restricts groups to SecP384r1MLKEM1024, so successful live sessions require hybrid negotiation. That happy-path run does not capture the actual negotiated `CurveID`, test a classical-only peer against the broker, or exercise public TCP 443. The Gate 0 regression suite also adds `TestAgentNATSTLSRejectsUnapprovedInspectionCA`: a peer with the correct DNS name, SPIFFE identity and hybrid group but a CA absent from the dedicated Agent trust bundle must fail the TLS handshake. The current TLS verification callback does not expose the negotiated `ConnectionState.CurveID` or TLS version in a structured runtime diagnostic; Agent connection logging currently reports connection state but not the negotiated hybrid group. Gate 1 must add explicit, secret-safe negotiated-profile observability.
- Agent device key generation in device_identity.go is ECDSA P-256; CSR and certificate handling is X.509/PKCS#8 PEM. That device identity signature is classical and belongs in the Gate 2 migration register, not confused with hybrid TLS session key establishment. The enrollment flow now performs a native device-key storage platform preflight before the NATS bootstrap exchange; unsupported platforms fail closed before any Server device row can be created.
- The Agent receives and validates the Server signed CRL over NATS bootstrap/refresh and enforces it during broker TLS validation. The CRL is currently signed by the classical ECDSA-based issuing PKI.
- Agent execution state is stored in encrypted SQLite using AES-256-GCM and a random 32-byte key. Unix stores the key in an owner-only file; Windows protects the state key with DPAPI under the current Windows service identity. This does not protect an Agent device identity key: `ensureEndpointDeviceIdentity` returns without creating device identity material on non-Linux platforms, and `UseDeviceCertificate` is rejected outside Linux. Certificate-authenticated Agent NATS sessions are therefore Linux-only today; Windows device identity/mTLS must be designed with the Gate 2 PQ signature/key-store architecture, not implemented as a new ECDSA-only compatibility path.
- Transitional Agent HTTPS/mTLS client code remains in device_transport.go while Server #173 retires legacy endpoints. Keep it visible in the inventory until its callers and the Server listener/routes are removed; do not make it a new supported management transport.
- The Agent has no inbound management listener. The broker WSS address is supplied by configuration, but the external TCP 443 ingress/termination path is not present in this repository. Validate the complete deployment route with Server Setup before claiming a PQC-protected public Agent connection.
- Agent release/update signing and verification must be reviewed as part of the cross-repository Gate 0 asset register; do not infer that a GitHub build attestation is an Agent-enforced PQ signature.

**Gate 0 Agent closure remains blocked** on the approved non-overlapping public TCP 443 topology, deployed broker runtime evidence, the complete classical-crypto exception register, approved endpoint profile and explicit broker/public-ingress downgrade evidence. Windows currently has DPAPI protection for its local-state key but no device certificate/mTLS implementation; track that as a Gate 2 PQ identity/key-storage dependency, not a Gate 0 validation gap. Do not alter live Agent keys, certificate format, trust bundle, CRL format or NATS identity/authentication format in this gate.


Gate 2 (ML-DSA identity/signatures, PKI/recovery and NATS identity compatibility) follows the transport proof. Gate 3 is required before production. Independent non-cryptographic Agent work may continue only if it does not add classical-only dependencies. PQC is mandatory now; this is not an optional future task.

## Product intent and boundaries

The Agent is a separate Go service targeting managed Windows and Linux endpoints. Linux currently has the complete device-certificate-authenticated NATS session path. Windows builds and has DPAPI-protected local state, but device certificate identity creation and certificate-authenticated NATS sessions are not implemented there yet; do not infer runtime transport parity from cross-builds. Agent enrollment now rejects Windows/macOS before sending the bootstrap request, so an unsupported platform cannot create an orphan Server-side device record. Startup identity preparation also fails explicitly when native key storage is unavailable. It runs as root on Linux and SYSTEM on Windows, without user prompts, and collects broad system facts, receives authorized work, evaluates server-authored policies and performs controlled OS/system actions.

- No inbound management listener; normal connectivity is outbound to the assigned NATS broker over WSS/TLS TCP 443.
- No Agent-to-Agent access, arbitrary network relay/proxy or unrestricted remote-shell product.
- General software installation/removal is not an Euryphos action. Installed-software inventory and OS patch management are distinct; Linux package patch scanning/install currently supports apt-get, dnf and pacman.
- Devices are visible independently of optional groups. The Server resolves direct-device selections and optional static/dynamic group membership into an immutable per-device target snapshot for each operation. The Agent receives device-scoped work only; it does not expand group rules, and membership never grants cross-device authority.
- **Unified instruction execution:** Questions/queries collect or evaluate information; Actions perform operations; Tasks sequence Questions and Actions; persistent Policies define desired state. Every one-time Question/query, Action or Task step is a typed, revision-pinned, device-scoped instruction delivered through the shared Job/NATS execution lifecycle. The Agent maps validated identifiers and parameters to registered code handlers; it does not execute arbitrary UI-supplied code. The bounded inventory Question already uses `inventory.refresh` through this same path. There is no separate administrator information-request transport. Policy assignment/snapshot synchronization is a separate long-lived configuration lifecycle; future policy-generated work uses the common instruction execution path after its semantics are approved.
- macOS is deferred. Do not advertise or certify it as supported.

## Approved architecture and invariants

- NATS is a required broker in every supported deployment profile. The all-in-one profile runs NATS on the same host as Master and SQLite; larger deployments may separate/scale the broker tier. Agent does not poll or use the Master HTTPS API for normal management traffic in the target design and does not accept inbound Server connections. Private Server-to-broker connections use native NATS/TLS.
- Agent-facing transport: NATS over WSS/TLS on TCP 443; TLS 1.3 with P-384 + ML-KEM-1024 on qualified paths; standard PKIX chain/validity/purpose and DNS SAN verification plus exact provisioned SPIFFE URI verification; `InsecureSkipVerify=false`.
- Enrollment: a reusable shared bootstrap credential is extractable and bootstrap-only. Server allocates a new permanent UUID; Agent creates its private key locally and submits a UUID-bound CSR; Server issues a unique device certificate. No second admin approval follows valid bootstrap.
- Certificate trust and Agent identity are separate from Server/browser identities. On the current Linux runtime, the Agent authenticates with its own device certificate and is authorized only for its own NATS subjects. Windows device certificate storage/authentication remains a Gate 2 dependency.
- Keep policy/execution/result/claim state in encrypted local SQLite. Server SQL is authoritative centrally; NATS is routing, not durable storage. Current implemented work delivery is SQL outbox + Core NATS + encrypted Agent journal; the owner-approved target still requires JetStream durable instruction/ack/result streams and JetStream Object Store package delivery. Do not claim those target integrations are implemented.
- Optional instruction delivery TTL is a Server-owned deadline stored with the claim. The Agent persists the received job before requesting durable acceptance; the Server checks its own clock and returns `410 delivery_expired` when the deadline has passed. The Agent removes that unaccepted claim from its encrypted journal. An acceptance already recorded by the Server remains valid and idempotent after the deadline, including retry after a lost acknowledgement. No delivery-specific signer key or trust snapshot is involved.
- Force Cancel must distinguish request/receipt from verified process termination. An offline endpoint may continue until reconnects; never report it stopped without confirming the process outcome.
- Full Server owner decisions and open policy values (delivery TTL default, bootstrap scope/rotation/quotas, heartbeat cadence, policy runtime and other unresolved semantics) are in the [canonical Server decision register](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md#owner-decision-register). Do not invent defaults.

## Current implementation

- Broad Windows/Linux inventory foundations and endpoint identity facts; Linux apt/dnf/pacman patch scan/install.
- Directory facts for group targeting: Linux SSSD AD/LDAP provider/domain, LDAP-DN-derived DNS domain, root-first OU path and AD site; Windows AD site. This supplies inventory attributes only; it does not add group-based authorization or implement active Policy reconciliation. Agent PR #62 is the implementation checkpoint linked to Server #54.
- HTTPS-by-default URL handling, customer Server CA bundle validation, redirect rejection and unconditional plaintext HTTP rejection.
- Agent-generated local key/CSR and protected certificate receipt; device-certificate-authenticated WSS session and per-device subject permissions.
- CRL handling: refreshes the signed Server CRL over device mTLS; binds its issuer to the verified TLS chain; verifies signature, freshness and monotonic number; stores it in protected local state; enforces revocation for Server HTTPS and NATS broker TLS; and reconnects NATS after persisting a newer list. The refresh throttle is two seconds, not a periodic refresh guarantee. Explicit freshness/established-session propagation policy and Debian 13 qualification remain open under Server #107.
- Explicit NATS-only bootstrap CLI mode: `--enroll-once --nats-bootstrap`; enrollment without the NATS flag is rejected and the legacy HTTPS enrollment call has been removed from the Agent. The paired Server change removes `POST /api/v1/enrollment`. The Linux installer saves broker WSS/CA/deployment/SPIFFE settings in root-only `/etc/euryphos/agent-nats.env`, loads them through systemd and resumes interrupted certificate issuance using the saved device identity and local key/CSR. The bootstrap credential is not written to configuration, the environment file or arguments; an already-published, valid certificate is recovered locally without reusing the shared credential. Server #53 remains open for full-system installer/package qualification and Setup-provisioned broker activation.
- Persistent NATS runtime is configuration-dependent. SQL outbox/Core NATS work notifications, encrypted inbox receipts/deduplication, correlated terminal results, progress, running-lease heartbeats, Force Cancel, versioned device-presence check-in, Job claim acquisition, durable acceptance, execution-start acknowledgement, inventory upload/history, revision-pinned Policy snapshot sync and assignment/withdrawal wake are implemented with durable retry/replay. Work notifications are retained in the encrypted inbox until a correlated `work_received_ack` arrives after the Server commits the matching SQL outbox acknowledgement. The Agent retries outstanding receipts from each NATS cycle, including after a Server commit whose reply was lost, and accepts an idempotent `already_acknowledged` response before retiring the entry. JetStream business consumers/streams and Object Store package delivery remain unimplemented target architecture. Acceptance is implemented across Server PR #158 (`ba12b124`) and Agent PR #61 (`93d81db`): the Agent sends its stable journaled acceptance receipt over authenticated per-device NATS request/reply, requires a correlated acknowledgement, and has no production HTTPS fallback. Agent PR #67 (`bcbec41`) and Server PR #162 (`b0530599`, schema v37) are merged. The Server commits a durable per-device wake event in the assignment/withdrawal transaction; the Agent validates it, stores it in its encrypted inbox before acknowledging, and wakes the existing Policy snapshot sync cycle. The live pinned-NATS Agent/Server E2E and post-merge Agent checks passed. The wake carries no Policy definition and adds no evaluation/enforcement.
- Durable Job acceptance is complete on main: the Agent persists the exact claim payload and stable acceptance ID/timestamp in encrypted SQLite before sending the versioned request on its authenticated per-device NATS .results subject. It requires a correlated acknowledgement, maps typed negative results including delivery expiry, and reuses the same durable receipt after lost replies/restarts. There is no HTTPS fallback. Server and Agent PRs #158/#61 are merged; paired live-broker integration and post-merge Server/Agent validation passed.
- Delivery TTL: optional Server-owned claim deadline, checked against the Server clock before first durable acceptance. Agent persists the received claim and acceptance receipt in encrypted SQLite. A first acceptance after expiry returns `410 delivery_expired` and the Agent discards that unaccepted local claim; an acceptance already recorded before expiry remains valid on retry after a lost acknowledgement. Server #95 retains expiry-boundary and pinned-NATS restart/replay qualification. No signature or additional trust key is used for TTL.
- **Merged paired NATS-only transport increment (Agent PR #72 / Server PR #175):** Force Cancel controls/outcomes, durable work receipts, ordinary Job progress/results, running-claim heartbeats and old-claim/tombstone resolution use authenticated per-device NATS with correlated acknowledgements and encrypted local retry. The Agent persists controls, receipts, progress, results and claim tombstones locally and retires them only after the corresponding positive ACK/Server authorization. Server claim resolution retains SQL authority for `retain`, `retire` and `retire_if_not_started`; the old claim-resolution HTTPS route is absent with a 404 regression. Exact-head Agent Go/Windows/supply-chain and Server Go/supply-chain/live pinned-NATS checks passed before merge.
- Encrypted local journal currently persists in-flight execution, accepted claims, queued results/progress, claim retirement and cancellation records. Broader collected/requested-data and persistent policy database are future work.

## Transitional transport boundary

The remaining Agent HTTP/device-mTLS operations are known implementation gaps, not supported alternate transports. Owner direction is NATS 100% or nothing: no Agent HTTPS path or fallback is acceptable in the completed product. Server issue [#173](https://github.com/gitarman94/Euryphos/issues/173) is the release-blocking migration and final source audit.
- **Next paired increment:** renewal staging is merged in Server #177 / Agent #74. Merged Server PR [#178](https://github.com/gitarman94/Euryphos/pull/178) / Agent PR [#75](https://github.com/gitarman94/Euryphos-Agent/pull/75) migrate activation, rollback and finalization to authenticated per-device NATS. The Agent signs with the staged replacement key for activation, the previous key for rollback after reconnecting the old identity within the Server overlap window, and the active replacement key for finalization. Exact-head Server Go/vet/package/deployment/build/cross-build/supply-chain validation #48849556646 and live pinned-NATS integration #48849556659 passed; Agent Go/vet/Linux build/Windows+macOS cross-build/Windows process-tree/installer+transport guard/supply-chain validation #48847826253 passed. The paired control PRs #178/#75 are merged. **Remaining after this increment:** signed CRL distribution/refresh over NATS; retire Agent ServerURL/AgentAPIURL and device-mTLS HTTP client/routes only after every caller is migrated; final HTTPS source audit. CRL freshness and established-session policy remain owner decisions under Server #107.

Administrator Questions/queries are not a separate transport: the bounded inventory Question already materializes an `inventory.refresh` Job and uses the shared NATS work/claim/acceptance/start/result lifecycle. Broader typed Question evaluators and Console authoring/results are P0.4 work on that same instruction lifecycle. Genuine Agent-originated urgent device-fact/event notifications may require separate typed NATS event contracts.

Job execution-start acknowledgement is merged on both mains: Agent PR #64 (`d71da83`) and Server PR #159 (`bbd4069`). **Job claim acquisition is also merged on both mains: Agent PR #65 (`cab86f5`) and Server PR #160 (`2d44a851`).** The Agent persists a stable request ID before publishing, retries it after timeout/restart, validates the correlated response and never falls back to HTTPS. The Server transactionally binds that ID to the allocated claim, returns the same Job/claim/attempt on valid retries, retires stale/expired IDs, and retains replay protection after Job deletion. Unit, restart, CI and live pinned-NATS tests passed. Durable acceptance is in paired Agent PR #61 / Server PR #158; device-presence heartbeat is already NATS-only (Server PR #151; Agent PRs #59/#60) and must not be listed as HTTPS work. Complete each remaining migration with versioned NATS contracts, durable local state, correlation, acknowledgements, replay/recovery and integration coverage, then retire the corresponding Agent HTTPS/device-mTLS compatibility routes. Do not retain HTTP fallback for normal Agent work or broker failure; the Agent journals locally and retries through NATS. P3.1.1e now has a merged paired increment in Agent PR #72 / Server PR #175: Force Cancel, durable work-receipt ACK/replay, ordinary Job progress/results, running-claim heartbeats and claim/tombstone resolution use NATS-only request/reply or delivery with encrypted retry and correlated acknowledgements. The Server remains authoritative for claim retirement. The removed Agent HTTPS queue/outcome and claim-resolution routes have 404 regressions. Exact current-head Agent/Server validation passed (Agent #48791229127; Server #48791257812; live pinned-NATS #48791257767; Server push #48791246761). Remaining release blockers after merged NATS renewal staging are certificate activation/rollback/finalization (merged in paired Agent #75 / Server #178), signed CRL distribution/refresh over NATS, retiring Agent ServerURL/AgentAPIURL and device-mTLS HTTP dependencies after all callers migrate, and final source audit, and the host-policy qualification gates under #22/#53/#107. Claim/start/inventory/presence and Policy snapshot/wake paths are already NATS-based. Browser/admin/Setup ingress remains HTTPS.

## Delivery TTL and claim acceptance

- Optional delivery TTL is a plain Server-owned deadline persisted with the job claim.
- Agent persists the received job and stable acceptance receipt in encrypted SQLite before sending the acceptance request.
- Server uses its own clock. A first acceptance after expiry returns `410 delivery_expired`; Agent then removes that still-unaccepted claim from the local journal.
- A Server-recorded acceptance remains valid after expiry. Retrying the exact persisted acceptance after a lost acknowledgement remains idempotent.
- No delivery-expiry signing key, signer registry, signature envelope or Agent signer-trust snapshot is used.

The former additional claim-expiry signing mechanism has been removed. Device certificate trust and instruction code-signing certificate trust remain the two separate product security systems. See the [Server implementation backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) for Server-side status.

## Open cross-repository dependencies

- [Server #22](https://github.com/gitarman94/Euryphos/issues/22) and [Server #53](https://github.com/gitarman94/Euryphos/issues/53): full Debian 13 systemd VM/bare-metal broker activation and Linux NATS-only installer/package first-install/retry/interruption qualification. Proxmox LXC is a separately qualified compact profile and cannot substitute for the full-system result. #53 remains dependent on #22.
- [Server #107](https://github.com/gitarman94/Euryphos/issues/107): CRL freshness and established-session policy decisions, complete TLS/NATS authorization-consumer inventory, and disposable Debian 13 CRL replacement/distribution/restart/reboot/recovery qualification.
- [Server #108](https://github.com/gitarman94/Euryphos/issues/108): maintain the single cross-repository regression inventory and evidence-level/readiness gate.

Agent issues #47 (staged certificate renewal) and #48 (indeterminate interrupted outcomes) are closed as completed. Their implementations remain documented above; they are not active to-do items.
## Platform and release boundaries

- Required target matrix: Windows 10+; Windows Server 2016+; Debian, Arch and Fedora Linux families and derivatives. Test each named OS release/architecture before claiming it supported.
- macOS is deferred. Existing cross-builds are build checks, not proof of runtime support.
- Linux installer/service/key permissions and actual Windows service/DPAPI lifecycle require host tests. Linux local state uses owner-only directories/files; Windows uses service-identity DPAPI.
- The Linux installer selects NATS bootstrap and requires explicit broker trust settings. The direct NATS WSS increment is now merged to both default branches: Server PR #188 as `1874b617c05d8fcc53f8146e2d03a436711932c0`; Agent PR #82 as `021c74bec888893cb231abb7e1a3bcb69a75bc17`. The Agent installer requires production WSS TCP 443 and rejects alternate ports before enrollment or credential persistence; Go transport remains flexible for ephemeral integration fixtures. Final PR-head Server Go/packaging/supply-chain and live broker integration passed; Agent Go/platform/installer/Windows/supply-chain validation passed. Server live broker integration uses a real non-loopback IPv4 and verifies TLS 1.3 `SecP384r1MLKEM1024` plus classical-only rejection. Post-merge Agent Go validation is still in progress at last check; Windows process-tree and supply-chain jobs passed. DNS/firewall reachability, actual installed TCP 443, and disposable enforcing Debian 13/systemd qualification remain open.
- Current CI evidence includes Go tests/vet/builds, native Windows process-tree tests, FOSS SBOM/license/vulnerability checks, pinned-NATS integration and the new isolated installer failure/retry/interruption harness. CI does not replace disposable full Debian 13 VM/bare-metal or real Windows qualification; Proxmox LXC results remain a separate compatibility class.

## Source map

- `cmd/euryphos-agent/main.go`: Agent startup, main cycle, claim lifecycle and service runtime.
- `cmd/euryphos-agent/force_cancel.go` (and related job runner files): cancellation state and control handling (verify current paths before editing).
- `internal/agentstate`: encrypted local SQLite journal.
- Agent workflows: `.github/workflows/`.
- Cross-repo authoritative backlog: Server `docs/IMPLEMENTATION_BACKLOG.md`.

Check file paths against current main before relying on this map.

## Work order

1. Continue the NATS-only Agent transport migration in Server #173. Force Cancel/work-receipt/Job progress/results/running-claim heartbeat/claim resolution is merged in Server #175 / Agent #72, and renewal staging is merged in paired Server #177 / Agent #74. Merged paired Server PR #178 / Agent PR #75 migrates certificate activation/rollback/finalization to NATS with proof-of-possession and has passing exact-head Server Go/supply-chain/pinned-NATS and Agent Go/platform/Windows/supply-chain validation. After that increment, migrate signed CRL distribution/refresh, complete the transport source audit, and only then remove obsolete Agent ServerURL/AgentAPIURL and device-mTLS dependencies. After #173, qualify the Linux installer/package and Setup-provisioned broker workflow (#22/#53) on a disposable full Debian 13 systemd VM/bare-metal host. Qualify Proxmox LXC separately.
2. **Inventory upload/history and assignment/withdrawal Policy wake are merged on both mains.** Inventory upload/history is in Agent PR #66 (`f227688`) / Server PR #161 (`6438235`); Policy assignment wake is in Agent PR #67 (`bcbec41`) / Server PR #162 (`b0530599`, schema v37). Existing live pinned-NATS, Go/vet/build and supply-chain checks passed. Force Cancel, durable receipts, Job delivery/progress/results, claim heartbeats and claim/tombstone resolution are also merged in Server #175 / Agent #72. Draft renewal-staging migration is tracked in Server #177 / Agent #74. Do not create a separate administrator information-request path; expand typed Question/query evaluators on the shared Job/NATS instruction lifecycle under P0.4. Presence, durable Job acceptance, execution-start, claim acquisition, inventory upload and Policy wake are already NATS-based.
3. Complete #107 CRL freshness/session policy decisions, authorization-consumer inventory and disposable Debian 13 qualification. Keep CA private-key access outside the Server application.
4. Complete native Windows service/DPAPI and supported Linux-distribution host qualification before broad release claims; macOS remains deferred.

Regression tests are required with every change. Do not claim a test boundary higher than the evidence obtained.

## Owner-approved Certificate Recovery Safe Mode requirement

The Agent must not be permanently orphaned when its device certificate expires or is confirmed revoked. It enters persistent Safe Mode, loses normal management authority and retains only an independently authenticated, narrowly scoped recovery channel. The failed/revoked certificate cannot be the sole credential for recovery.

Safe Mode may report device/recovery identity, health and certificate/client diagnostics; receive and install replacement certificate material; prove possession of the replacement key; and execute only explicitly authorized fixed-purpose recovery operations. It must not process normal Policies, Instructions/Jobs, arbitrary scripts/shell commands or ordinary device NATS subjects, and must not access other devices. The Server authorizes and audits each bounded recovery operation. The Agent cannot self-promote. A revoked certificate is never reinstated; normal mode resumes only after Server validation and a new normal authenticated session.

Implementation must define a separate protected recovery credential, provisioning/rotation/revocation and non-TPM fallback across supported Windows/Linux platforms; dedicated recovery transport/subjects and authorization; persistent fail-closed Agent state machine; integration with staged certificate lifecycle and signed CRL distribution; Server dashboard/API visibility and remediation targeting; and adversarial/restart/replay/race/long-offline tests. Do not turn recovery into arbitrary remote execution. Full OS/root compromise is outside the guarantee of Agent-local enforcement.

Do not implement a blanket 24-hour Agent-side CRL cutoff that strands offline devices. CRL freshness and established-session policy remain separate #107 decisions; stale/unknown status must not be mislabeled as confirmed revocation. Mechanism-level choices (recovery credential, fixed action allowlist, behavior when Server-side revocation data is stale, and emergency trust-anchor recovery) remain open and must be resolved before implementing the protocol.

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



## PQC transport and identity implementation — P0 / Server issue #183

The Agent follows the phased PQC work tracked in [Server issue #183](https://github.com/gitarman94/Euryphos/issues/183). The Agent and Server both target Go 1.27.0/toolchain 1.27.4. The first practical target is standards-based hybrid ML-KEM key establishment in TLS 1.3 on the Agent's existing NATS WSS/TLS TCP 443 connection. This does not require replacing the current device certificate type to protect session-key establishment.

Before implementation, verify the actual NATS broker binary/build Go version and TLS termination path. Test the negotiated hybrid group, PQ-required fail-closed behavior and downgrade rejection, broker restart/reconnect, certificate rotation and CRL enforcement, plus Linux/Windows performance and resource use. The broker's crypto/tls capabilities cannot be inferred solely from the Agent's Go version.

PQC signatures are a separate follow-on: assess ML-DSA X.509 device/recovery certificates and update-signature formats, and resolve the NATS NKEY/JWT Ed25519 identity-signing dependency. Hybrid TLS does not make those identity signatures post-quantum. Do not change the Agent's key storage, certificate lifecycle, trust hierarchy or NATS authentication format until the interoperability and rollback proof is complete. This P0 work does not block independent Agent inventory and product features, but all new cryptographic interfaces must remain crypto-agile and must not introduce silent downgrade.


## Mandatory PQC development gates — owner requirement / Server #183

PQC is a mandatory development requirement now. The Agent's required sequence is tracked in [Server issue #183](https://github.com/gitarman94/Euryphos/issues/183):

1. Inventory the Agent TLS/NATS crypto path and verify the actual broker runtime and TLS termination.
2. Make standards-based hybrid ML-KEM TLS 1.3 required and fail-closed on Agent-to-NATS WSS/TCP 443. Prove negotiated hybrid group, downgrade rejection, reconnect/restart, broker rotation, renewal/CRL behavior and Linux/Windows performance before expanding transport/NATS security.
3. Implement/evaluate ML-DSA certificate and signature support for device/recovery identity and signed update artifacts. Resolve NATS NKEY/JWT Ed25519 compatibility through a supported design before expanding identity, PKI or recovery functionality.
4. Complete end-to-end lifecycle, rollback, recovery, platform and applicable validation evidence before production.

Do not add new classical-only dependencies, silently downgrade, or change existing live identity formats before interoperability and rollback are proven. Independent Agent product work can continue if it does not deepen classical-only dependencies.


## Owner-approved PQC transport architecture decision — 2026-12-11

**Decision:** Retain the existing Agent → NATS → Euryphos Server workflow. Do not introduce HAProxy, NGINX or another reverse proxy as a default transport dependency. NATS remains responsible for messaging, subject routing, clustering and connection distribution. Expose NATS WebSocket Secure directly on the intended Agent TCP 443 endpoint, with TLS terminated by NATS itself, subject to Gate 0 deployment qualification.

**Mandatory transport security:** Require TLS 1.3 with the endpoint's approved standards-based hybrid ML-KEM key-establishment group on every network leg:
- Agent ↔ NATS WSS (TCP 443): approved hybrid profile (currently SecP384r1MLKEM1024 in source).
- Euryphos Server ↔ NATS TCP: approved hybrid profile (currently SecP384r1MLKEM1024 in source).
- NATS ↔ NATS cluster routes: hybrid TLS is mandatory; exact route topology, runtime support and profile must be inventoried and tested.
- Browser ↔ Euryphos Server HTTPS: approved hybrid profile (currently X25519MLKEM768 in source).
- Any transitional or future NATS leaf-node/gateway connection: hybrid TLS is mandatory before use.

No required endpoint may silently downgrade or accept classical-only TLS. A connection that cannot negotiate its approved hybrid profile must fail closed. Endpoint-specific groups may differ only through an explicitly approved, versioned policy; do not force one group onto endpoints with different interoperability constraints without evidence.

**Encryption boundary:** TLS protects each network leg independently. NATS terminates the Agent TLS session, processes/routes messages, and sends them over its separately protected Server/cluster connection. This provides PQC-protected transport on both legs, but NATS can access message plaintext. Application-level end-to-end payload encryption is a separate requirement and must not be claimed as provided by transport TLS.

**Gate 0 evidence required before closure:**
1. Document intended direct NATS WSS TCP 443 exposure, DNS/SANs, bind/listener configuration, and the actual TLS termination point; do not assume a proxy exists or add one to solve an unverified topology.
2. Inventory every NATS client, cluster route, leaf-node and gateway connection used by the deployment. Record TLS minimum, negotiated hybrid group, certificate/identity validation and fail-closed behavior for each.
3. Verify the exact deployed NATS binary/version/build and effective configuration; prove its runtime supports the required hybrid groups on client WSS, server TCP and cluster links.
4. Test real Agent→NATS→Server traffic and each NATS cluster leg, observing negotiated TLS version/group; test classical-only peer rejection, restart/reconnect, node loss/failover and recovery.
5. Keep the existing endpoint-specific hybrid profiles under review as a versioned policy. Record ECDSA/Ed25519/Curve25519 identity/signature dependencies separately; hybrid TLS does not make those signatures post-quantum.
6. Preserve the no-production-identity-migration rule during Gate 0. Do not change certificates, trust anchors, NKEY/JWT identities or stored key formats until later interoperability and rollback gates approve them.

This decision supersedes any earlier Gate 0 suggestion to insert HAProxy or another reverse proxy as the default TCP 443 path. Gate 0 remains open until the evidence above and the other previously recorded inventory/exception items are complete.

### Direct NATS WSS listener placement and multi-NIC deployment design

The selected topology is explicit-IP, direct-to-NATS and proxy-free by default. Co-located Master HTTPS and NATS WSS may both use TCP 443 only when each process binds a different local IP address: the Master binds the management-plane IP and NATS binds the Agent-ingress IP. The native NATS client listener remains loopback-only in the all-in-one profile. When Server and NATS are split, native NATS TCP uses a private service address reachable only from authorized Server/NATS nodes. Do not expose native NATS TCP on the Agent-facing public interface.

A host with only one address must receive a second IP alias/NIC or place the Master HTTPS listener on another port/host; Agent WSS remains on TCP 443. Wildcard binds are prohibited for the co-located dual-443 profile. A TLS-terminating reverse proxy is not introduced as the default solution.

For large deployments, the installer must model interface addresses and component placement separately. Each NATS broker node receives a unique Agent-ingress IP/FQDN and private service/cluster addresses. Additional physical NIC capacity is assigned to additional broker nodes or deliberately isolated broker instances, with unique node identity, configuration and JetStream storage, then validated as a NATS cluster. The current Euryphos NATS config generator emits one WSS listener and the current Server/Agent runtime does not yet manage multiple independent NATS systems or multi-endpoint broker assignment; this is a future installer/runtime capability, not a claim of current support. The installer must reject address/port overlaps and validate DNS/SAN, routing, firewall, certificate, service capability and SELinux requirements before activation.

The broker certificate must validate the external DNS SAN used by Agents and the exact internal identity used by the Master while retaining the broker SPIFFE identity and dedicated trust bundle. Setup currently permits only the loopback IP SAN, so public broker certificate provisioning is still a Gate 0 implementation item. The selected layout is not active or host-qualified; do not enable public WSS or migrate production identities before the disposable-host proof and rollback plan pass.



## Owner-approved MITM / enterprise TLS inspection requirements — 2026-12-11

**Security objective:** Protect Euryphos communications against unauthorized interception, impersonation, certificate substitution, downgrade and covert TLS termination, while allowing a deliberately authorized enterprise inspection deployment only through an explicit, constrained and auditable policy. PQC hybrid key exchange is required but is not, by itself, MITM protection; strict peer identity and trust validation are mandatory.

### Default behavior: reject unapproved interception
- Agent and Server must authenticate the intended Euryphos peer using the configured Euryphos trust policy, validate certificate chain, validity, revocation status and expected service identity/SAN, and enforce the endpoint's approved TLS 1.3 hybrid ML-KEM profile.
- Do not silently inherit every operating-system/browser enterprise root CA as authority to impersonate Euryphos NATS or Server endpoints. Define a dedicated, controlled Euryphos trust policy for managed communications; document any platform trust integration explicitly.
- A certificate issued by an otherwise trusted corporate CA must not automatically authorize TLS inspection of Euryphos traffic. Unknown, substituted, wrong-name, expired, revoked or unapproved certificates must fail closed.
- No classical-only negotiation, downgrade, unapproved TLS termination or fallback transport is permitted.

### Explicit enterprise inspection mode (optional; disabled by default)
- Provide a future, policy-controlled way for an organization to authorize a specific TLS inspection deployment for legitimate compliance/security monitoring. This is an explicit trust exception, not a general weakening of certificate validation.
- Authorization must require administrator-controlled enrollment/approval of the inspection CA or proxy identity, scoped to named endpoints and devices/groups, with policy version, owner, reason, activation/expiry, revocation and audit records.
- The Agent must expose the active inspection state and peer identity in diagnostics/audit so inspection cannot be covert or mistaken for direct Euryphos TLS.
- Any inspection proxy that terminates TLS creates two independent TLS sessions. Both legs must use TLS 1.3 and the approved hybrid PQC profile; the proxy must validate the real upstream Euryphos identity and must not downgrade either leg. The proxy becomes a trusted plaintext exposure point.
- Agent device authentication must not be weakened or silently converted to unauthenticated proxy trust. The design must explicitly preserve/bind device identity across the inspected connection, including the NATS WSS client-certificate/mTLS behavior, before this mode can be supported.
- If the enterprise proxy cannot meet these requirements, Euryphos must fail closed or require an explicitly approved alternative deployment; it must not silently accept interception.
- Inspection mode must be independently disableable and immediately revocable. Removing/revoking the inspection authorization must restore direct Euryphos peer validation and reject the proxy certificate.
- Record exactly which data becomes visible to the proxy. Transport TLS inspection exposes message plaintext on that inspected leg; it does not provide end-to-end confidentiality from the proxy.

### Required Gate 0 / Gate 1 work
1. Inventory current Agent, Server and Setup trust-store behavior, custom roots, system-root use, certificate pinning/identity checks, mTLS client-certificate handling and all TLS termination points.
2. Define the default direct-connection trust model and test that an enterprise CA not explicitly enrolled for Euryphos cannot impersonate NATS or Server.
3. Add negative tests for wrong SAN/hostname, untrusted CA, substituted certificate, expired/revoked certificate, classical-only TLS, hybrid downgrade and unexpected TLS terminator.
4. Specify the optional enterprise inspection policy and identity-preservation architecture; do not implement it until the security model and mTLS implications are reviewed.
5. If inspection mode is implemented, test both TLS legs for negotiated hybrid group, upstream identity validation, device identity binding, scope enforcement, audit visibility, expiry/revocation and fail-closed behavior.
6. Document that PQC protects hybrid key establishment against relevant cryptanalytic threats, while authenticated TLS trust and endpoint identity checks protect against MITM. A fully compromised trusted endpoint, trust anchor or explicitly authorized inspection proxy remains inside the trust boundary.

**Ordering:** Add trust-store and MITM inventory to Gate 0 now. Gate 0 cannot close until the default trust model and interception threat tests are specified. Enterprise inspection support is a separate design/implementation item and must not delay direct PQC transport proof; it remains disabled by default until qualified.


## 2026-12-12 paired direct-ingress code review

Agent PR [#82](https://github.com/gitarman94/Euryphos-Agent/pull/82) remains paired with Server PR [#188](https://github.com/gitarman94/Euryphos/pull/188). The Agent installer requires the assigned direct NATS WSS endpoint to use TCP 443 and rejects alternate production ports before enrollment/credential persistence. The Agent runtime remains TLS-verifying and has no fallback to HTTPS.

The Server-side review found and fixed the missing Setup management-bind contract: Setup now collects a specific IPv4:port for Master HTTPS, validates it against the target, includes it in the reviewed plan digest/journal and passes it to the installer. Master HTTPS is TCP4 for this release. The broker's direct WSS integration now uses a real non-loopback IPv4 interface in CI and asserts hybrid TLS 1.3 negotiation plus classical-only rejection. This ephemeral-port integration does not qualify the installed TCP 443/systemd/SELinux host path or public network reachability.

The paired PRs are merged: Server #188 (`1874b617c05d8fcc53f8146e2d03a436711932c0`) and Agent #82 (`021c74bec888893cb231abb7e1a3bcb69a75bc17`). Their final PR-head validation passed. Post-merge main validation is tracked separately and must be rechecked before reporting the main branches fully green. Gate 0 is not closed. Multi-NIC ingress distribution, multiple independent NATS instances and topology-driven placement remain Server issue #171 and are not implemented by this Agent port constraint.


## 2026-12-12 merged direct-WSS Agent installer increment

Agent PR #82 has been squash-merged as `021c74bec888893cb231abb7e1a3bcb69a75bc17`, paired with Server PR #188 merge `1874b617c05d8fcc53f8146e2d03a436711932c0`.

Final Agent PR-head validation #48973395123 passed Go validation, installer tests, platform/cross-builds, Windows process-tree tests and supply-chain checks. Server live pinned-NATS integration #48974186033 passed and Server Go/packaging/supply-chain validation #48974186021 passed. Post-merge Agent Go validation #48974621869 was still in progress at last check; Windows process-tree and supply-chain jobs passed. Post-merge Server NATS integration #48974605947 passed; Server main Go validation #48974605935 was still running at last check.

The Agent runtime remains TLS-verifying and uses NATS WSS for routine management; no HTTP fallback is accepted. However, issue #173 remains open because dead compatibility surface still exists in source: `Config.ServerURL`, `Config.AgentAPIURL`, environment parsing, `Client.request`, the general HTTP client and dedicated device-mTLS HTTP client, plus old test fixtures. An initial production source scan found no active production call-sites to `Client.request`; verify exhaustively and remove this surface in a separate paired cleanup with Server device-mTLS routes/listener retirement and route-absence/source-audit tests. Do not treat the prior NATS migrations as proof that the compatibility surface is gone.

The direct WSS path's privileged port and network are not host-qualified. Public DNS/SAN, firewall/routing and a disposable Debian 13 systemd/SELinux-enforcing target are still required. The direct-ingress topology supports one ingress IP per NATS process only. Multi-NIC, multiple independent brokers and distributed placement remain Server issue #171. Gate 0 remains open.
