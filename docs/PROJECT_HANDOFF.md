# Euryphos-Agent — Continuation Handoff

**Snapshot:** 2026-12-10  
**Repository:** [gitarman94/Euryphos-Agent](https://github.com/gitarman94/Euryphos-Agent)  
**Server:** [gitarman94/Euryphos](https://github.com/gitarman94/Euryphos)  
**Maturity:** early development; not production-ready.

This file is the Agent continuation note. The Server [Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) is the cross-repository source of truth for scope, decisions, dependencies and active work. Keep implementation history in GitHub.

## Product intent and boundaries

The Agent is a separate Go service on managed Windows and Linux endpoints. It runs as root on Linux and SYSTEM on Windows, without user prompts, and collects broad system facts, receives authorized work, evaluates server-authored policies and performs controlled OS/system actions.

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
- Certificate trust and Agent identity are separate from Server/browser identities. The Agent authenticates with its own device certificate and is authorized only for its own NATS subjects.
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
- Persistent NATS runtime is configuration-dependent. SQL outbox/Core NATS work notifications, encrypted inbox receipts/deduplication, correlated terminal results, progress, running-lease heartbeats, Force Cancel, versioned device-presence check-in, Job claim acquisition, durable acceptance, execution-start acknowledgement, inventory upload/history, revision-pinned Policy snapshot sync and assignment/withdrawal wake are implemented with durable retry/replay. JetStream business consumers/streams and Object Store package delivery remain unimplemented target architecture. Acceptance is implemented across Server PR #158 (`ba12b124`) and Agent PR #61 (`93d81db`): the Agent sends its stable journaled acceptance receipt over authenticated per-device NATS request/reply, requires a correlated acknowledgement, and has no production HTTPS fallback. Agent PR #67 (`bcbec41`) and Server PR #162 (`b0530599`, schema v37) are merged. The Server commits a durable per-device wake event in the assignment/withdrawal transaction; the Agent validates it, stores it in its encrypted inbox before acknowledging, and wakes the existing Policy snapshot sync cycle. The live pinned-NATS Agent/Server E2E and post-merge Agent checks passed. The wake carries no Policy definition and adds no evaluation/enforcement.
- Durable Job acceptance is complete on main: the Agent persists the exact claim payload and stable acceptance ID/timestamp in encrypted SQLite before sending the versioned request on its authenticated per-device NATS .results subject. It requires a correlated acknowledgement, maps typed negative results including delivery expiry, and reuses the same durable receipt after lost replies/restarts. There is no HTTPS fallback. Server and Agent PRs #158/#61 are merged; paired live-broker integration and post-merge Server/Agent validation passed.
- Delivery TTL: optional Server-owned claim deadline, checked against the Server clock before first durable acceptance. Agent persists the received claim and acceptance receipt in encrypted SQLite. A first acceptance after expiry returns `410 delivery_expired` and the Agent discards that unaccepted local claim; an acceptance already recorded before expiry remains valid on retry after a lost acknowledgement. Server #95 retains expiry-boundary and pinned-NATS restart/replay qualification. No signature or additional trust key is used for TTL.
- Force Cancel transport: the Agent receives device-scoped NATS controls, stores encrypted local tombstones before reconciliation, and submits correlated outcomes only over the authenticated NATS results subject. The Server's transactional SQL outbox retries controls until the result ACK is committed; after restart/reconnect the Agent replays its local tombstones and deletes them only after a positive correlated NATS ACK. The Agent-facing HTTPS queue and outcome routes are absent. Process-stop confirmation rules are unchanged: an interrupted execution is never reported stopped without proof.
- Encrypted local journal currently persists in-flight execution, accepted claims, queued results/progress, claim retirement and cancellation records. Broader collected/requested-data and persistent policy database are future work.

## Transitional transport boundary

The remaining Agent HTTP/device-mTLS operations are known implementation gaps, not supported alternate transports. Owner direction is NATS 100% or nothing: no Agent HTTPS path or fallback is acceptable in the completed product. Server issue [#173](https://github.com/gitarman94/Euryphos/issues/173) is the release-blocking migration and final source audit.
- Remaining old-claim/tombstone job recovery, Job progress/result retry, certificate lifecycle and CRL distribution/renewal operations.

Administrator Questions/queries are not a separate transport: the bounded inventory Question already materializes an `inventory.refresh` Job and uses the shared NATS work/claim/acceptance/start/result lifecycle. Broader typed Question evaluators and Console authoring/results are P0.4 work on that same instruction lifecycle. Genuine Agent-originated urgent device-fact/event notifications may require separate typed NATS event contracts.

Job execution-start acknowledgement is merged on both mains: Agent PR #64 (`d71da83`) and Server PR #159 (`bbd4069`). **Job claim acquisition is also merged on both mains: Agent PR #65 (`cab86f5`) and Server PR #160 (`2d44a851`).** The Agent persists a stable request ID before publishing, retries it after timeout/restart, validates the correlated response and never falls back to HTTPS. The Server transactionally binds that ID to the allocated claim, returns the same Job/claim/attempt on valid retries, retires stale/expired IDs, and retains replay protection after Job deletion. Unit, restart, CI and live pinned-NATS tests passed. Durable acceptance is in paired Agent PR #61 / Server PR #158; device-presence heartbeat is already NATS-only (Server PR #151; Agent PRs #59/#60) and must not be listed as HTTPS work. Complete each remaining migration with versioned NATS contracts, durable local state, correlation, acknowledgements, replay/recovery and integration coverage, then retire the corresponding Agent HTTPS/device-mTLS compatibility routes. Do not retain HTTP fallback for normal Agent work or broker failure; the Agent journals locally and retries through NATS. P3.1.1e now has a paired NATS-only Force Cancel increment: the Agent replays encrypted local tombstones and sends outcomes only over NATS; the Server SQL outbox retries the device-scoped control until a correlated result ACK, and the former HTTPS queue/result routes are absent. Remaining claim/tombstone resolution, other Job progress/result retries, certificate lifecycle and CRL distribution/renewal remain release blockers, together with explicitly identified device-originated event contracts and final XML Agent configuration. Claim/start/inventory/presence and Policy snapshot/wake paths are already NATS-based. Browser/admin/Setup ingress remains HTTPS.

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
- The Linux installer now selects NATS bootstrap and requires explicit broker trust settings; Server #22 still tracks required broker activation. Public WSS DNS/SAN/external ingress and final XML configuration are not qualified.
- Current CI evidence includes Go tests/vet/builds, native Windows process-tree tests, FOSS SBOM/license/vulnerability checks, pinned-NATS integration and the new isolated installer failure/retry/interruption harness. CI does not replace disposable full Debian 13 VM/bare-metal or real Windows qualification; Proxmox LXC results remain a separate compatibility class.

## Source map

- `cmd/euryphos-agent/main.go`: Agent startup, main cycle, claim lifecycle and service runtime.
- `cmd/euryphos-agent/force_cancel.go` (and related job runner files): cancellation state and control handling (verify current paths before editing).
- `internal/agentstate`: encrypted local SQLite journal.
- Agent workflows: `.github/workflows/`.
- Cross-repo authoritative backlog: Server `docs/IMPLEMENTATION_BACKLOG.md`.

Check file paths against current main before relying on this map.

## Work order

1. Complete the NATS-only Agent transport migration in Server #173. Then qualify the Linux installer/package and Setup-provisioned broker workflow (#22/#53) on a disposable full Debian 13 systemd VM/bare-metal host, including activation, failure, rollback, interruption and reboot recovery. Qualify Proxmox LXC separately.
2. **Inventory upload/history and assignment/withdrawal Policy wake are merged on both mains.** Inventory upload/history is in Agent PR #66 (`f227688`) / Server PR #161 (`6438235`): exact category snapshots and stable IDs are persisted in encrypted Agent SQLite before publish; the Server validates compressed payloads/digests, commits history/receipt atomically, deduplicates replays and rejects stale snapshots. Assignment/withdrawal wake is in Agent PR #67 (`bcbec41`) / Server PR #162 (`b0530599`, schema v37): the Server commits device-scoped outbox events in the lifecycle transaction; the Agent persists each event in its encrypted inbox before acknowledging and wakes the existing revision-pinned Policy snapshot sync. The live pinned-NATS Agent/Server E2E, Go/vet/build and supply-chain checks passed; Agent post-merge main validation [#48597311787](https://github.com/gitarman94/Euryphos-Agent/actions/runs/48597311787) passed. Next: selected cancellation/tombstone and PKI/renewal control migrations. Do not create a separate administrator information-request path; expand typed Question/query evaluators on the shared Job/NATS instruction lifecycle under P0.4. Presence, durable Job acceptance, execution-start, claim acquisition, inventory upload and Policy wake are already NATS-based; do not reopen them as HTTPS work.
3. Complete #107 CRL freshness/session policy decisions, authorization-consumer inventory and disposable Debian 13 qualification. Keep CA private-key access outside the Server application.
4. Complete native Windows service/DPAPI and supported Linux-distribution host qualification before broad release claims; macOS remains deferred.

Regression tests are required with every change. Do not claim a test boundary higher than the evidence obtained.
