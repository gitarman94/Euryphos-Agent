# Euryphos-Agent — Continuation Handoff

**Snapshot:** 2026-12-09  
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
- macOS is deferred. Do not advertise or certify it as supported.

## Approved architecture and invariants

- NATS is a required broker in every supported deployment profile. The all-in-one profile runs NATS on the same host as Master and SQLite; larger deployments may separate/scale the broker tier. Agent does not poll or use the Master HTTPS API for normal management traffic in the target design and does not accept inbound Server connections. Private Server-to-broker connections use native NATS/TLS.
- Agent-facing transport: NATS over WSS/TLS on TCP 443; TLS 1.3 with P-384 + ML-KEM-1024 on qualified paths; standard PKIX chain/validity/purpose and DNS SAN verification plus exact provisioned SPIFFE URI verification; `InsecureSkipVerify=false`.
- Enrollment: a reusable shared bootstrap credential is extractable and bootstrap-only. Server allocates a new permanent UUID; Agent creates its private key locally and submits a UUID-bound CSR; Server issues a unique device certificate. No second admin approval follows valid bootstrap.
- Certificate trust and Agent identity are separate from Server/browser identities. The Agent authenticates with its own device certificate and is authorized only for its own NATS subjects.
- Keep policy/execution/result/claim state in encrypted local SQLite. Server SQL is authoritative centrally; NATS is routing, not durable storage.
- Optional instruction delivery TTL is a Server-owned deadline stored with the claim. The Agent persists the received job before requesting durable acceptance; the Server checks its own clock and returns `410 delivery_expired` when the deadline has passed. The Agent removes that unaccepted claim from its encrypted journal. An acceptance already recorded by the Server remains valid and idempotent after the deadline, including retry after a lost acknowledgement. No delivery-specific signer key or trust snapshot is involved.
- Force Cancel must distinguish request/receipt from verified process termination. An offline endpoint may continue until reconnects; never report it stopped without confirming the process outcome.
- Full Server owner decisions and open policy values (delivery TTL default, bootstrap scope/rotation/quotas, heartbeat cadence, policy runtime and other unresolved semantics) are in the [canonical Server decision register](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md#owner-decision-register). Do not invent defaults.

## Current implementation

- Broad Windows/Linux inventory foundations and endpoint identity facts; Linux apt/dnf/pacman patch scan/install.
- Directory facts for group targeting: Linux SSSD AD/LDAP provider/domain, LDAP-DN-derived DNS domain, root-first OU path and AD site; Windows AD site. This supplies inventory attributes only; it does not add group-based authorization or implement active Policy reconciliation. Agent PR #62 is the implementation checkpoint linked to Server #54.
- HTTPS-by-default URL handling, customer Server CA bundle validation, redirect rejection and unconditional plaintext HTTP rejection.
- Agent-generated local key/CSR and protected certificate receipt; device-certificate-authenticated WSS session and per-device subject permissions.
- CRL handling: refreshes the signed Server CRL over device mTLS; binds its issuer to the verified TLS chain; verifies signature, freshness and monotonic number; stores it in protected local state; enforces revocation for Server HTTPS and NATS broker TLS; and reconnects NATS after persisting a newer list. The refresh throttle is two seconds, not a periodic refresh guarantee. Explicit freshness/established-session propagation policy and Debian 13 qualification remain open under Server #107.
- Explicit NATS bootstrap CLI mode: `--enroll-once --nats-bootstrap`. The Linux installer now saves broker WSS/CA/deployment/SPIFFE settings in root-only `/etc/euryphos/agent-nats.env`, loads them through systemd, and runs NATS-only one-shot enrollment. The bootstrap credential is not written to configuration, the environment file or arguments. Server issue [#53](https://github.com/gitarman94/Euryphos/issues/53) remains open for installer/package qualification and the supported Setup-provisioned broker workflow.
- Persistent NATS runtime is opt-in/configuration-dependent. SQL/Core NATS work notifications, encrypted inbox receipts/deduplication, correlated terminal results, progress and running-lease heartbeats are implemented with retry/replay and HTTPS recovery where configured.
- Durable claim acceptance: Agent persists exact claim payload and stable acceptance identity in encrypted SQLite before requesting Server acceptance; it starts only after a matching Server response.
- Delivery TTL: optional Server-owned claim deadline, checked against the Server clock before first durable acceptance. Agent persists the received claim and acceptance receipt in encrypted SQLite. A first acceptance after expiry returns `410 delivery_expired` and the Agent discards that unaccepted local claim; an acceptance already recorded before expiry remains valid on retry after a lost acknowledgement. Server #95 retains expiry-boundary and pinned-NATS restart/replay qualification. No signature or additional trust key is used for TTL.
- Force Cancel implementation: durable local tombstones, device-scoped receipt, pending-work prevention, managed process-tree cancellation and outcome reporting. Linux live Server+Agent+NATS active cancellation, native Windows Agent process-tree tests and local natural-exit race tests pass. Full cross-repository natural-completion races, Agent restart/offline reconnect and Windows Server–Agent–broker qualification remain.
- Encrypted local journal currently persists in-flight execution, accepted claims, queued results/progress, claim retirement and cancellation records. Broader collected/requested-data and persistent policy database are future work.

## Transitional transport boundary

The following still use transitional HTTPS/device-mTLS routes and are not yet migrated to NATS. These are implementation gaps, not supported alternate transports:
- Claim acquisition and start acknowledgement.
- Ordinary device-presence heartbeat.
- Inventory synchronization.

Complete each migration with versioned NATS contracts, durable local state, acknowledgements, replay/recovery and integration coverage, then retire the Agent HTTPS/device-mTLS compatibility routes. Do not retain HTTP fallback for normal Agent work or broker failure; the Agent journals locally and retries through NATS. P3.1.1e in the Server backlog owns logical check-in/policy/event synchronization, claim/start/presence/inventory migration and final XML Agent configuration. Browser/admin/Setup ingress remains HTTPS.

## Delivery TTL and claim acceptance

- Optional delivery TTL is a plain Server-owned deadline persisted with the job claim.
- Agent persists the received job and stable acceptance receipt in encrypted SQLite before sending the acceptance request.
- Server uses its own clock. A first acceptance after expiry returns `410 delivery_expired`; Agent then removes that still-unaccepted claim from the local journal.
- A Server-recorded acceptance remains valid after expiry. Retrying the exact persisted acceptance after a lost acknowledgement remains idempotent.
- No delivery-expiry signing key, signer registry, signature envelope or Agent signer-trust snapshot is used.

The former additional claim-expiry signing mechanism has been removed. Device certificate trust and instruction code-signing certificate trust remain the two separate product security systems. See the [Server implementation backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) for Server-side status.

## Current Agent issues

- [#47 — staged certificate renewal](https://github.com/gitarman94/Euryphos-Agent/issues/47): staged renewal is implemented on Agent main. Paired Server/Agent proof-of-possession cutover and rollback are merged through [Server PR #124](https://github.com/gitarman94/Euryphos/pull/124) and [Agent PR #58](https://github.com/gitarman94/Euryphos-Agent/pull/58). Server activation verifies the staged certificate over mTLS, persists the previous identity and a 30-minute rollback overlap, and provides rollback/finalize. The Linux Agent backs up protected key/certificate files, persists local and Server state, switches only after activation, verifies NATS reconnects with the replacement identity, and finalizes only after NATS readiness. Interrupted transitions reconcile on later cycles. The previous certificate serial is not automatically inserted into the signed CRL; use the privileged Setup/PKI-helper workflow for retirement, keeping CA private-key access outside the Server application. Windows DPAPI identity rotation and Debian 13/real-endpoint qualification remain open.
- [#48 — indeterminate interrupted outcomes](https://github.com/gitarman94/Euryphos-Agent/issues/48): implemented on Agent main (latest commit [4192799](https://github.com/gitarman94/Euryphos-Agent/commit/41927994cc83d1f80f0e4334457e82f7163db0d2)); full Go tests, pinned NATS integration, vet, Linux/Windows/macOS builds, Windows process-tree and supply-chain checks passed. Server HTTP/NATS result paths persist `indeterminate`, aggregate it as completed-with-errors and audit the exact outcome. Deadline expiry and restart from `executing` report indeterminate; earlier `starting` recovery remains a confirmed pre-execution failure. Reporting retries preserve the stable error and result and never replay the action.
- [Server #53](https://github.com/gitarman94/Euryphos/issues/53): qualify the NATS-only Linux installer/package path and complete the Setup-provisioned broker workflow; no silent HTTPS fallback.
- [Server #108](https://github.com/gitarman94/Euryphos/issues/108): cross-repository regression inventory.

## Platform and release boundaries

- Required target matrix: Windows 10+; Windows Server 2016+; Debian, Arch and Fedora Linux families and derivatives. Test each named OS release/architecture before claiming it supported.
- macOS is deferred. Existing cross-builds are build checks, not proof of runtime support.
- Linux installer/service/key permissions and actual Windows service/DPAPI lifecycle require host tests. Linux local state uses owner-only directories/files; Windows uses service-identity DPAPI.
- The Linux installer now selects NATS bootstrap and requires explicit broker trust settings; Server #22 still tracks required broker activation. Public WSS DNS/SAN/external ingress and final XML configuration are not qualified.
- Current CI evidence includes Go tests/vet/builds, native Windows process-tree tests, FOSS SBOM/license/vulnerability checks and pinned-NATS integration. CI does not replace disposable Debian 13/Proxmox or real Windows qualification.

## Source map

- `cmd/euryphos-agent/main.go`: Agent startup, main cycle, claim lifecycle and service runtime.
- `cmd/euryphos-agent/force_cancel.go` (and related job runner files): cancellation state and control handling (verify current paths before editing).
- `internal/agentstate`: encrypted local SQLite journal.
- Agent workflows: `.github/workflows/`.
- Cross-repo authoritative backlog: Server `docs/IMPLEMENTATION_BACKLOG.md`.

Check file paths against current main before relying on this map.

## Work order

1. Complete review/merge of paired Server #124 and Agent #58 PRs; then implement privileged Setup/PKI-helper revocation of the previous endpoint certificate serial in the signed CRL. Do not grant the Server process CA private-key access.
2. Continue P3.1.1e check-in/policy sync after Agent #48 outcome handling.
3. Qualify the NATS-only Linux installer/package and Setup-provisioned broker workflow (#22/#53); migrate claim/start/presence/inventory through P3.1.1e.
4. Complete Debian 13 and real Windows endpoint qualification before broad release claims.

Regression tests are required with every change. Do not claim a test boundary higher than the evidence obtained.
