# Euryphos-Agent — Continuation Handoff

**Snapshot:** 2026-12-08  
**Repository:** [gitarman94/Euryphos-Agent](https://github.com/gitarman94/Euryphos-Agent)  
**Server:** [gitarman94/Euryphos](https://github.com/gitarman94/Euryphos)  
**Maturity:** early development; not production-ready.

This file is the compact Agent engineering handoff. The Server [Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) is the cross-repository active task list; the Server [Project Handoff](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md) is the canonical owner decision register. Do not duplicate that decision table or full PR history here.

## Product intent and boundaries

The Agent is a separate Go service on managed Windows and Linux endpoints. It runs as root on Linux and SYSTEM on Windows, without user prompts, and collects broad system facts, receives authorized work, evaluates server-authored policies and performs controlled OS/system actions.

- No inbound management listener; normal connectivity is outbound to the assigned NATS broker over WSS/TLS TCP 443.
- No Agent-to-Agent access, arbitrary network relay/proxy or unrestricted remote-shell product.
- General software installation/removal is not an Euryphos action. Installed-software inventory and OS patch management are distinct; Linux package patch scanning/install currently supports apt-get, dnf and pacman.
- Devices are visible independently of optional groups. Groups select policy/question/action/task targets but do not grant authorization.
- macOS is deferred. Do not advertise or certify it as supported.

## Approved architecture and invariants

- NATS is the persistent messaging switch. Agent does not poll the Master API as the final design and does not accept inbound Server connections. Private Server-to-broker connections use native NATS/TLS.
- Agent-facing transport: NATS over WSS/TLS on TCP 443; TLS 1.3 with P-384 + ML-KEM-1024 on qualified paths; standard PKIX chain/validity/purpose and DNS SAN verification plus exact provisioned SPIFFE URI verification; `InsecureSkipVerify=false`.
- Enrollment: a reusable shared bootstrap credential is extractable and bootstrap-only. Server allocates a new permanent UUID; Agent creates its private key locally and submits a UUID-bound CSR; Server issues a unique device certificate. No second admin approval follows valid bootstrap.
- Certificate trust and Agent identity are separate from Server/browser identities. The Agent authenticates with its own device certificate and is authorized only for its own NATS subjects.
- Keep policy/execution/result/claim state in encrypted local SQLite. Server SQL is authoritative centrally; NATS is routing, not durable storage.
- Signed delivery expiry is an ML-DSA-87 signed, canonical Server claim manifest. Agent trust is fetched over independently verified Server-CA/device-mTLS and stored in encrypted SQLite. Verify before first durable acceptance. An accepted-before-expiry claim remains valid after the deadline; the Server decides whether a retried acceptance was recorded in time.
- Force Cancel must distinguish request/receipt from verified process termination. An offline endpoint may continue until reconnects; never report it stopped without confirming the process outcome.
- Full Server owner decisions and open policy values (delivery TTL default, maximum offline signer-trust age, bootstrap scope/rotation/quotas, heartbeat cadence, policy runtime and other unresolved semantics) are in the [canonical Server decision register](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md#owner-decision-register). Do not invent defaults.

## Current implementation

- Broad Windows/Linux inventory foundations and endpoint identity facts; Linux apt/dnf/pacman patch scan/install.
- HTTPS-by-default URL handling, customer Server CA bundle validation, redirect rejection and unconditional plaintext HTTP rejection.
- Agent-generated local key/CSR and protected certificate receipt; device-certificate-authenticated WSS session and per-device subject permissions.
- Explicit NATS bootstrap CLI mode: `--enroll-once --nats-bootstrap`. Live actual-Agent/Server integration uses pinned NATS Server 2.15.3 and proves auth-callout and scoped reply inbox. **Standard Linux installer still defaults to transitional HTTPS enrollment**; Server issue [#53](https://github.com/gitarman94/Euryphos/issues/53) tracks wiring NATS bootstrap into the package/XML configuration and fail-closed default.
- Persistent NATS runtime is opt-in/configuration-dependent. SQL/Core NATS work notifications, encrypted inbox receipts/deduplication, correlated terminal results, progress and running-lease heartbeats are implemented with retry/replay and HTTPS recovery where configured.
- Durable claim acceptance: Agent persists exact claim payload and stable acceptance identity in encrypted SQLite before requesting Server acceptance; it starts only after a matching Server response.
- Signed expiry: Agent verifies canonical manifest against synchronized trust before first acceptance; persists exact bytes/signer material; re-verifies accepted claims after restart. Paired expiry-boundary/Server/Agent restart/replay/revocation qualification remains open under Server [#95](https://github.com/gitarman94/Euryphos/issues/95) and [#96](https://github.com/gitarman94/Euryphos/issues/96).
- Force Cancel implementation: durable local tombstones, device-scoped receipt, pending-work prevention, managed process-tree cancellation and outcome reporting. Linux live Server+Agent+NATS active cancellation, native Windows Agent process-tree tests and local natural-exit race tests pass. Full cross-repository natural-completion races, Agent restart/offline reconnect and Windows Server–Agent–broker qualification remain.
- Encrypted local journal currently persists in-flight execution, accepted claims, queued results/progress, signer trust, claim retirement and cancellation records. Broader collected/requested-data and persistent policy database are future work.

## Transitional transport boundary

The following still use the current HTTPS API and are not yet migrated to NATS:
- Standard installer bootstrap.
- Claim acquisition and start acknowledgement.
- Ordinary device-presence heartbeat.
- Inventory synchronization.

Keep the HTTPS compatibility path until each NATS replacement has versioned message contracts, durable local state, acknowledgements, replay/recovery and integration coverage. P3.1.1e in the Server backlog owns logical check-in/policy/event synchronization and final XML Agent configuration.

## P0.3 implementation details

**Merged implementation**
- Agent PR #40: encrypted durable claim acceptance.
- Agent PR #41: signer trust synchronization from device mTLS, strict response validation, encrypted SQLite storage and tombstones for removed signer IDs/fingerprints.
- Agent PR #42: strict canonical ML-DSA-87 instruction-expiry verifier.
- Agent PR #43: verifies the claim manifest, persists signed bytes and pinned signer details, refreshes trust before retrying an unaccepted claim after restart, and re-verifies accepted claims without incorrectly applying the original deadline.
- Agent PR #44: advertises signed-expiry support only over dedicated device mTLS.
- Matching Server PRs #97–#104 implement durable acceptance, protected signer custody/registry, canonical manifest signing and late-acceptance/signer-status enforcement.

**Agent deterministic expiry boundary tests — completed:** Agent #49 adds `verifyPendingDeliveryExpiryAt(..., now)` while retaining the production clock wrapper, and verifies just-before, exact-at and just-after boundaries plus post-expiry re-verification of an already accepted claim. Server #109 provides matching Server-clock acceptance tests. Required Agent and Server CI passed. Remaining P0.3 work is the actual paired Agent+Server+NATS restart/replay/revocation scenario and Setup signer lifecycle.

**Paired acceptance matrix still required under Server #95/#96**
- Unaccepted claim just before deadline is accepted; at/after deadline is rejected.
- Wake-up/receipt without durable acceptance does not bypass expiry.
- Acceptance committed before expiry remains accepted after deadline, lost acknowledgement and Agent/Server restart.
- Acceptance arriving late is rejected/audited even when the Agent supplied an earlier local timestamp.
- Duplicate/stale broker notifications do not produce duplicate execution.
- Signer revoked before first acceptance fails closed after trust refresh; retiring signer overlap behaves according to trusted status.
- Exact same acceptance ID retries idempotently; changed ID/claim conflicts; no replay of uncertain execution.
- Setup signer initialization/registration/activation/rotation/revocation and owner decision for maximum offline trust age remain required.

## Current Agent issues

- [#47 — staged certificate renewal](https://github.com/gitarman94/Euryphos-Agent/issues/47): wait for Server [#106](https://github.com/gitarman94/Euryphos/issues/106) to use DEC-003 renewal settings. Generate a second local key/CSR, use only device mTLS, persist staged material idempotently and never replace the active identity during staging. Proof-of-possession/cutover/revocation is a separate milestone.
- [#48 — indeterminate interrupted outcomes](https://github.com/gitarman94/Euryphos-Agent/issues/48): verify Server accepts/audits `indeterminate`; then report uncertainty instead of confirmed failure when an interrupted action may have taken effect. Never replay unknown execution.
- [Server #53](https://github.com/gitarman94/Euryphos/issues/53): make NATS bootstrap the supported installer default; no silent HTTPS fallback.
- [Server #95/#96](https://github.com/gitarman94/Euryphos/issues/95): paired signed expiry/trust Setup qualification.
- [Server #108](https://github.com/gitarman94/Euryphos/issues/108): cross-repository regression inventory.

## Platform and release boundaries

- Required target matrix: Windows 10+; Windows Server 2016+; Debian, Arch and Fedora Linux families and derivatives. Test each named OS release/architecture before claiming it supported.
- macOS is deferred. Existing cross-builds are build checks, not proof of runtime support.
- Linux installer/service/key permissions and actual Windows service/DPAPI lifecycle require host tests. Linux local state uses owner-only directories/files; Windows uses service-identity DPAPI.
- Standard Linux installer still defaults to HTTPS bootstrap; public WSS DNS/SAN/external ingress and final XML configuration are not qualified.
- Current CI evidence includes Go tests/vet/builds, native Windows process-tree tests, FOSS SBOM/license/vulnerability checks and pinned-NATS integration. CI does not replace disposable Debian 13/Proxmox or real Windows qualification.

## Source map

- `cmd/euryphos-agent/main.go`: Agent startup, main cycle, claim lifecycle and service runtime.
- `cmd/euryphos-agent/job_delivery_expiry.go`: signed claim verification and pending-claim re-verification.
- `cmd/euryphos-agent/instruction_signing_trust.go`: signer trust synchronization/persistence (verify path in current tree).
- `cmd/euryphos-agent/force_cancel.go` (and related job runner files): cancellation state and control handling (verify current paths before editing).
- `internal/agentstate`: encrypted local SQLite journal.
- `internal/signing`: canonical manifest/signature parsing and verification.
- Agent workflows: `.github/workflows/`.
- Cross-repo authoritative backlog: Server `docs/IMPLEMENTATION_BACKLOG.md`.

Check file paths against current main before relying on this map.

## Work order

1. Add deterministic Agent expiry boundary helper/tests; add matching Server clock seam/tests.
2. Add/finish actual Agent + Server + pinned-NATS P0.3 acceptance/restart/replay/revocation scenario and close #95/#96 only when evidence passes.
3. Integrate Setup signer initialization/registry activation/revocation on the Server using the existing verified-SSH Maintenance handoff; no new broad credential.
4. Resolve maximum offline trust age with owner before enforcing one.
5. Reimplement staged Agent renewal after Server #106.
6. Implement Agent #48 after Server result-contract confirmation.
7. Migrate normal claim/start/presence/inventory to NATS through P3.1.1e; final XML config and no-fallback installer path.
8. Complete real Debian 13 and Windows endpoint qualification before broad release claims.

Regression tests are required with every change. Do not claim a test boundary higher than the evidence obtained.
