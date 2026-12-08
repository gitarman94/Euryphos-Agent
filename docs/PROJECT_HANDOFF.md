# Euryphos-Agent — Project Context and Continuation Handoff

**Canonical continuation document for the endpoint client. Read this before changing code whenever chat history is missing.**
**Snapshot date:** 2026-12-08  
**Merged:** Agent PRs #24, #25 and #27–#42 implement restricted NATS bootstrap, UUID-bound CSR/certificate exchange, device-certificate WSS authentication, persistent-session reconnect/drain, encrypted inbox delivery, terminal job-result request/reply, running-job lease heartbeats, execution progress, restart recovery, Force Cancel, durable claim acceptance, signer trust synchronization and strict canonical instruction-expiry verification primitives. Server PRs #76, #79, #81–#89, #92–#94 and #97–#103 provide the matching listener/auth-callout, enrollment/issuance, SQL outbox and result/heartbeat/progress receivers, Force Cancel and durable acceptance, protected signer custody, trusted-key registry/device-mTLS distribution, canonical expiry manifest and active protected-key runtime signer. Durable acceptance PRs [Server #97](https://github.com/gitarman94/Euryphos/pull/97) and [Agent #40](https://github.com/gitarman94/Euryphos-Agent/pull/40) are merged; PR checks passed on Server [#48057980142](https://github.com/gitarman94/Euryphos/actions/runs/48057980142), [#48057980346](https://github.com/gitarman94/Euryphos/actions/runs/48057980346) and Agent [#48058904790](https://github.com/gitarman94/Euryphos-Agent/actions/runs/48058904790). Agent PRs #43–#46 are also merged: #43 wires signed delivery-expiry verification and durable encrypted claim persistence; #44 advertises the capability only over device mTLS; #45 adds the live pinned-NATS bootstrap integration test; #46 validates job and claim identifiers at every boundary.
**Current boundary:** Force Cancel is merged on both main branches. The Agent persists encrypted per-request cancellation tombstones, receives controls on its own device-scoped NATS subject, checks them before ordinary work, prevents pending execution, cancels active work and verifies managed process-tree termination before reporting `stopped`. Linux active-process cancellation passes the real Agent + Server + pinned-NATS end-to-end test; native Windows process-tree and local natural-exit race tests pass. Remaining qualification includes full Server–Agent natural-completion races, Agent restart, offline/reconnect and a full Windows Server–Agent–broker scenario. A disconnected endpoint may continue until it reconnects; interrupted execution after restart is reported as uncertain and is not replayed. **Durable claim acceptance is merged:** the Agent stores the exact payload plus stable acceptance ID/time in encrypted SQLite before its authenticated request; Server records/audits that receipt idempotently and excludes accepted work from receive-lease recovery. **Signed delivery expiry is now wired across both repositories:** Agent PR #43 verifies canonical signed manifests against encrypted signer trust, binds them to device/job/claim/expiry and persists exact signed bytes and signer material in the encrypted pending-job record; Agent PR #44 advertises `signed-delivery-expiry-v1` only over the dedicated device-mTLS transport; Server PR #104 enforces optional expiry and signer status at durable acceptance and audits expired outcomes. Server delivery TTL remains disabled unless `jobs.delivery_ttl_seconds` is explicitly configured. This implementation is merged, but cross-repository acceptance/restart/replay, expiry-boundary, signer-revocation and stale broker-redelivery qualification remains open under Server issues #95 and #96. Agent PR #46 adds strict job/claim identity validation. Agent PR #45 adds the real pinned-NATS 2.15.3 bootstrap enrollment test. No open Agent pull requests remain; historical drafts #14, #16, #17 and #18 have been closed after reconciliation. Open Agent follow-ups are #47 (staged certificate renewal) and #48 (explicit `indeterminate` reporting for unknown execution outcomes).
**Next:** Finish paired Agent–Server P0.3.3 qualification under [Server issues #95](https://github.com/gitarman94/Euryphos/issues/95) and [#96](https://github.com/gitarman94/Euryphos/issues/96): expiry just-before/at/after-boundary behavior, late durable acceptance rejection, accepted-before-expiry retry after restart, revoked signer outcomes and duplicate/stale broker redelivery. Keep `jobs.delivery_ttl_seconds` disabled unless an operator explicitly configures it; do not invent an Agent TTL default or conflate delivery TTL with execution timeout. First wire the supported Linux installer/package to NATS bootstrap by default under [Server issue #53](https://github.com/gitarman94/Euryphos/issues/53), with no silent HTTPS fallback. Next implement [Agent issue #48](https://github.com/gitarman94/Euryphos-Agent/issues/48) only after confirming the matching Server result-status contract; then implement staged renewal [Agent issue #47](https://github.com/gitarman94/Euryphos-Agent/issues/47) after Server issue [#106](https://github.com/gitarman94/Euryphos/issues/106) resolves the DEC-003 renewal-policy conflict. Continue Force Cancel end-to-end natural-completion, Agent restart and offline/reconnect qualification, then P0.4 first-class Instructions and later P3.1.1e logical policy/check-in synchronization. Final XML configuration, public WSS ingress and Debian 13/Proxmox deployment qualification remain.
**Repository:** `gitarman94/Euryphos-Agent`
**Companion server:** [Euryphos](https://github.com/gitarman94/Euryphos)
**Project status:** Early development. Not production-ready.

The agent is a separate Go endpoint project. The matching server handoff is [Euryphos Server — Project Context and Continuation Handoff](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md). Keep only this detailed handoff in `docs/`; do not recreate separate API, telemetry, status, installer, licensing-audit, or support-matrix Markdown files.

## Read this first

**Current dependency checkpoint (2026-12-08):** Force Cancel, durable claim acceptance and signed delivery-expiry verification are integrated on both repositories. Agent PRs #43 and #44 persist/verify the signed expiry manifest and advertise capability over device mTLS; Server PR #104 enforces optional expiry at durable acceptance. Agent PR #45's pinned-NATS bootstrap integration is merged and has passed push, pull-request and post-merge Go validation, Windows process-tree and supply-chain jobs. Agent PR #46's path-safe job ID and canonical claim UUID checks are merged. The remaining P0.3.3 work is cross-repository qualification under Server issues #95/#96, not initial Agent implementation. TTL defaults remain disabled; maximum offline signer-trust age remains an owner policy decision. Agent has no open PRs. Open Agent issues are #47 (staged renewal) and #48 (indeterminate interrupted outcomes); Server issue [#53](https://github.com/gitarman94/Euryphos/issues/53) remains a dependency because the standard Linux Agent installer still uses HTTPS bootstrap instead of the implemented/tested NATS bootstrap CLI path. P0.4 first-class Instructions, P3.1.1e logical policy/check-in sync and P3.1.1f scale/failure qualification follow. Final XML configuration, public WSS ingress and Debian 13/Proxmox deployment qualification remain.


| Topic | Current position |
|---|---|
| **Purpose** | Privileged headless endpoint service for broad system visibility, policy enforcement, event-driven evaluation and managed OS changes |
| **Owner-required platforms** | Windows 10+, Windows Server 2016+, Debian/Arch/Fedora families and derivatives; macOS deferred |
| **Current platform implementation** | Linux and Windows foundations only; Windows service lifecycle and OS-family qualification remain incomplete |
| **Approved connection** | Persistent outbound NATS WSS/TLS on TCP 443 under DEC-085; NATS remains the message switch |
| **Current connection** | The normal Agent service maintains an opt-in device-certificate-authenticated NATS WSS session. It receives per-device work notifications and persists them in encrypted SQLite before acknowledging. Terminal results, running-job lease heartbeats and execution progress use correlated NATS acknowledgements with encrypted pending state and HTTPS fallback. Progress is persisted and replayed in order until acknowledged; terminal reporting flushes progress first. Ordinary device presence, claim acquisition, start acknowledgement and inventory synchronization remain HTTPS. Duplicate wake-up, terminal-result, heartbeat and progress replay are idempotently handled |
| **Identity** | Server-assigned Euryphos UUID and individual Server-issued X.509 device certificate are the normal NATS identity; bootstrap credential is enrollment-only. Device-scoped work subscription, results receipt publication and private inbox isolation are live-qualified |
| **Next transport work** | Durable claim acceptance is merged. Signer trust sync is merged in Agent #41; canonical signed expiry verification primitive is merged in Agent #42, with matching Server manifest/signing helper #102 and active protected-key runtime signer #103. The signed manifest is not yet carried by nextJob or enforced at acceptance/start. Next integrate the signed claim/Agent verifier/Server late-acceptance boundary under [issues #96](https://github.com/gitarman94/Euryphos/issues/96) and [#95](https://github.com/gitarman94/Euryphos/issues/95). Maximum offline trust age and TTL duration/default/configuration remain owner decisions. Then P0.4 first-class Instructions; P3.1.1e adds logical check-in/policy sync/event delivery. Current claim/start and ordinary presence/inventory paths still use transitional HTTPS. |
| **Release state** | Early development; no production qualification |

**Choose a section:** use the [Agent README](../README.md) for build/install overview, [Server Product Manual](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md#consolidated-product-manual) for operator behavior, and [Component Lifecycle Reference](https://github.com/gitarman94/Euryphos/blob/main/docs/SYSTEM_LIFECYCLE_FLOWS.md) for cross-repository flows. This handoff contains source paths, exact implementation facts and historical evidence.

### Navigate this handoff

| Need | Section |
|---|---|
| Owner decisions and open identity choices | [Decision register](#owner-decision-register) |
| Agent purpose and repository boundaries | [Project direction](#1-purpose-and-project-direction) · [Non-negotiable decisions](#2-non-negotiable-project-decisions) |
| Code layout and current behavior | [Source map](#3-source-layout-and-ownership) · [Runtime lifecycle](#4-runtime-lifecycle-and-configuration) |
| Enrollment, identity and trust | [Enrollment and identity](#remaining-p51-device-identity-sequence) · [Certificate lifecycle](#certificate-lifecycle-flow) |
| Agent communication and NATS target | [Persistent outbound connections](#persistent-outbound-connections) |
| Current validation evidence | [Validation and CI](#13-validation-state-do-not-overstate-it) |
| Remaining work and scale | [Remaining P5.1 sequence](#remaining-p51-device-identity-sequence) · [Scalability objective](#owner-approved-scalability-objective-no-fixed-endpoint-ceiling) |

## Owner approval and decision-status rules

This document set distinguishes project-owner decisions from observed code and assistant proposals. Use these labels consistently:

- **OWNER-APPROVED** — explicitly directed or confirmed by the project owner. Preserve the wording and scope; do not silently widen it.
- **CURRENT IMPLEMENTATION — NOT PRODUCT APPROVAL** — factual description of code/configuration that exists today. Its existence does not mean the owner approved it as the final design or policy.
- **PROPOSED — NOT APPROVED** — an assistant recommendation or design option. It must not be implemented as a product decision until the owner approves it.
- **OPEN OWNER DECISION** — a material choice that requires an answer from the owner before implementation or rollout.
- **SUPERSEDED** — a previous assumption or implementation choice that no longer represents the agreed direction.

No assistant-created default, security policy, architecture choice, protocol, port, retention period, platform support claim, licensing interpretation, or customer-visible behavior becomes approved merely because it was coded, merged, documented, or passed CI. Existing implementation is evidence of current behavior, not evidence of owner approval. Ask before crossing a material decision boundary. Do not infer approval from silence or from a request to continue with unrelated work.

For every material decision, record: a short ID; status; the owner's answer (or the proposal and why it is proposed); affected server/Agent components; resulting defaults and permitted overrides; security/operational consequences; and the milestone that implements and qualifies it. If the decision is open, keep the implementation or production rollout blocked at that boundary while continuing unrelated dependency-ready work.

## Owner decision register

**Updated:** 2026-12-03

The following records separate confirmed direction from current implementation and unresolved choices. This register is authoritative for scope control; detailed flows remain in the handoff and lifecycle documents.

### Confirmed by the project owner

| ID | Status | Direction |
|---|---|---|
| DEC-001 | **SUPERSEDED by DEC-053** | The Agent is a headless machine client. It does not use the browser, browser UI, sessions or administrator sign-in. It communicates through the NATS broker tier, not directly with the Master machine API. |
| DEC-002 | **SUPERSEDED by DEC-053/DEC-085** | Normal Agent management uses persistent NATS over WSS/TLS on TCP 443. WSS is a WebSocket Upgrade followed by the NATS protocol, not ordinary HTTPS request/response. Browser/administrator and Setup HTTP surfaces use HTTPS. |
| DEC-003 | **OWNER-APPROVED** | Endpoint leaf certificates use a 365-day default lifetime, and renewal eligibility begins 90 days before expiry by default. Both values must be customer-configurable through server-side settings. A device already inside the configured renewal window should become eligible promptly. |
| DEC-004 | **OWNER-APPROVED** | "Government/defense-contractor-level security" is a high-assurance product objective. It is not a claim that Euryphos currently satisfies a named certification or compliance framework. The precise required baseline remains an owner decision. |
| DEC-052 | **OWNER-APPROVED** | All HTTP-based Euryphos application endpoints (browser console, administrator APIs and Setup web UI) use HTTPS from first launch. Port 80 and plaintext HTTP fallbacks are prohibited. Setup uses a trusted customer certificate or provisions a self-signed HTTPS identity. Agent messaging uses NATS over WSS/TLS under DEC-085; private Server-to-broker and broker-cluster links use native NATS/TLS. |
| DEC-053 | **OWNER-APPROVED; Agent edge transport refined by DEC-085** | NATS is the message switch between Agents and Master services; jobs, commands, policies, heartbeat/presence, inventory, telemetry, acknowledgements and results use NATS. Agents do not poll the Master API or accept inbound connections. The Agent-facing transport is persistent NATS over WSS/TLS on TCP 443; private Server-to-broker and broker-cluster links use native NATS/TLS. Agent validates the broker certificate chain, validity and server-authentication purpose against the provisioned NATS root CA without DNS hostname/SAN matching, and presents its individual device certificate for mutual TLS; `InsecureSkipVerify` is prohibited. Unique revocable device identity and scoped subject permissions are required. Core NATS is live routing; JetStream carries durable work/acknowledgements/results; Object Store carries chunked packages; SQLite remains authoritative. Delivery needs acknowledgements, deduplication and reconnect replay. Capacity must be benchmarked; no fixed limit is approved. |
| DEC-054 | **OWNER-APPROVED PRODUCT SCOPE** | The Agent is the endpoint execution and data-collection component of an overarching fleet-management product. It must support broad OS-specific queries, system insight, remediation and low-latency controlled changes; literal infinite capacity or zero latency is not promised. |
| DEC-055 | **OWNER-APPROVED AGENT DEPLOYMENT** | Agent installation occurs independently through customer deployment tooling or local installation. The installation process provisions required broker trust-root material and restricted bootstrap information; the Server does not remotely install the Agent. |
| DEC-056 | **OWNER-APPROVED AGENT PRIVILEGE** | The Linux Agent service runs as root and the Windows Agent service runs as SYSTEM, without interactive endpoint-user prompts, to obtain required OS and hardware access. Exact platform service configuration and security safeguards remain engineering work. |
| DEC-060 | **OWNER-APPROVED POLICY BEHAVIOR** | Server-authored code-based policies can target an individual device or an optional device group, are delivered to the Agent and persist in encrypted local database file(s). They support ongoing desired-state enforcement through periodic and system-event-triggered evaluation. Group membership selects targets; it does not grant permissions. The Agent minimizes resource and user-visible impact. Runtime, code trust/signing, author permissions and execution limits remain open. |
| DEC-063 | **OWNER-APPROVED AGENT PLATFORM SCOPE** | Required endpoint targets are Windows 10+, Windows Server 2016+, and Debian-, Arch- and Fedora-family Linux distributions and derivatives. macOS is deferred. Exact distribution releases and architectures remain to be qualified. |
| DEC-064 | **OWNER-APPROVED AGENT DATA AT REST** | Agent data that is persisted locally, including collected data, received policy state and queued exchange data, must reside in encrypted local database file(s). The database format, encryption, key protection, retention and recovery details remain open. |
| DEC-065 | **OWNER-APPROVED DEVICE CERTIFICATE LIFECYCLE** | Installation supplies the public NATS trust chain, Agent XML configuration and the reusable shared bootstrap credential defined by DEC-071. After restricted bootstrap authorization, Server creates a new permanent Euryphos device UUID and issues a unique X.509 device certificate. The UUID is the cryptographic identity; reported hardware serial or best available hardware/VM identifier is a signed attribute; the CA-assigned certificate serial is separate. Normal Agent-to-NATS sessions use this individual certificate. Server configures lifetime and renewal window; Agent checks at least daily and on a new Server connection, stages a replacement, proves possession, verifies a new NATS WSS/TLS connection and only then retires the old identity. |
| DEC-066 | **OWNER-APPROVED XML CONFIGURATION AND CHECK-IN** | Agent installation supplies an XML configuration file containing required runtime values, including Server address and logical check-in interval. Exact schema and migration from current JSON implementation remain open. Logical check-ins use persistent NATS WSS/TLS, not HTTP polling. |
| DEC-067 | **OWNER-APPROVED CHECK-IN AND CHANGE REPORTING** | A logical check-in synchronizes outstanding Server information requests, policy updates, certificate-renewal status, default device information and pending work/results. Agent reports default device information at check-in and when relevant device facts change. Collected/requested/task data is persisted locally and delivered to Server when communication is available. |
| DEC-068 | **OWNER-APPROVED LOCAL POLICY/DATA STORE** | Agent uses local encrypted SQLite database file(s) for policy tables/state and persisted information collected or exchanged with Server. Policy code must be able to query local tables; exact encryption implementation remains open. |
| DEC-069 | **OWNER-APPROVED POLICY TRIGGERS** | Each policy has a service-start trigger, one or more system-event triggers, or both. Policies execute at their configured trigger(s); a policy may explicitly skip evaluation on Agent service start. Policies can continuously enforce desired state. |
| DEC-070 | **OWNER-APPROVED POLICY EXECUTION CONTEXTS** | Agent policy/action execution must support running as the privileged Agent service identity and as the currently logged-in user, as appropriate to the action. Per-policy context selection, multiple/no logged-in sessions and OS-specific implementation remain open. |

### Current implementation facts — not approval

- The Agent supports HTTPS by default, but a persisted explicit HTTP test exception still exists in the legacy API path. Remove it as that path is retired; the selected Agent transport is NATS WSS/TLS on TCP 443.
- The Server main branch still has opt-in browser HTTPS and a plaintext compatibility listener, pending PR #51 and Debian 13 qualification. The Agent must not use that listener.
- Legacy HTTPS API trust uses normal hostname and chain verification. The target NATS WSS transport uses a separate NATS trust root; it validates chain, validity, server-auth purpose and the provisioned NATS trust root without DNS hostname/SAN matching.
- Device mTLS support exists in both repositories, but the dedicated server listener is disabled by default and the Agent uses it only when explicitly configured. The current default path still permits bearer-authenticated device requests.
- The current PKI code has a hard-coded 90-day endpoint leaf lifetime; the server renewal-staging endpoint has a hard-coded 30-day eligibility window. These are implementation values, not the approved customer policy in DEC-003.
- NATS broker/Master health-probe foundations exist. The Agent's persistent NATS connection, broker trust, device subject ACLs, message contracts and reconnect delivery are not implemented yet.

### Proposed, not approved

- The exact scope and lifecycle of the reusable shared bootstrap credential, including rotation/overlap, revocation, enrollment quotas, rate limits and response isolation, remain open under DEC-071. The bootstrap-only model is owner-approved.
- NATS bootstrap authentication implementation, exact subjects/inbox handling, message schemas and server-side abuse thresholds require engineering design and tests; they must not widen the shared credential's permissions.
- Device certificate recovery/reclaim rules, hardware/VM identity fallback and clone/restore behavior remain open under DEC-015/044/072.
- Remote database backend, partitioning, broker topology and measured capacity remain subject to separate decisions and load tests.

### Open owner decisions — block dependent implementation

| ID | Decision required | Why it matters | Status |
|---|---|---|---|
| DEC-005 | **RESOLVED — OWNER-APPROVED BY DEC-065/072** | Normal Agent NATS authentication uses a unique Server-issued per-device X.509 client certificate. Permanent Euryphos device UUID is its cryptographic identity; hardware serial is a signed attribute, not the identity key. | Bootstrap credential lifecycle is DEC-071; lost-identity recovery remains open under DEC-044. |
| DEC-006 | **SUPERSEDED by DEC-053** | A separate Agent HTTP API hostname/listener/certificate is no longer the target. Agents use assigned NATS broker endpoints; administrator/Setup HTTPS is covered separately by DEC-018. | **RESOLVED — SUPERSEDED** |
| DEC-007 | **SUPERSEDED by DEC-053** | The legacy Agent HTTP test exception is not an intended product transport. Normal Agent management uses NATS WSS/TLS; retire legacy Agent HTTP routes. Browser, administrator and Setup HTTP surfaces remain HTTPS under DEC-052. | **RESOLVED — SUPERSEDED** |
| DEC-008 | What formal assurance baseline applies: for example, CMMC 2.0 / NIST SP 800-171, NIST SP 800-53 controls, FIPS 140-3 validated cryptography, a customer-specific overlay, or a hardening target without a certification claim? | Drives crypto modules, evidence, access control, logging, development and release qualification. | **OPEN OWNER DECISION** |
| DEC-009 | Administrator authentication integration | Active Directory compatibility is owner-required; fine-grained RBAC is separately owner-approved under DEC-057. | Select the AD DS integration protocol and whether Entra ID, OIDC/SAML, MFA, smart-card/PIV/CAC, local break-glass and hybrid identity are required at first release. |
| DEC-010 | **RESOLVED — OWNER-APPROVED BY DEC-056** | Agent service runs as Linux root / Windows SYSTEM without interactive prompts to perform full endpoint and hardware management. | Platform-specific service implementation and safeguards remain engineering work; do not re-open the product privilege requirement. |
| DEC-011 | **RESOLVED — OWNER-APPROVED AUTOMATIC RENEWAL** | The Server defines certificate lifetime and renewal window; the Agent checks at least daily and on a new Server connection, and renews automatically when eligible. | Exact activation/overlap/rollback, expired-identity recovery and revocation mechanics remain implementation/qualification work; no per-device approval is specified for routine renewal. |
| DEC-012 | **SUPERSEDED by DEC-053** | NATS is the approved persistent Agent message switch, not merely an optional internal health-probe service. The current broker is loopback-only and only the Master health probe exists. | Implement Agent connections, business message subjects, remote broker topology, trust and operational recovery. |
| DEC-013 | What customer control is required for inventory/telemetry retention, audit retention, data deletion/export and backup cadence? | Determines database growth, legal hold, reporting and restore behavior. | **OPEN OWNER DECISION** |
| DEC-014 | What initial fleet size and availability target must be supported (single-host SQLite with tested limits, or a defined HA/remote-database requirement)? | SQLite remains the approved current database direction; scale/HA constraints must be measured before promising capacity. | **OPEN OWNER DECISION** |



### Additional major decisions requiring owner review

The entries below are **OPEN OWNER DECISION** unless explicitly labelled otherwise. The "current" column describes implementation or documentation only; it is not approval.

| ID | Area | Current implementation / prior assistant proposal | Owner decision required |
|---|---|---|---|
| DEC-015 | Device identity recovery (bootstrap method is approved under DEC-071) | Legacy code uses HTTP account-password enrollment, per-device bearer credentials and a pending record; this is transitional and conflicts with DEC-053/DEC-016. First enrollment now uses the reusable shared package bootstrap credential. | Define safe recovery/reclaim when the endpoint's key, certificate or local encrypted DB is lost, damaged, expired, revoked, cloned or rolled back. Define how recovery proves entitlement to the existing UUID versus registering a new device, when operator approval or a recovery credential is needed, and how revocation/audit work. |
| DEC-016 | **OWNER-DIRECTED — NO MANUAL DEVICE APPROVAL** | Agent is installed independently through customer tooling or manual installation. A successfully authorized bootstrap enrollment must issue a usable device identity without a second human approval action. Existing pending/Approve code is an implementation mismatch. | Bootstrap permissions and credential lifecycle are approved under DEC-071; existing-identity recovery is open under DEC-015/044. |
| DEC-017 | Duplicate and volatile endpoint identity | Owner direction is for Server/database maintenance jobs to reconcile duplicate records using hostname and/or serial number; volatile VMs can generate stale/duplicate records. | Define identity signals and precedence, VM/hypervisor identity, hostname reuse, missing/duplicated serials, ephemeral-device expiry, automatic merge versus review, and how the Agent behaves when its local identity is mapped to a merged device. |
| DEC-018 | Administrator/Setup HTTPS ingress | Current code has opt-in browser HTTPS and a plaintext compatibility listener; Agents use NATS WSS/TLS, not the Master API. | Define HTTPS hostname/listener and direct-versus-reverse-proxy TLS termination for browser, administrator APIs and Setup. No HTTP surface may use plaintext. |
| DEC-019 | **RESOLVED — OWNER-APPROVED BY DEC-065/072** | After initial authorized enrollment, the Agent authenticates normal NATS communication with its unique Server-issued X.509 device certificate bound to its permanent Euryphos device UUID. Hardware serial is a signed device attribute. | Implement strict per-device NATS authorization, certificate revocation and rotation. Lost-identity recovery remains open under DEC-044. |
| DEC-020 | HTTPS-only HTTP surfaces | **SUPERSEDED by DEC-052, scoped by DEC-053.** Browser, administrator and Setup surfaces require HTTPS; legacy Agent HTTP polling is transitional and will be retired as NATS replaces it. | **RESOLVED — IMPLEMENTATION REQUIRED** |
| DEC-021 | **SUPERSEDED by DEC-053** | Current Agent polls the HTTP(S) API approximately every 30 seconds; persistent push is not implemented. | Replace polling with persistent outbound NATS WSS/TLS, server-published commands/events, reconnect replay and acknowledgements. |
| DEC-022 | NATS broker topology | Current NATS v2.15.3 is loopback-only with a restricted Master health probe. | Independently scale NATS; use multiple clusters/gateways rather than one giant flat cluster. Optional leaf nodes bridge constrained sites. Define broker trust, ACLs, node lifecycle, monitoring, HA and recovery. |
| DEC-023 | **SUPERSEDED by DEC-053** | Persistent outbound Agent TLS connections, per-device identity and scoped subjects are approved target requirements, but not implemented. | Implement exact identity protocol, secure bootstrap, delivery semantics, reconnect, backpressure and capacity tests. JetStream is not a blanket per-Agent queue requirement. |
| DEC-024 | Code-based policy delivery | Owner-approved: Server-authored policies can target individual devices or optional groups, arrive via NATS and persist in encrypted Agent DB file(s); they continuously enforce desired state through periodic and system-event-triggered evaluation. | Define policy runtime/language, signed package format, versioning, trust, activation/rollback, conflict precedence, expiry and policy status/result reporting. |
| DEC-025 | Offline policy behavior | Policies persist locally and are intended to continue their configured enforcement when disconnected, within authorization and expiry rules that are not yet decided. | Define offline-safe policy/action types, validity window, handling of revoked policies/devices, clock drift, server-side policy changes and reconciliation after reconnect. |
| DEC-026 | Agent timing defaults | Current code has 30-second HTTP heartbeat/job-poll and 15-minute inventory intervals. Job polling is superseded; transport keepalive and business heartbeat are separate. | Define liveness/heartbeat cadence, inventory refresh, telemetry sampling, retry/backoff and maintenance windows. |
| DEC-027 | **PARTIALLY SUPERSEDED — delivery TTL and force-cancel behavior owner-approved** | Current Agent job deadline defaults to four hours (configurable 60 seconds–24 hours); a Server receive lease is ten minutes. PendingJob is persisted in encrypted SQLite, with claim-retirement tombstones reconciled against Server state before ordinary queued work. These are not Force-cancel tombstones. | Per-action execution timeout policy, process-tree termination guarantees, cancellation acknowledgment/retry, tombstone retention/compaction and fleet-wide cancellation load validation remain. An Agent offline during cancellation may continue running until it reconnects; on reconnect it blocks ordinary queued work until the Server confirms each stored tombstone. |
| DEC-028 | Agent configuration authority | Current implementation uses local JSON; owner target is an installation-provisioned XML configuration file including Server URL and logical check-in interval. | Define the full XML schema, which fields can be changed locally or by Server policy, secret/trust material rotation, authenticated update/reload, precedence, versioning and rollback. |
| DEC-029 | Local configuration and encrypted data store | Current implementation stores settings in JSON. Owner target specifies installation-provisioned XML configuration and encrypted local SQLite file(s) for persistent collected/exchanged data and policy state. | Define exact XML and SQLite paths, OS ACLs, encryption/key management, tamper detection, backup/restore and the boundary against local root/SYSTEM. |
| DEC-030 | **OWNER-APPROVED — PRIVILEGED AGENT SERVICE** | Agent runs as root on Linux and SYSTEM on Windows, without interactive user prompts, for broad OS/hardware inspection and management. Current Linux service runs as root; Windows service lifecycle is incomplete. | Define exact service configuration, protected identity/data handling, installer/update/recovery and platform safeguards that preserve the required management access. Do not replace the product requirement with an unprivileged service model. |
| DEC-031 | Policy code and endpoint execution surface | Owner direction is for code-based policies capable of carrying out the system changes required by the policy; this goes beyond current typed inventory/service-control executors. | Choose supported languages/runtimes and artifact types (for example PowerShell, shell or signed portable modules), policy author/publisher permissions, signature/trust model, parameters, audit/output, resource limits, cancellation and whether one-off scripts are also a first-class feature. |
| DEC-032 | Patch lifecycle | Linux patch scan/install is implemented for apt-get, dnf and pacman; Windows Update and Atomic/image-based Linux patch executors are not implemented. | Define patch sources and behavior for Windows Update and atomic systems; patch rings, approval levels, deadlines, reboot rules, maintenance windows, rollback and emergency security updates. Qualify Linux package-manager behavior on each supported distribution. |
| DEC-033 | General software distribution | **OWNER-APPROVED — OUT OF SCOPE.** Euryphos does not provide general application installation/removal or a software deployment catalog. Installed-software inventory remains in scope. OS patch management is a separate capability under DEC-032. | Do not add generic software install/uninstall actions or an application artifact catalog. Continue OS patch-management design and implementation separately. |
| DEC-034 | Configuration management | Desired-state configuration, drift detection and remediation are not implemented. Prior proposal describes versioned signed policies and conflict/precedence handling. | Define what configuration domains are controlled, how profiles/policies are assigned, precedence, exceptions, compliance reporting, remediation cadence and whether users can override settings locally. |
| DEC-035 | Agent inventory scope | Owner-approved: broad OS-specific information collection is required; core device facts belong in the server devices record, while installed software and performance data are separate data domains. | Define complete field/API collection coverage, full versus incremental collection, event-triggered collection, stale/unsupported/permission-denied reporting, privacy exclusions and per-platform coverage. |
| DEC-036 | Performance telemetry | Performance facts are not fields on the core devices record. Whether/which continuous performance counters are collected, and their storage cadence, remains open. | Define counters, event triggers, sampling/rollups, retention, collection overhead and whether process-level facts are in scope. |
| DEC-037 | GPS and privacy boundaries | GPS is not currently collected. Agent configuration defaults it off and the docs say a remote policy cannot override local disablement. Your requirement confirms a client-level ability to disable GPS; the default and remote-override rule were assistant-selected. | Confirm default state, whether the local Agent setting is an absolute opt-out, whether an administrator can request/enable collection, accuracy limits, retention, audit, and which platforms can provide coordinates. |
| DEC-038 | Data retention and deletion | SQLite stores current inventory, historical changes, jobs and audit records. A complete customer-configurable retention/deletion/export policy is not established. | Define retention separately for inventory history, telemetry, jobs/results, audit, enrollment events and backups; legal hold, export, deletion, archive/offload and per-customer limits. |
| DEC-039 | Audit assurance | Audit entries exist for user, job and Setup/PKI operations. A tamper-evident/immutable audit architecture, external SIEM export and retention/alerting requirements are not fully defined. | Define mandatory event fields, actor/target/authorization/target snapshot/correlation IDs, tamper evidence, write access, retention, export/SIEM, alerting and audit access controls. |
| DEC-040 | Administrator authentication | Current console uses local accounts with `admin` and `enroller` roles. The handoff records Argon2id password verifiers and a 15-character minimum. MFA, SSO/OIDC/SAML, LDAP/AD and PIV/CAC integration are not implemented. | Choose the first-release authentication methods, MFA requirement, AD/LDAP/Entra integration, smart-card/PIV/CAC requirements, session timeout and recovery/break-glass behavior. The current roles/password parameters are implementation choices, not confirmed final policy. |
| DEC-041 | **OWNER-APPROVED — GRANULAR RBAC** | Every administrative management capability/sub-capability has its own permission, assignable to individuals and groups; Active Directory compatibility is required. | Define device/group/site/fleet scope, directory group mapping, delegated administration, separation of duties, sensitive-operation controls, audit and tenant boundaries if required. |
| DEC-042 | PKI hierarchy and crypto profile | Current implementation includes an Euryphos two-tier CA (offline root/online issuing intermediate), role-specific certificates, P-256 Agent keys/CSRs, certificate-purpose/EKU/SAN checks, CRL validation and protected key slots. Some details were selected during implementation. | Approve or replace the CA model, algorithms/key sizes, certificate profiles, key custody/HSM expectations, CA lifetime/rotation, customer-CA integration, CRL/OCSP strategy, backup/recovery and FIPS requirements. |
| DEC-043 | Automatic certificate renewal workflow | Owner-approved DEC-065: Server-configured certificate lifetime and renewal window; Agent checks at least daily and on a new Server connection and renews automatically when eligible. Current implementation still has staging/activation gaps. | Implement proof-of-possession, overlap, safe activation/rollback, revocation/CRL enforcement, offline/expired-device recovery, retries, fleet visibility and audit. Routine per-device renewal approval is not required by the current direction. |
| DEC-044 | Certificate recovery and revocation | Current device revocation blocks identity through server-side device/certificate state; endpoint rotation does not yet publish a complete new device CRL lifecycle. Expired/lost Agent identity recovery is not complete. | Define lost key, expired cert, cloned device, compromised endpoint and CA compromise procedures; who may re-enroll, whether a one-time recovery credential exists, required approval, CRL publication and recovery audit. |
| DEC-045 | Server and database topology | Current supported deployment is single-node Debian 13 + local SQLite. Setup has a multi-node readiness foundation, not a working distributed deployment. Remote SQL Server is only a future candidate in documentation. | Confirm whether the product remains single-node SQLite for initial release, or needs separated Master/database/broker roles, remote DB, multiple Masters, clustering or HA. No remote database/HA work is approved by implication. |
| DEC-046 | Scale and availability targets | No measured capacity or HA qualification exists. Owner objective requires design path beyond one million Agents; not an achieved capacity claim. | Benchmark connections, message rates, dispatch latency, inventory bursts, reconnect storms, failover and recovery. Publish only measured per-node/per-cluster capacities. |
| DEC-047 | Agent connectivity and network boundaries | Owner-approved target is outbound Agent-to-assigned-NATS-broker TLS. Agent is not to accept inbound Server connections. | Define broker discovery/seeds, outbound ports, site gateways, proxy/firewall handling, trust-root provisioning and reconnection path for broker/site changes. |
| DEC-048 | Agent lifecycle and updates | Agent is externally deployed and the Setup application manages the Server stack; no Agent self-update method has been approved yet. | Decide whether Agent updates are deployed only by customer tooling or may also be coordinated by Euryphos, plus rings, approval, signing/provenance, offline distribution, compatibility, rollback and reboot behavior. |
| DEC-049 | Setup, Maintenance and Console boundaries | Current architecture separates workstation-run Setup (verified SSH lifecycle operations), persistent server Maintenance (accounts/DB/PKI), and Main Console (fleet management). | Confirm these are the intended permanent operator experiences, who may use Setup/Maintenance, whether Setup must remain a separate local app, and which operations require explicit typed approval or two-person approval. |
| DEC-050 | Server-side configuration defaults | Defaults for online/offline grace, stale-job alerts, certificate expiry bands, Setup handoff and other time windows exist in implementation. They are not all recorded as owner-approved product defaults. | Review each customer-visible timeout/threshold and decide defaults, allowed ranges, configurability, per-customer overrides and audit behavior. |
| DEC-051 | Product assurance and compliance claims | "Government/defense-contractor-level" is a target objective, not achieved certification. The implementation is not currently FIPS-validated or formally certified. | Specify applicable contract/customer baseline (for example, CMMC/NIST controls or customer-specific requirements), assessment level, evidence, independent testing and what Euryphos may claim in product documentation. |
| DEC-071 | **OWNER-APPROVED: REUSABLE SHARED PACKAGE BOOTSTRAP CREDENTIAL; SCOPE OPEN** | The Agent installer/package or XML install-time configuration carries a reusable shared bootstrap credential. It supports CM distribution, manual installation and non-domain-joined endpoints; no CM-to-Euryphos provisioning API or per-machine secret delivery is required. Treat it as extractable. It authorizes only the restricted enrollment exchange to create a new Server-assigned device identity and receive its own enrollment response; it grants no normal NATS device permissions, fleet-data access or rights over another device. | Define package/config generation, exact scope (per-server is recommended but not approved), rotation/revocation/overlap, enrollment quotas/rate limits, correlated response isolation, abuse monitoring and audit. Package holders may create bogus device enrollments or consume resources, but strict identity/subject authorization must prevent lateral access. |
| DEC-072 | **OWNER-APPROVED CERTIFICATE IDENTITY STRUCTURE; HARDWARE FALLBACK OPEN** | Certificate contains permanent Euryphos device UUID as cryptographic identity, hardware serial as signed endpoint attribute, and separate unique CA-assigned certificate serial. | Define fallback signals for VMs/devices without usable hardware serial: SMBIOS/system UUID, motherboard/product identifiers, hypervisor/cloud instance ID and other stable hardware/platform IDs. MAC is a supporting last-resort signal only, not sole identity. Define clone, snapshot restore and hardware replacement handling. |
| DEC-073 | XML configuration schema and authority | XML is the owner-specified on-disk format; current Agent implementation uses JSON and must migrate. The Agent's target address is the NATS broker endpoint/seed list, not the browser Console URL. | Define broker endpoint discovery/seeds, required/optional fields, check-in interval, local-only versus Server-managed values, secret/trust material handling, authenticated updates/reload, precedence, versioning and compatibility. |
| DEC-080 | PKI purpose separation and trust distribution | Agent install supplies public CA trust material, and device certificates are signed by the Euryphos issuing CA. Broker server authentication and Agent client authentication are different certificate purposes. | Should one offline root issue separate purpose-specific intermediates for NATS server certificates and endpoint-device certificates, or should one intermediate issue both with strict EKU/profiles? Define trust anchors distributed to Agents, CA rotation/overlap and ensure no CA private key is ever distributed to endpoints. |
| DEC-081 | **OWNER-APPROVED — LEGACY HTTP SCHEDULING IMPLEMENTED** | Current JSON config key is `random_stagger_seconds`, default 600 seconds (10 minutes); recommend 900 seconds or greater for large deployments. One independent cryptographic uniform offset is applied before one-shot enrollment or normal Agent startup. That offset establishes the per-Agent phase for subsequent routine check-ins without changing the configured interval. Failed cycles use bounded exponential backoff with equal jitter; the cap is max(configured cycle interval, stagger window). Zero disables added delays. | Validate with fleet simulation; apply equivalent jitter to persistent NATS reconnect and independent inventory/policy schedules; finalize XML element names under DEC-073; validate clone/restore and service restart behavior. Staggering lowers peaks but not average work rate. |
| DEC-082 | Bulk policy rollout and admission control | NATS notifies connected Agents immediately, but synchronized bulk policy download/application across a million endpoints can overload brokers, Server and database. | Design bounded per-broker downloads/concurrency, server-side rollout waves, backpressure, retry guidance, progress and urgent bypass. |
| DEC-083 | Policy execution context and check-in loop | New/changed policies execute immediately after valid local activation; unchanged policies are looped for evaluation. | Clarify whether unchanged policies run on every check-in or only when their service-start/event/other trigger is due. Define `skip on service start`, first-run semantics and concurrent-run prevention. |
| DEC-084 | **OWNER-APPROVED: PER-DEVICE SECURITY AND OPTIONAL GROUP TARGETING** | Each connected device is a first-class fleet device, independent of group membership. Groups are optional collections used to select targets for policies, information queries/questions and tasks/actions. Static membership and rule-based membership organize targeting; membership itself does not grant permissions. Every Agent reports its own data and acts only on work authorized for its own Server-assigned UUID and individual certificate. Strict NATS subject permissions prevent access to other devices, fleet data, Agent-to-Agent communication and relay/proxy use. | Define consistent group membership management and target resolution across static/manual membership, dynamic rules and directory-derived attributes (AD on Windows and equivalent Linux identity/directory facts). Define target snapshot/history behavior for queries, policies and tasks. Maintain separate RBAC and per-device authorization. Duplicate hardware identifiers must never cause another UUID/certificate to be claimed or reused. |
| DEC-085 | **ENGINEERING SELECTION — Agent edge transport** | The Agent uses NATS over WSS/TLS on outbound TCP 443; NATS remains the connection switch. The WebSocket begins with an HTTPS-style Upgrade then carries the NATS protocol on a persistent full-duplex encrypted connection. Use per-device mTLS and standard broker chain, validity and server-authentication-purpose validation against the provisioned NATS trust root, without DNS hostname/SAN matching. Private Server-to-broker and broker-cluster links remain native NATS/TLS. Deployment must preserve client-certificate identity through port-443 ingress; HTTP CONNECT proxy support and WebSocket idle/ping handling require qualification. |
| DEC-086 | **OWNER-APPROVED FOSS REQUIREMENT — SBOM tooling** | External SBOM and analysis tools must be FOSS. Baseline tools: Syft (Apache-2.0), Grant (Apache-2.0), govulncheck (BSD-3-Clause). Generate SPDX and CycloneDX release SBOMs; pin and verify releases; inspect transitive licenses; unknown license data requires review. Go vulnerability records are CC-BY 4.0 and require attribution. Grype (Apache-2.0) is conditional on auditing and excluding incompatible upstream feeds; the combined DB does not inherit the scanner's license. Keep tools outside Agent runtime; endpoint scanning requires separate platform/performance qualification. |
| DEC-074 | **RESOLVED — OWNER-APPROVED IMMEDIATE NATS PUSH** | Newly assigned policies, administrator requests and urgent commands are pushed to connected Agents as soon as published. The Agent does not wait for its scheduled check-in to learn of new work. | Implement bounded rollout/download/execution pacing for bulk non-urgent work, while preserving immediate notification and a defined urgent path. |
| DEC-075 | Core inventory change detection | Agent must submit its default device payload at check-in and when relevant facts change. | Finalize exact fields, event sources, debounce/coalescing and unavailable/stale semantics, keeping software and performance facts separate from core device identity. |
| DEC-076 | System event catalogue and monitoring | Policies may trigger on operating-system events as well as service start. | Select initial Windows/Linux event sources, filtering, durable event buffering, event-to-policy matching and performance/overhead budgets. |
| DEC-077 | Policy execution identity selection | Agent must support running actions as its privileged service identity or the logged-in user. | Should each policy explicitly declare the execution identity? Define behavior when no user is logged in, multiple concurrent sessions exist, sessions disconnect, elevation is required or the active user changes. |
| DEC-078 | Encrypted local SQLite implementation | Local encrypted SQLite is required for Agent state and policy tables. | Choose encryption/key management and OS protection for Linux/Windows, key rotation/recovery, integrity, crash consistency, retention, backup/restore and the realistic trust boundary against local root/SYSTEM. |
| DEC-079 | **OWNER-APPROVED POLICY SYNCHRONIZATION SEQUENCE; TRIGGER SEMANTICS OPEN** | On check-in, compare assigned policy revisions. If a policy is new/changed, download and validate it, store/activate the revision in encrypted local SQLite, then execute it immediately. If none changed, loop through policies already stored locally for evaluation. | Decide whether this loop evaluates each policy's triggers and runs only due policies or executes every active policy on each check-in. Define interaction with service-start/system-event triggers and duplicate/concurrent-run suppression. |

Current open design priorities:



---

## Agent operator lifecycle — the target path

1. The administrator deploys the Server stack and configures its HTTPS and NATS broker trust.
2. The organization installs the Agent through its existing endpoint deployment method (for example Configuration Manager/SCCM, software distribution, a manual installer or Linux automation). The package/configuration provisions the required NATS trust root and restricted bootstrap material.
3. The Agent starts as a privileged background service (Linux root / Windows SYSTEM), without prompting the endpoint user, and initiates an outbound TLS connection to its assigned NATS broker.
4. The Server validates the restricted bootstrap and establishes or recovers the device identity. A valid, authorized enrollment does not wait for a second human device-approval action.
5. The Agent receives authorized policies and management work targeted directly to its device or through optional groups, persists required local data in encrypted database file(s), evaluates policies on their configured schedules and relevant system events, enforces desired state, and reports results/state through NATS.

**Current implementation mismatch:** current code still uses legacy HTTP enrollment/polling, per-device bearer credentials and pending devices requiring Console approval. Those behaviors must be replaced; they are not the approved target. The shared-bootstrap enrollment model and no-approval rule are owner-approved. Exact credential scope/rotation/abuse controls and lost-identity recovery remain open.

**Owner-confirmed bootstrap direction:** installation supplies public NATS trust material, XML configuration and a reusable shared bootstrap credential in the Agent installer/package or install-time configuration. Its exact scope (the recommended per-Server scope is not yet approved), rotation/revocation and quotas remain open. CM deployment, manual installation and non-domain-joined installation use the same Agent-to-Server enrollment path; there is no CM-to-Euryphos API integration or per-machine secret delivery. Treat the credential as extractable. It authorizes only the restricted enrollment exchange to create a new Server-assigned Euryphos device UUID and receive the response correlated to that request; it grants no normal NATS permissions, fleet-data access, arbitrary Server API access, cross-device command authority, Agent-to-Agent communication or relay/proxy capability. Anyone with the package can simulate enrollment and create bogus device records or consume resources; strict identity and subject authorization must prevent lateral access. Once enrolled, the Agent uses its unique device certificate and per-device NATS ACLs. Duplicate hardware identifiers must not cause another device identity to be reused or taken over.

## 1. Purpose and project direction

Euryphos-Agent is the independently installed, privileged endpoint service for the Euryphos enterprise systems-management platform. It runs as root on Linux and SYSTEM on Windows, without interactive endpoint-user prompts. It collects broad OS-specific information, monitors relevant system events, initiates an authenticated persistent outbound NATS WSS/TLS connection, receives server-authored policies targeted directly to its device or through optional groups, and performs authorized management work. It continually enforces desired state through periodic and event-triggered evaluation and reports inventory, policy state and outcomes through NATS.

This repository owns endpoint code only. It must not contain the server, operator UI, SQLite server database, database migrations, or server deployment runtime.

The target product outcomes are:
- broad, timestamped OS-specific information collection; core device facts are stored separately from installed-software and performance data;
- restricted authorized enrollment without a second manual device-approval step; reliable heartbeat/presence, inventory, policy, event, command/result delivery and reconnect recovery;
- server-authored code policies targeted directly to devices or through optional groups, with periodic and system-event-triggered evaluation and continuous desired-state enforcement;
- encrypted local Agent database file(s) for persisted collected/exchanged information, policy state and pending work;
- platform-native package/update, software, configuration, service and device actions;
- safe offline operation and recovery;
- signed installers and updates with rollback;
- a native macOS client in a later roadmap phase.

The Agent is not a general network relay or unrestricted remote shell. It may report its own data and execute only work explicitly assigned/authorized for its own device identity. It cannot query arbitrary fleet/Server data, access or command another endpoint, communicate Agent-to-Agent, or proxy traffic to other systems. Actions and policy execution are Server-authorized, validated, bounded and audited; unrestricted arbitrary shell access is not permitted.

### Owner-confirmed Agent requirements — 2026-12-03

Devices become connected fleet records when authorized enrollment completes. Groups are optional collections for targeting policies, information queries/questions and tasks/actions; group membership does not determine connection state or grant permissions. The shared targeting implementation is tracked in [Euryphos issue #54](https://github.com/gitarman94/Euryphos/issues/54).

The Agent is the privileged endpoint component of a full corporate device-management system. It collects broad OS-specific facts, observes relevant system events, executes server-authored policies targeted directly to its device or through optional groups, and performs authorized management tasks. It continually enforces configured desired state. Policies evaluate periodically or in response to system events and must have minimal CPU, memory, network and user-visible impact. The Agent receives its assigned work over persistent outbound NATS WSS/TLS, never by polling the Master API or accepting inbound Server connections.

The Agent runs as Linux root or Windows SYSTEM without endpoint-user prompts. All Agent-collected or Agent-exchanged information that is persisted locally must reside in encrypted database file(s). Agent installation is external to Euryphos and provisions the necessary trust-root/bootstrap material.

Required endpoint platform scope is Windows 10+, Windows Server 2016+, and Debian-, Arch- and Fedora-family Linux distributions and derivatives. macOS is deferred. Exact OS release/architecture qualification, policy runtime/signing, local DB format/key protection and bootstrap/recovery remain open.

## 2. Non-negotiable project decisions

- **Go only.** Do not introduce Python or Rust dependencies, helper daemons, build tools, or installer runtimes.
- **Separate databases, not no Agent SQLite:** the Agent must use its own encrypted local SQLite database file(s) for persisted collected/exchanged data, policies, pending work, acknowledgements and results. It must never connect to or share the Server's SQLite database, embed the Server database or run Server-side migrations.
- **Separate repository.** Agent source, endpoint service integration and client installers belong here; server/UI/database/deployment do not.
- **Keep source and docs compact.** Avoid unnecessary files, duplicate plans, generic frameworks and unrelated refactors. Common code should stay common; platform-specific code belongs behind build constraints/native provider boundaries.
- **Performance and safety:** bounded collection, process timeouts, payload sizes, result output, retries, and memory. Avoid full inventory every heartbeat; inventory is separately scheduled.
- **No fabricated inventory:** report unsupported, unavailable, permission-denied, failed, stale, or empty/collected distinctly. Missing values are not zeroes.
- **Credentials:** treat the shared bootstrap credential as extractable package material with bootstrap-only permissions; support protected configuration and documented rotation/revocation. Protect each device's private key and issued certificate using OS-appropriate controls; preserve device identity on upgrade/repair unless explicitly reset. Never log bootstrap credentials, private keys or certificate secrets.
- **GPS:** disabled by default and locally controlled. When disabled, do not call location APIs, retain coordinates, or upload them. A remote server policy may never override local disablement. Timezone is separate.
- **Licensing:** EPUL is intended for authorized personal-use material; corporate use needs a separate written commercial license for material the rights holder controls. Any prior GPL-3.0 grants and third-party licenses remain effective until a file-level audit shows which material is eligible for other terms.

## 3. Source layout and ownership

Current command/source files:

- `cmd/euryphos-agent/main.go` — configuration, enrollment, heartbeat, polling, inventory upload, job execution, HTTP requests, service-control executor, software inventory and process lifecycle.
- `cmd/euryphos-agent/inventory_common.go` — shared inventory types/helpers.
- `cmd/euryphos-agent/inventory_linux.go` — Linux system facts and providers.
- `cmd/euryphos-agent/inventory_windows.go` — Windows CIM/PowerShell providers.
- `cmd/euryphos-agent/inventory_other.go` — unsupported-platform provider behavior.
- `cmd/euryphos-agent/*_test.go` — provider, parser, job-cycle and regression tests.
- `go.mod` — module `github.com/gitarman94/euryphos-agent`; only Go standard library packages are currently used.
- `Makefile` — local test/build targets; inspect it before changing release commands.
- `deploy/euryphos-agent.service` — initial native systemd unit for Linux endpoints; currently runs as root for system-wide inventory and the initial service executor.
- `scripts/install.sh` — Linux source/prebuilt-binary installer with install, upgrade, repair, uninstall, explicit credential-purge modes, and parameterized user-based enrollment (`--server-url`, `--enrollment-username`, `--allow-http`, `--non-interactive`). Enrollment password is requested through hidden terminal input or passed temporarily in `EURYPHOS_ENROLLMENT_PASSWORD`; it is never stored in the agent config.
- `.github/workflows/release.yml` — tag-triggered Linux amd64/arm64 and Windows amd64 packages with a SHA-256 manifest; no versioned release has been published yet.
- `README.md` — concise repository landing page.
- `docs/PROJECT_HANDOFF.md` — this detailed continuation document.

Do not maintain duplicate copies of Agent code in the Server repository. **Target communication is persistent outbound NATS WSS/TLS using versioned message contracts**, not the legacy HTTP/JSON machine API described in Section 8. Keep both repository handoffs synchronized whenever message schemas or lifecycle contracts change.

## 4. Runtime lifecycle and configuration

### Enrollment

**OWNER-APPROVED TARGET:** the installer provisions the XML Agent configuration, dedicated public NATS broker trust chain and reusable shared bootstrap credential. The same package/config works for Configuration Manager deployment, manual installation and non-domain-joined endpoints. No CM-to-Euryphos API call, per-machine token injection or domain membership is required.

**Implementation tracker:** the first cross-repository implementation slice is [Euryphos issue #53 — restricted shared-credential NATS enrollment](https://github.com/gitarman94/Euryphos/issues/53).

1. Agent starts locally as root (Linux) or SYSTEM (Windows) with no interactive user prompt.
2. Agent opens an outbound WSS/TLS connection to its configured NATS broker on TCP 443 and validates the broker chain, validity and server-authentication purpose against the dedicated NATS root CA; no DNS hostname/SAN matching is performed.
3. Agent presents the shared credential only on the restricted bootstrap path. It can submit a new enrollment request and receive only the response correlated to that request; it has no ordinary device-subject, fleet-query, cross-device command or relay/proxy permissions.
4. Server validates the credential, rate-limits/audits the attempt and allocates a new permanent Euryphos device UUID. The Agent cannot choose an existing UUID or identity.
5. Agent generates its private key locally and submits a CSR bound to the Server-assigned UUID. Server validates and signs the CSR; the response contains the device certificate chain and separate CA-assigned certificate serial.
6. Agent validates certificate identity, purpose, chain, dates and private-key match, then stores its device key/certificate in protected platform storage.
7. Agent establishes its normal NATS WSS/TLS session using its individual certificate. Broker permissions and Server authorization restrict it to its own inventory/result subjects and work explicitly assigned to its device identity. Successful authorized enrollment does not wait for a human Approve action.

**Accepted residual risk:** anyone who obtains the package/config can extract the shared credential and simulate a new enrollment, potentially creating bogus device records or consuming Server resources. This is not permission to impersonate another device, read fleet data, command other endpoints, communicate Agent-to-Agent or proxy to other systems. Exact credential scope, rotation/overlap, revocation, quota and abuse thresholds remain open (DEC-071/084).

**CURRENT LEGACY IMPLEMENTATION:** current code still uses account-password HTTPS enrollment, per-device bearer credentials and pending records requiring Console approval. That flow is not the approved target and must be retired as restricted NATS bootstrap is implemented. Preserve useful local key/CSR and certificate-verification groundwork, but do not expand the direct Agent HTTPS API or make it the final identity transport.

### Configuration and defaults

Configuration is represented by the Go `Config` struct in `main.go`. Current defaults:
- heartbeat/job poll interval: **30 seconds** (values below 5 seconds reset to default);
- full inventory interval: **900 seconds / 15 minutes** (values below 60 seconds reset to default);
- HTTP client timeout: **20 seconds**;
- ordinary HTTP request timeout: **20 seconds**;
- job execution deadline: **four hours by default**, configurable with `job_timeout_seconds` from 60 seconds through 24 hours; unset or out-of-range values use the four-hour default;
- service-control command timeout: **35 seconds**, bounded by the overall job deadline.

The job deadline is not the receive lease. During an accepted running job, the agent sends a device heartbeat and same-claim `started` heartbeat about every 30 seconds. If the bounded execution deadline expires before a confirmed result, the agent saves an `agent_interrupted_outcome_unknown` failure result and retries reporting it on the next cycle rather than automatically repeating the action.

Default config locations:
- Linux: `/etc/euryphos/agent.json`;
- Windows: `%ProgramData%\Euryphos\agent.json`;
- macOS currently falls through to the non-Windows path; this is not a native macOS service/config implementation and must be replaced in a future macOS phase.

The agent creates the config directory with mode 0700 and writes the file with mode 0600 on Unix. The initial Linux systemd installer owns `/etc/euryphos` and `agent.json` as root and mode 0600. The Linux service currently runs as root, consistent with the owner-approved root/SYSTEM service requirement. Windows requires an explicit SYSTEM service and restrictive ACL/key-protection design; do not assume Unix permissions translate to Windows ACLs.

Configuration contains server URL, device ID, device bearer token, heartbeat/poll interval, inventory interval, bounded job timeout, pending job journal, and privacy settings. It does not contain the enrolling account username/password. Treat config as a secret because it contains the device credential.

### Main cycle

The current lifecycle is:
1. Send a lightweight heartbeat with cached host/OS metadata.
2. Poll `GET /api/v1/devices/{id}/jobs/next`.
3. When `inventory.refresh` is returned, upload all five inventory categories before reporting success.
4. Otherwise, upload scheduled full inventory when the configured inventory interval elapsed.
5. Execute the received typed job and report its result.

The current network client uses ordinary outbound HTTP requests and validates normal HTTPS certificates by default (it does not disable verification). One-shot enrollment and Agent startup use an independent random offset that establishes the phase for subsequent routine cycles without changing their configured interval; failed runtime cycles use bounded exponential retry with equal jitter. Enrollment remains a one-shot installer operation and fails fast if the server is unreachable; it does not retain a password for unattended retries. Custom CA/proxy configuration, persistent NATS push, protocol version negotiation, device certificate identity and request replay protection remain incomplete. The pending-job journal is stored in encrypted SQLite; the JSON config contains operating settings only.

## 5. Current implemented inventory

The agent currently uploads the categories below in this order:
1. `system`
2. `network`
3. `storage`
4. `services`
5. `software`

Each category uses a versioned payload/envelope with collection status; the upload envelope contains observation time. The server stores latest category payloads and change history, and materializes some frequently queried facts into normalized tables. The server handoff explains its schema and persistence behavior.

### System and identity facts

Initial Linux provider coverage includes:
- hostname/FQDN and OS identity from `/etc/os-release` and platform facts;
- DMI manufacturer/model/system serial/SMBIOS UUID/chassis and BIOS version/date when exposed;
- CPU model/vendor/architecture/core/thread counts where kernel metadata exists;
- total/available memory from procfs;
- uptime and derived last boot;
- root filesystem capacity/free/available/used;
- batteries and health/cycle data where sysfs exposes the required values;
- timezone and directory/realm context from SSSD/realmd where configured;
- OS distribution/kernel and architecture.

Windows provider uses native CIM/PowerShell to collect initial computer identity, manufacturer/model/serial/BIOS, CPU/memory, OS name/version/build/install date, domain/OU context where permitted, and root volume facts. Windows results are best-effort and not a certified support claim.

### Network

The initial Linux collector reports interface name/type/state, local addresses and MAC, DNS nameservers, default IPv4 gateway and systemd-networkd DHCP lease facts where available. DHCP expiry derived from a systemd-networkd lease file is explicitly an estimate based on file timestamp and must remain marked estimated.

The initial Windows collector uses native PowerShell/CIM for interfaces, addresses, DNS, DHCP enabled/server/lease expiry, gateway, and directory context where available.

Not complete: comprehensive NetworkManager/dhclient/other DHCP providers; Wi-Fi SSID/radio details; multi-gateway/search-domain edge cases across all distributions; bytes/throughput/latency time series; robust network transitions/reconnect diagnostics. Connecting IP is server-derived from the remote socket/trusted proxy; never trust an agent-submitted value as authoritative.

### Storage

Linux initial provider:
- reads physical devices from `/sys/block`;
- reads mounts from `/proc/self/mounts` and filesystem capacity from `statfs`;
- resolves partition-to-parent disk when sysfs allows it;
- skips pseudo block devices/filesystems;
- captures disk model/vendor/serial/bus/capacity/block characteristics where exposed;
- captures mounted volume device/filesystem/mount/capacity/free/available/used/read-only facts.

Unknown optional sysfs values remain unknown; absence of rotational metadata must not be interpreted as SSD.

Windows initial provider uses `Get-Disk` and `Get-Volume` through PowerShell to collect disks, manufacturer/model/serial/bus/capacity/removable/health and volume information with parent relationships where available.

Not complete: SMART/NVMe health metrics, RAID/controller metadata, device-mapper/LVM/Storage Spaces relationships, encryption state, detailed failure/predictive health, and validated edge cases for each OS family.

### Services

Linux uses `systemctl list-unit-files --type=service` and `systemctl list-units --type=service --all` with an eight-second provider timeout and a cap of 10,000 services. It parses loaded/running/stopped state and unit-file enablement, including stopped/disabled units.

Windows uses `Get-CimInstance Win32_Service` for service name/display name, state, start mode, account, executable path, PID and description.

Unsupported/unavailable providers must report their status rather than pretending an empty service set was successfully collected. The server limits accepted services to 20,000 and normalizes each by a stable service key.

### Installed software

Linux providers currently try DPKG, RPM, then pacman package inventory. The implementation is initial:
- DPKG uses `dpkg-query`;
- RPM uses `rpm -qa`;
- pacman uses `pacman -Q`.

Windows uses the machine uninstall registry through PowerShell and captures display name/version/publisher. This does not yet cover every per-user application registration, MSIX/AppX, portable software, language packages, manually installed bundles or complete installer metadata.

Not complete: distribution-aware update discovery, package source/repository provenance, install scope, package architecture, application product codes, lifecycle/EOL/security classifications, and software deployment catalog.

### Performance telemetry — not implemented

The current agent does **not** collect or upload performance time series. Its system inventory reports relatively static identity/capacity facts, such as CPU model/core counts, memory capacity (available-memory detail depends on provider), uptime where supplied, and filesystem capacity/free space. These values are not CPU utilization, memory-pressure history, disk I/O rates, network throughput, or process resource usage.

The current upload loop sends only the five categories listed above. There is no performance/metrics category, sampling loop, counter-delta engine, metrics batch endpoint contract, or retained sample queue. The 30-second heartbeat is a liveness/job-poll mechanism; it is not a performance sampler. The 15-minute inventory interval is not a suitable substitute for monitoring.

When implementing telemetry:
- Keep performance samples separate from inventory snapshots and heartbeat payloads.
- Start with bounded CPU utilization, memory/swap use, load or pressure indicators where supported, per-disk I/O counters, and per-interface byte/packet/error counters.
- Calculate rates from monotonic elapsed time and counter deltas; label first samples, counter resets, interface/device changes, suspend/resume, permission failures, and unsupported providers accurately.
- Batch authenticated samples with timestamps and collection status. Bound sample count, request size, sampling frequency, retries, and local buffering.
- Coordinate the schema with the server handoff before changing the API. Avoid collecting process command lines or other high-sensitivity details by default; process-level monitoring needs explicit privacy controls and a documented opt-in.

The server Performance UI must not be considered implemented until samples are collected on real endpoints, persisted server-side, queried by time range, and rendered with truthful freshness/error states.

## 6. Current job executors

### Implemented: inventory refresh

`inventory.refresh` triggers a full upload of the five categories. The agent reports success only after the inventory upload completes. If upload fails, it returns an error and does not report a successful refresh.

### Initial typed service control

`service.control` is now implemented as an initial constrained action:
- `service_name` length must be 1–256 characters;
- first character must be alphanumeric;
- remaining characters are limited to alphanumeric and `._@:-`;
- exact reserved command name `systemctl` is rejected case-insensitively;
- operations are restricted to `start`, `stop`, `restart`, `enable`, `disable`;
- Linux uses `exec.CommandContext` to invoke `systemctl` with separate arguments, never a shell command string;
- Windows uses constrained PowerShell service cmdlets with the service name quoted/escaped as a variable, not inserted as command syntax;
- execution timeout is 35 seconds;
- failure output is trimmed and capped at 512 characters before it is returned;
- typed result is sent to the server with `service_control_failed` on rejection or execution failure.

This initial executor needs further security/runtime review. Real privilege behavior, services that require additional permissions, Windows PowerShell versions, start/stop dependencies, recovery policies, and actual Linux/Windows machine tests remain outstanding. The server console uses confirmation for disruptive Stop/Disable operations; agent-side validation does not replace administrator authorization/audit on the server.

### Not implemented

- `patch.scan` — no Linux or Windows patch/update discovery executor.
- `patch.install` — no update installation executor.
- `software.install`, `software.uninstall` — not supported by product scope; the Server action allow-list rejects them and the Agent returns `unsupported_action` if it receives one.
- `configuration.apply` — no desired-state enforcement executor.
- `device.reboot`, `device.shutdown` — no executor.
- `agent.update` — no signed self-update, artifact verification, staged replacement or rollback.

The Server allow-list now rejects general software install/remove actions. Patch scan/install remain distinct, approved OS patch-management actions, but their Agent executors are still unimplemented and return `executor_not_implemented`. An action being accepted by the Server is never evidence that this Agent can execute it.

## 7. Job delivery and reliability contract

The agent currently polls roughly every 30 seconds. The server atomically claims one queued target as `received` and returns a unique `claim_id` plus an incrementing per-target `attempt`. The agent carries that claim ID into the job result request. The 10-minute receive lease requeues an expired unacknowledged target, clears the old claim ID, and audit logs recovery; a later delivery receives a new claim ID and incremented attempt. A queued target can still be delivered when another target in the fleet job is already running.

The server rejects result requests from a prior claim with HTTP 409. A duplicate terminal result with the same claim ID and same outcome is acknowledged as `already_recorded`; conflicting terminal outcomes are rejected. This prevents stale result overwrites and duplicate terminal audit entries, but it does **not** make the action itself exactly-once.

### Local in-flight job journal

The agent persists its current job in the existing protected agent configuration JSON; it does not create a separate database or journal file. The `pending_job` object records job ID, claim ID, action, delivery attempt, phase, and (once available) final status/result/error. The execution phases are:

1. `received`: saved immediately after a job is claimed and before any action begins.
2. `starting`: saved before the agent sends the `started` acknowledgement to the server.
3. `executing`: saved after the server accepts the start acknowledgement and before inventory collection or a typed action is invoked.
4. `reporting`: saved with the final outcome before the result request is sent.
5. Cleared only after the server acknowledges the result.

The agent acknowledges `started` with the same claim ID before it performs work. If the response is lost, the agent can safely resend the acknowledgement; the server treats a repeated `started` request for the same active claim as `already_recorded` without duplicating the audit entry. A persisted `starting` job on restart first retries that acknowledgement, then reports an uncertain failure rather than executing the action. A persisted `received` or `executing` job is also treated conservatively as an unknown outcome: the agent reports `agent_interrupted_outcome_unknown` and does not execute it again. A persisted `reporting` job resends the same claim ID and same result; a failed response leaves it in place for the next cycle. The local config is written through a same-directory temporary file, synced, and renamed into place; Unix mode is 0600. This avoids silently replaying an operation that may already have taken effect.

The current journal intentionally does not persist the entire action payload or attempt to infer whether a partly executed operation actually took effect. It favors a visible failed/unknown outcome over an automatic retry. It does not protect against loss or deletion of the config file itself, nor does it provide Windows ACL hardening.

A stale-claim HTTP 409 never clears the journal by itself. After a 409 on start acknowledgement or result reporting, the agent calls the device-authenticated `GET /api/v1/devices/{id}/jobs/{job}/claims/{claim}` endpoint. It retires only the exact persisted claim when the server returns `journal_action=retire`, which is tied to an explicit administrator resolution of that claim (`mark_indeterminate` or `retry`). Without that decision, it preserves the journal. The server can also return `retire_if_not_started` when a received claim was reclaimed by the 10-minute receive lease; the agent honors that response only when its local phase is `received` or `starting`, never for `executing` or `reporting`. Retiring a journal does not replay the old action.

The server's persistent administrator queue is keyed by `(job_id, device_id, claim_id)`. Acknowledging an alert records review but does not change target execution state. Marking indeterminate does not terminate the endpoint process or prove whether the action took effect; when the agent later encounters the resulting 409, it may retire that exact local journal under the server's resolution response, but never repeats the action. Manual retry is only permitted by the server for `inventory.refresh` and service desired-state operations `start`, `stop`, `enable`, or `disable`, and requires the administrator to confirm that the old execution has stopped. Restart, patch installation, configuration, reboot/shutdown, update, and unclassified actions are not retryable. General software install/remove is outside product scope.

Still not implemented:
- a push or interrupt channel to deliver administrator decisions immediately to a connected/running action; decisions are discovered when the agent reports a conflict and queries its claim resolution, so they do not terminate an action in progress;
- job expiry/deadlines beyond the agent's bounded execution timeout, cancellation and pause;
- bounded automatic retry/backoff/jitter and dead-letter/manual review; the server's current retry path is manual and narrowly allowlisted;
- per-action idempotency keys and policy for repeating non-idempotent service/patch/software actions;
- robust server-restart/network-partition reconciliation and a safe operator procedure for stale local journals;
- persistent push/low-latency dispatch for connected endpoints.

The intended semantics remain at-least-once delivery with explicit idempotency/deduplication. Do not claim exactly-once execution. Do not automatically repeat non-idempotent work unless the action's retry safety is proven. The server handoff owns the main job schema/recovery work; update both repositories' docs if the protocol evolves.

## 7A. Current claim-resolution change set — CI verified

The current agent main branch includes these commits:

- `f8122ac58801f8e286ac7e30c2a1989e4d2aa5b3` — typed HTTP status errors and server-authorized journal retirement after a stale-claim conflict.
- `f786a4faad149f0a6f3ae4d04f1f20fb0f8d6898` — retire a received claim only after the server confirms a receive-lease reclaim; preserve executing/reporting uncertainty.
- `602a41f5c76c7bac95dc2c06aaea22b59249a2bc`, `cebed6eb687530ada40c4c5385bd02e20bafcacc` — tests for explicit retirement authorization, retaining unresolved journals, handling HTTP 409, and restricting pre-execution retirement by local phase.

The matching server endpoint and regression tests are on server commits `bffde59e20b7264b6ab13b7a44e40a6f4e0ab114` and `2754ab7ba856a7b2e15823090fd5776e088b71d2`. **CI verification:** [GitHub Actions run 45638390318](https://github.com/gitarman94/Euryphos-Agent/actions/runs/45638390318) completed successfully on 2026-11-25 against current main commit `4963c7a96cb79e986de2acf20f5edce641a0db41`. It passed `go test ./...`, `go vet ./...`, Linux build, Windows amd64 cross-build, and macOS arm64 cross-build. This verifies the current agent source at CI level; it does not replace runtime testing on installed endpoints.

## 8. Current HTTP API contract

All bodies are JSON. Enrollment uses an individual account's username/password in the request body. Device requests use `Authorization: Bearer <device-token>`. The current contract is early and not yet versioned/stable.

### Agent-to-server

- `POST /api/v1/enrollment` — account credentials plus hostname, OS family and OS version; accepts active `admin`/`enroller` users and receives `device_id`, unique `device_token`, and pending approval state.
- `POST /api/v1/devices/{id}/heartbeat` — device bearer; sends lightweight host/OS metadata. Server presence timestamps are server-derived.
- `POST /api/v1/devices/{id}/inventory` — device bearer; sends `category`, JSON `payload`, and `observed_at`; server records its own receipt time.
- `GET /api/v1/devices/{id}/jobs/next` — device bearer; atomically claims at most one queued job target or returns `{"job":null}`. A delivered job contains `claim_id` and incrementing `attempt`.
- `POST /api/v1/devices/{id}/jobs/{job}/result` — device bearer; sends required `claim_id`, status `started`, `succeeded`, `failed`, or `cancelled`, result JSON and optional error code.
- `GET /api/v1/devices/{id}/jobs/{job}/claims/{claim}` — device bearer; returns whether the exact old claim may be retired from the local journal after an explicit administrator resolution, or whether an unstarted receive-lease claim was superseded. It never authorizes action replay.

### Administrator-to-server

- `POST /api/v1/devices/{id}/approve`, `POST /api/v1/devices/{id}/revoke`.
- `GET /api/v1/devices`, `GET /api/v1/devices/{id}`, `GET /api/v1/devices/{id}/inventory/history`.
- `GET /api/v1/jobs`, `POST /api/v1/jobs`, `GET /api/v1/jobs/{id}`.
- `GET /api/v1/job-alerts`, `POST /api/v1/job-alerts/{id}/acknowledge`, and `POST /api/v1/job-alerts/{id}/resolve` are administrator-only server routes. The queue is generated by server API/console polling; it is not an agent endpoint or message channel.
- `GET /api/v1/groups`, `POST /api/v1/groups`, `PUT /api/v1/groups/{id}`, `DELETE /api/v1/groups/{id}`, membership routes.
- `GET /api/v1/audit`.
- Browser authentication/session routes are server-only.

For the exact current response shapes, inspect the server handlers in `cmd/euryphos-server/main.go`. Do not change one side alone. Add shared contract tests or a versioned OpenAPI/JSON Schema contract before stable release.

### Current protocol limitations

No stable protocol-version negotiation, common structured error schema, signed payload, request replay protection, device certificate lifecycle, robust retry/idempotency semantics, or custom CA/proxy contract exists yet. The server and agent have not passed a complete integration test using installed/built binaries.

## 9. Security and privacy requirements

- Current legacy HTTPS requests validate the server URL and certificate normally; never disable TLS verification to “fix” certificate errors. The target Agent message transport connects to the assigned NATS broker using WSS/TLS on TCP 443 and the dedicated NATS trust root, with chain, validity and server-authentication-purpose validation against the provisioned NATS trust root, without DNS hostname/SAN matching.
- Support enterprise custom CAs and proxies before production release.
- Protect device bearer token with OS-appropriate file/secret permissions. Windows requires explicit restrictive ACL and ideally DPAPI-backed secret storage; macOS future work requires Keychain.
- Never log tokens, private keys, or secret enrollment values.
- Run with the owner-required Linux root / Windows SYSTEM service identity. Harden the privileged service, installer, local database keys, IPC and update path without silently removing the full endpoint access the product requires.
- Separate inventory collection from privileged actions where practical.
- Bound child-process execution, output, payload size and collection time. Never interpolate untrusted values into a shell.
- Verify signed update/package artifacts and checksums before install. Self-update must support atomic replacement and rollback.
- Treat host serial/SMBIOS IDs, MAC/IP, Wi-Fi, users/sessions, process/command-line data, certificates and GPS as sensitive data with server-side access/export audit and retention controls.
- GPS stays locally disabled by default, not remotely overridable, and no location APIs are called while disabled. Timezone is separate.
- Device certificate identity is future work. Current bearer tokens are not certificates; do not label them as such.

## 10. Platform target matrix

All entries are roadmap targets, not certified support. A Go cross-build alone is not platform qualification.

| Family | Candidate platforms | Native provider direction | Current state |
|---|---|---|---|
| Arch | Arch Linux and Arch-family derivatives, including CachyOS | pacman and derivative-aware behavior | Initial pacman inventory; initial generic source-build installer path, not runtime-tested |
| Debian | Debian family, including Debian, Ubuntu, Mint and derivatives | dpkg/apt with derivative-specific detection | Initial DPKG inventory; initial generic source-build installer path, not runtime-tested |
| Ubuntu | Current and previous supported LTS | dpkg/apt | Initial DPKG inventory; initial generic source-build installer path, not runtime-tested |
| Mint | Ubuntu-based Mint and LMDE (separate validation) | dpkg/apt; identify LMDE as Debian family | Initial DPKG inventory; initial generic source-build installer path, not runtime-tested |
| Fedora | Fedora family, including Fedora and derivatives such as Nobara and Bazzite (Atomic/image behavior is a separate qualification gate) | RPM + dnf/dnf5 or native image-aware mechanisms | Initial RPM inventory; initial generic source-build installer path, not runtime-tested |
| Fedora derivative | Nobara | RPM + dnf/dnf5, derivative-specific behavior | Initial RPM inventory; initial generic source-build installer path, not runtime-tested |
| Atomic | Bazzite, later Silverblue/Kinoite | rpm-ostree/image model, reboot and rollback | Generic installer can use a local prebuilt binary when Go/jq requirements are met; no image-specific integration or runtime test |
| Windows | Windows 10 and later; Windows Server 2016 and later | CIM/WMI, registry, Windows Update, native service, signed installer | Initial inventory and service executor; no complete Windows service installer/updater |
| macOS later | Intel and Apple Silicon | launchd, Keychain, Apple inventory/update APIs, signed/notarized PKG | Cross-compilation was previously tested; no native provider or support |

### Certification gates for each OS/release/architecture

Prove install, silent install, re-install, service lifecycle (root/SYSTEM as required), boot/reboot persistence, upgrade, repair, uninstall, rollback, permissions, restricted authorized enrollment without a second manual device approval, NATS trust/identity, inventory, policy delivery/evaluation/enforcement, job/result reporting, disconnect/reconnect, update behavior, failure/recovery, signatures, resource usage and clean VM acceptance. Do not infer derivative support from a shared package manager.

## 11. Installers and releases

### Linux — initial implementation exists; runtime qualification remains open

The repository now has `deploy/euryphos-agent.service` and `scripts/install.sh`. The installer supports a source checkout (builds locally with Go 1.23+), a packaged Linux binary at `bin/euryphos-agent` (also configurable through `EURYPHOS_AGENT_BINARY`), or direct execution from a raw GitHub URL. In the direct path it downloads and extracts a temporary source archive with curl/tar; Git is not required. It requires systemd, curl, tar, and jq.

- Debian/Ubuntu/Mint/LMDE use apt to install Go/jq as needed.
- Arch/CachyOS-family use pacman to install Go/jq as needed. The installer does not force a partial system upgrade; update the rolling system normally before installing.
- Fedora/Nobara-family use dnf to install Go/jq as needed.
- Bazzite/Atomic hosts are not modified through rpm-ostree package layering. Provide Go/jq for source builds or jq for prebuilt packages; the generic service integration still needs explicit Bazzite validation.
- Direct Debian/Ubuntu/Mint install command (run as root; no `sudo` or Git required): `apt-get update && apt-get install -y ca-certificates curl && curl -fsSL https://raw.githubusercontent.com/gitarman94/Euryphos-Agent/main/scripts/install.sh | bash -s -- install`. The bootstrap downloads the public `main` source archive and re-enters the full installer. Other supported Linux families must install curl/CA certificates with their package manager first.
- CURRENT LEGACY INSTALLER: first install prompts for the HTTPS API URL, enrollment username and hidden password; old HTTP test exceptions remain in source but are not an approved deployment mode. This installer workflow is transitional and will be replaced by broker endpoint configuration, dedicated NATS trust and restricted bootstrap credential. The password is used for one request and never written to disk.
- The Linux service runs as root in accordance with the owner-approved privileged Agent requirement. Windows SYSTEM service implementation and security hardening remain incomplete.
- **CURRENT LEGACY IMPLEMENTATION — OWNER MISMATCH:** a pending device is created and still requires manual Server approval. Remove this gate under DEC-016.
- `upgrade` preserves the config/device credential and the prior service active/enabled state. It installs into a new version directory and restores the old symlink if the new service cannot start. `repair` ensures the service is enabled/running. `uninstall` keeps the config; `uninstall --purge` deletes it after an exact typed confirmation.

### FOSS SBOM and supply-chain release gates

Use Syft (Apache-2.0) to generate SPDX JSON and CycloneDX JSON SBOMs for Agent source/build and final release archives. Use Grant (Apache-2.0) for component-license policy and govulncheck (BSD-3-Clause) for Go vulnerability reachability. Go vulnerability database records are CC-BY 4.0 and require attribution. Grype (Apache-2.0) may be added only with a documented, commercially compatible provider set; exclude any feed with non-commercial/no-derivatives/commercial-scanner restrictions unless separately licensed. Pin tools and verify exact release checksums/signatures; retain machine-readable reports with tagged artifacts. Review all transitive licenses and block release for unknown/ambiguous terms pending review. Do not add scanners as Agent runtime dependencies or send private source/customer inventory to a mandatory vendor-hosted service.

Endpoint-side scanning is a separate gate. Syft's artifact SBOM must not be assumed to provide complete Windows installed-application inventory. Qualify package/program coverage, CPU/memory/I/O overhead, payload size, caching, retries and offline behavior before invoking a scanner fleet-wide.

### Releases

A tag-triggered `.github/workflows/release.yml` now validates and packages Linux amd64/arm64 and Windows amd64 archives, and publishes SHA-256 checksums. The repository is public; no versioned tag/release has been published yet. The release workflow now generates GitHub artifact provenance attestations for the archives and checksum file, but has not yet been exercised by a real tag. The installer does not yet verify those attestations, and no signed/versioned release has been published.

### Still required

- Run the installer on disposable Debian 13/Ubuntu, Arch/CachyOS, and Fedora/Nobara VMs and verify service startup, enrollment, permissions, data collection, upgrade, rollback, repair, uninstall, and reboot.
- Complete root/SYSTEM service hardening, protected local data/key handling, Windows service lifecycle and platform-specific recovery without weakening the required endpoint-management access.
- Add image-aware Bazzite behavior and validate it on an Atomic host.
- Signed/reproducible artifacts, provenance/SBOM, version compatibility policy, and release rollback.
- Windows MSI/service installer, ACL/DPAPI credential protection, repair/upgrade/uninstall/rollback and runtime tests.

### Windows

- Decide MSI or signed bootstrapper + MSI.
- Authenticode-sign binaries and installer; verify before install/upgrade.
- Native Windows service lifecycle, recovery actions, account scope and ACLs.
- DPAPI or similarly protected credential storage.
- Repair, upgrade, interrupted upgrade recovery, uninstall and rollback; test UAC, GPO, proxy/CA, EDR/AV and reboot-required operations.

### macOS — later phase

- Intel and Apple Silicon native provider.
- LaunchDaemon, Keychain, signed/notarized PKG, MDM install/update/remove, Apple-native inventory and update.
- Apply TCC/privacy/Gatekeeper/SIP/FileVault constraints. Do not claim current support.

### Release policy

- Publish immutable versioned artifacts, signatures and checksums.
- Do not pipe unverified remote shell content to a privileged shell.
- Maintain release notes, provenance/SBOM, supported matrix and rollback guidance.
- Do not provide production install commands until artifacts and clean-machine tests exist.

## 12. Licensing and source provenance

Repository intent: free individual personal use and separate written corporate license for source the rights holder has authority to license. This is a custom source-available license, not OSI-approved open source.

The historical `CommandPilot-Agent` project previously advertised GPL-3.0. A prior GPL grant is not revoked by adding EPUL. Files copied/derived from or previously distributed under GPL-3.0 may remain usable under that earlier license, including commercial use subject to GPL conditions. Third-party dependencies/assets retain their own terms.

Before stating that all agent code requires EPUL/commercial licensing:
1. obtain complete historical repository, branches, tags, releases, and distributed artifacts;
2. compare file-level source and commit history;
3. preserve copyright and third-party notices;
4. identify original authors/contributors and confirm licensing authority;
5. identify files still covered by GPL-3.0 or other grants;
6. audit Go module/dependency licenses;
7. obtain qualified legal review of EPUL and the proposed commercial model.

Do not try to override uncertain source provenance with documentation wording.

## 13. Validation state — do not overstate it

### Previous passing baseline

GitHub Actions run **45610280091** on commit `efe2b69ac50fa2d03071eefa4bdc34b3bc0941a8` passed:
- `go test ./...`
- `go vet ./...`
- Linux build
- Windows amd64 cross-build
- macOS arm64 cross-build

That run included system/network/storage/service/software inventory work but **predates service-control implementation**. It is not evidence that the current HEAD passes.

### Latest verified agent CI

The latest source/installer validation for the current P5.1.3b merge passed on GitHub Actions [post-merge run #46885041518](https://github.com/gitarman94/Euryphos-Agent/actions/runs/46885041518) for commit `5f66946de4eedbe9a1ee8bee42a5f8208946795d`. The Agent PR checks #46884539366 (push) and #46884798020 (pull request) also passed. The validation job passed:

- `bash -n scripts/install.sh`
- `go test ./...`
- `go vet ./...`
- Linux agent build
- Windows amd64 cross-build
- macOS arm64 cross-build

This verifies compilation/tests and Bash syntax for the initial Linux installer, not a real installation or endpoint/server exchange. The following README-only commit `8b43fbea090584ae4605f449da1d00509a441f5d` is undergoing its own validation at [run 45667753608](https://github.com/gitarman94/Euryphos-Agent/actions/runs/45667753608); do not claim that run passed until it completes.

Earlier agent CI [run 45638390318](https://github.com/gitarman94/Euryphos-Agent/actions/runs/45638390318) passed the claim-resolution handshake and regression tests for HTTP 409 handling, explicit journal-retirement authorization, preserving unresolved journals, and restricting receive-lease retirement to pre-execution phases. It also included the prior journal lifecycle, start acknowledgement, heartbeat, and bounded timeout behavior.

The tag-triggered release workflow is present but has not been exercised by publishing a version tag. No signed/versioned release has been published.

**Interpretation:** current tests, vet, Linux build, Windows cross-build, and macOS cross-build pass. These do not prove real Windows/macOS runtime compatibility, safe service execution on production hosts, installer behavior, or end-to-end server/agent operation.

### What has not been demonstrated

- No full real server + agent executable end-to-end test.
- No real Linux or Windows service start/stop/enable/disable operation.
- No real endpoint has yet been installed/enrolled using the current username/password Linux installer; installer behavior, systemd lifecycle, rollback and device-credential preservation are not runtime-tested.
- No Windows installer/service integration, signed release, self-update, custom CA or proxy test.
- No actual macOS provider/runtime support. Cross-build does not certify it.
- No fleet-scale load or performance evidence.
- Linux patch scan/install is implemented for apt-get, dnf and pacman. Windows/macOS patch execution remains unimplemented and Atomic/image-based Linux variants are not yet qualified.

Always distinguish source existence, unit tests, CI pass, cross-build, named-OS runtime test, end-to-end test, and production release qualification.

## 14. Prioritized remaining work

Work in this order unless fresh CI evidence reveals another blocker. The current job/HTTP implementation is transitional. Rework it against the approved NATS/JetStream and instruction model before adding more executors.

### P0 — Rework existing Agent code against current requirements (highest priority)

- Audit every Agent source file, platform provider, installer, service definition, test and release workflow against the current Server Owner Decision Register and Agent handoff.
- Replace direct HTTP enrollment/heartbeat/inventory/job polling/result reporting with the approved persistent outbound native NATS WSS/TLS connection. The Agent must not poll or accept inbound Server connections.
- Replace the current username/password enrollment and pending-approval path with the restricted shared-bootstrap enrollment, Server-assigned permanent device UUID and unique revocable device certificate. A valid authorized bootstrap must not require a second manual device approval.
- Implement the approved Core NATS/JetStream split: transient presence/events on Core NATS; durable Questions, Actions, Tasks, policy delivery notices, acknowledgements and results on JetStream; chunked package content through JetStream Object Store.
- **COMPLETE (bounded):** Move the single PendingJob journal out of JSON configuration into encrypted local SQLite. The journal uses AES-256-GCM with logical-key AAD; Unix keys are owner-only files and Windows keys are DPAPI-protected. Legacy PendingJob data is migrated, conflicts/missing keys fail closed, and restart recovery is tested.
- **REMAINING:** Extend the journal to per-instruction execution/result records, delivery deadlines and cancellation tombstones/reconciliation state; the current SQLite increment only covers PendingJob.
- Implement delivery TTL validation: reject work expired before Agent receipt/acceptance; do not invalidate an instruction received/accepted before its deadline merely because it is still locally queued when delivery TTL expires; preserve and return its result.
- Implement fleet-wide force cancellation by instruction ID. Connected Agents stop matching running work where possible; offline Agents may continue until reconnect. On reconnect, reconcile outstanding cancellations before accepting or starting ordinary queued work.
- Prevent canceled pending work from starting; preserve/report work that completed while disconnected without rerunning it. Implement process-tree management and per-OS cancellation outcomes.
- Keep the execution timeout separate from delivery TTL. Add explicit timeout semantics only where approved.
- Preserve and adapt inventory, device identity, certificate validation and platform-specific providers where they meet requirements. Do not add general software installation/distribution; Euryphos is not a general software distribution platform.

**Exit criteria:** Agent transport and local state model match the approved architecture; TTL/cancel behavior is covered by unit and integration tests; no legacy HTTP polling or manual-approval behavior remains in the normal runtime path; Linux and Windows runtime qualification is planned against the updated Server.

### P0.1 — CI verification completed

The current server main head has passing CI for tests, vet, build, and installer syntax; see the server project handoff for exact run evidence. Agent source/installer revision `60b7364705e8a68fe376a11536d0a023c6f5f334` passed [run 45667491352](https://github.com/gitarman94/Euryphos-Agent/actions/runs/45667491352), including Go tests, vet, Linux build, Windows/macOS cross-builds, and Linux installer Bash syntax. The README-only head's CI run is still pending. This closes CI-only verification for the installer source; it does not certify an endpoint install or live server/agent deployment.

### P1 — Prove the approved Agent/Server vertical slice on Linux and Windows

After P0, in disposable Linux and Windows VMs, prove:
1. install with provisioned broker trust, XML configuration and restricted shared bootstrap credential; enroll without a second manual approval;
2. obtain a permanent Server-assigned device UUID and unique X.509 identity, then establish the outbound NATS WSS/TLS connection with device-scoped authorization;
3. synchronize heartbeat/presence and upload inventory; verify normalized records and timestamps in the Server;
4. deliver a durable Question, Action and Task to the intended target, receive acknowledgements and return structured results;
5. verify delivery TTL expiration before Agent receipt rejects the instruction and expired pending work is not delivered later;
6. verify an instruction received before delivery-TTL expiry remains eligible even if not yet started, then completes and returns its output; verify retries do not extend the original deadline;
7. force-cancel an active instruction on connected Agents and verify process/child-process termination outcomes;
8. disconnect an Agent during execution, issue force cancel, reconnect it, and verify cancellation reconciliation occurs before ordinary queued work; report already-completed work without rerunning it;
9. restart Agent and Server during each durable execution/cancellation state and verify no unsafe duplicate execution;
10. revoke the endpoint identity and prove the old certificate/identity is rejected; test duplicate-device handling and identity continuity.

Add shared protocol/schema validation. Use controlled disposable services and safe targets. Record OS edition/version, commits, logs and audit evidence; cross-builds do not replace runtime tests.

### P2 — Finish instruction reliability/security

- Per-target delivery attempts, unique instruction/execution IDs, explicit acceptance/start/completion acknowledgements and durable Agent journal state.
- At-least-once JetStream delivery with deduplication, idempotency and no unsafe duplicate execution.
- bounded retry/backoff/jitter, durable cancellation tombstones and cancellation acknowledgment/reconciliation;
- delivery TTL, separate result TTL and separate per-action execution-time limits;
- process-tree cancellation behavior and failure reporting on each supported OS;
- stale execution/manual-review behavior for genuinely indeterminate outcomes;
- recovery for endpoint and server restart/network partition;
- no duplicate unsafe action execution;
- structured error contract and protocol version negotiation.
- certificate-backed device identity, token rotation, request replay resistance, signed commands/packages, custom CA/proxy support.
- privilege-separated helper or narrow privileged execution model.
- server RBAC/MFA/SSO and audited high-impact approvals (server-owned, but agent behavior must honor the protocol).

### P3 — Patch discovery (read-only first)

Implement only read-only update discovery and persist truthful per-device results before enabling installation.

- Debian/Ubuntu/Mint/LMDE: apt/dpkg metadata and package applicability.
- Arch/CachyOS: pacman metadata with rolling-release, mirror, keyring, package conflict and partial-upgrade safeguards.
- Fedora/Nobara: RPM + dnf/dnf5.
- Bazzite/Atomic: rpm-ostree/image deployment state, pending deployment, reboot and rollback; do not invoke conventional host DNF update on immutable images.
- Windows: native Windows Update APIs/providers; report applicable update identity/title, KB/CVE, classification/severity when sourced, prerequisites, reboot and failure state.

Record provider, observed time, package/update identity, applicable/current state, version, severity/source where available, reboot requirement, and collection errors. Test offline, unsupported, permission-denied, stale metadata and provider failure.

### P4 — OS patch management

Only after discovery and job lifecycle are reliable:
- selected-update install;
- Windows Update and each Linux provider's install/transaction handling;
- preconditions/dependencies, maintenance window, reboot policy, concurrency/rate limits;
- post-action verification and reboot-required state;
- failure classification, bounded retry and rollback/compensating action where platform supports it;
- prevent arbitrary package URLs or unsigned arbitrary binaries from running without approved policy.

### P5 — Configuration and device actions

- Versioned desired-state config resources and policy assignment.
- Detect drift, remediate and verify; conflict/precedence/exception handling.
- Reboot/shutdown with authorization, confirmation, deadlines and safe result semantics.
- Diagnostic bundles with data minimization.
- Agent self-update using signed versioned artifacts, atomic swap, health check and rollback.
- Service-control improvements and real OS tests; the initial executor is not yet production-ready.

### P6 — Inventory completeness

Prioritize high-value fleet searches and reliable data:
- SMART/NVMe/RAID/controller/device-mapper health and topology;
- GPU/DPU and drivers/firmware; memory modules; TPM/Secure Boot/boot mode;
- NetworkManager/dhclient, wireless and interface metrics;
- certificate public metadata and expiry;
- logged-in/interactive sessions and local users under permissions;
- scheduled tasks, cron and systemd timers;
- firewall, encryption, AV/EDR and other posture facts;
- installed-software inventory coverage, including AppX/MSIX and additional application registration ecosystems;
- performance telemetry sampling for CPU, memory/swap, load/pressure, disk I/O, and network counters, with freshness/error metadata and bounded local overhead;
- macOS native providers in the later phase.

### P7 — Installers and operational release

- Runtime-qualify the new generic Linux installer and add any distro-specific corrections for each declared target.
- Add a signed Windows MSI/service installer, ACLs/DPAPI and rollback.
- macOS launchd/Keychain/PKG only in the later phase.
- server/agent version compatibility and immutable release artifacts.
- upgrade/repair/uninstall/rollback testing in disposable VMs.
- documented resource usage/overhead and fleet-size limits.
- threat model, penetration test, dependency/license audit, SBOM/provenance and runbooks.

## 15. AI continuation and change-control instructions

When continuing after loss of chat history:

1. Read this file first; then inspect both repositories' current main heads and Actions. Handoff data may lag.
2. Inspect only relevant source/tests. Do not load the whole repository.
3. Treat source and executable tests as truth; correct this file when it is stale.
4. Work on the highest-priority open task in Section 14. Use small end-to-end vertical slices.
5. Preserve Go-only implementation and separate repository ownership. The Agent uses its own encrypted local SQLite database; it must not connect to or share the Server database. Keep source/docs compact and preserve performance/privacy constraints.
6. Do not claim a capability complete because server route/action allowlist exists. Verify corresponding agent executor.
7. Never claim CI/runtime success without exact evidence. Cross-compilation is not runtime certification.
8. Update both this file and the server handoff when shared API or job lifecycle changes.
9. Keep README as a public overview, not a second project plan. Do not create new status/roadmap/API/telemetry/support/installer Markdown documents.
10. Avoid unrelated refactoring and broad speculative abstraction. Preserve existing tokens/config and user data.
11. If blocked, record the exact failing job/test/log and next smallest action; do not obscure it with optimistic status language.

### Immediate next task — dependency order

1. **Implement Agent-side Force cancel reconciliation.** Persist cancellation request/tombstone state in encrypted SQLite keyed by stable instruction/request ID and target claim. Check outstanding controls before accepting or starting ordinary queued work and on every reconnect. Stop matching running work and prevent matching pending work from starting.
2. **Implement cooperative execution and process-tree cancellation.** Thread a cancellation context through supported executors; own process handles and terminate the matching child tree using platform-specific safe APIs. Keep execution timeout separate from delivery TTL. Report actual stopped, already-completed or failed outcomes; never treat a broker receipt as process termination.
3. **Integrate authenticated NATS control delivery and ACK.** Accept only controls matching provisioned device identity and the intended instruction/claim. Persist before acknowledgement, deduplicate stable request IDs, retry/reconcile after restart, and report correlated actual outcomes. An offline Agent may continue until reconnect.
4. **Test races and recovery.** Cover cancel before claim/start, while running, completion racing cancellation, duplicate/reordered controls, Agent restart, Master restart, offline/reconnect priority, tombstone retention and OS process-tree behavior.
5. **Implement P3.1.1e logical check-in and policy/event synchronization.** Reconcile policy revisions, certificate status, device facts and queued results; keep cadence configurable and owner-approved.
6. **Finalize Agent XML configuration and JSON migration**, then qualify public WSS ingress, Debian 13/Proxmox CT, supported Windows hosts and fleet capacity.

**Parallel workstream:** continue the source/specification audit one subsystem at a time. Keep OS patch execution disabled until endpoint identity, authorization, durable delivery and result verification are proven.
---

## 16. Product completion definition

The agent is releasable only when it can be safely installed and upgraded on every declared supported OS, securely enroll and communicate with the real Euryphos Server over NATS WSS/TLS, collect trustworthy broad inventory with freshness/error metadata, persist local data in encrypted database file(s), receive and enforce authorized code-based policies, survive offline/restart conditions, execute required system changes as root/SYSTEM without user prompts, verify and report outcomes, protect credentials/privacy, and recover safely from update or execution failure. Each platform must pass recorded install, service, inventory, communication, update, rollback and security tests before being marked supported.


---

## 14. Local protected state, telemetry rollups and persistent connection scope

The agent connects only to the configured logical Euryphos connection service and does not connect directly to the database. Endpoint configuration must not contain a database address or database credentials. The customer may colocate Master, NATS and the database on one host or separate them across several hosts without changing the agent's data contract; only the logical NATS connection endpoint and its trust/identity configuration are visible to the endpoint.

### Configuration file

**OWNER-APPROVED:** installation provisions a configuration file containing the Agent's variable operating settings, including the Server URL and check-in interval. XML is the owner-specified format; exact schema and migration from current JSON require DEC-073. The XML must also carry the owner-required client-side check-in stagger range/window and startup/reconnect jitter settings (DEC-081); exact element names, bounds and defaults remain open. The Server/broker endpoint in this config is the NATS connection target, not the browser Console URL. Separately, persisted collected/exchanged data and policies must live in encrypted local SQLite file(s) (DEC-068/064). The XML configuration directory and file must be protected from ordinary users and unauthorized modification. Only values explicitly required by the owner-approved Agent lifecycle should be treated as requirements today (including Server address and check-in interval). Other candidate settings—reconnect/backoff bounds, data paths, retention, sampling, service options and privacy controls—must be reviewed before being added to the schema; retention details are deliberately deferred. Device identity/credential material must remain protected and must never be logged. Server policy cannot weaken local privacy/security restrictions.

The current config contains `server_url`, device bearer credential, heartbeat/inventory intervals, job timeout, privacy settings and the pending-job journal. The pending-job payload is planned to move out of JSON config into the encrypted local store. Migration must copy and verify an existing pending job before clearing the old config field.

### Encrypted Agent database storage

**OWNER-APPROVED REQUIREMENT (DEC-064):** information the Agent collects or exchanges with the Server, when persisted locally, must be stored in encrypted database file(s). This includes locally retained inventory/observations, received policy state, pending work, acknowledgements and results that must survive disconnects or restarts.

The local Agent data store is a separate encrypted SQLite database, not the Server's SQLite database and not a remote connection. SQLite is the owner-approved local DB engine. Encryption extension/implementation, key-wrapping construction, protected key storage and file layout remain engineering choices to evaluate for Windows and Linux. The current design notes about encrypted flat-file segments and server-public-key wrapping are proposals, not owner-approved implementation requirements.

Open engineering work includes authenticated encryption and integrity, OS-backed key protection, atomic/crash-safe transactions, schema/version upgrades, file permissions/ACLs, recovery after disk loss/reinstall/VM rollback, retention/cleanup and safe export/backup. Define the threat model honestly: a fully privileged root/SYSTEM service needs access to the data while running, so local encryption must not be represented as protection from a hostile administrator who controls that operating system.

### Telemetry model

Collect bounded system-performance data (CPU, memory pressure/utilization, disk I/O, network rates, process/service facts where enabled) plus boot/shutdown and operational events. Roll up metrics through live/current, second, minute, hour, day and month tiers. Aggregates must preserve count/min/max/average/first/last, not just average. Use rates/deltas for monotonic counters. Boot and other discrete events remain event records. Samples and rollups are persisted within the Agent's encrypted local database file(s), with explicit retention and bounded cleanup. The client transfers required batches through the authenticated NATS message plane and resumes after interruption without duplicate application.

### Policy synchronization and evaluation

**OWNER-APPROVED SEQUENCE (DEC-067/074/079):**

1. NATS immediately notifies a connected Agent when new work or a new policy assignment/revision is published. The Agent does not wait for the next scheduled check-in to learn that work exists.
2. During logical check-in (and after a policy-change notification), the Agent compares the Server's assigned policy revisions with the revisions recorded in local encrypted SQLite.
3. If a policy is new or changed, the Agent downloads the complete revision, validates it, stores/activates it transactionally in the local policy tables, and then executes that newly accepted policy immediately.
4. If no policy has changed, the Agent uses the policy set already stored locally and loops through those policies for evaluation.
5. Policy evaluation/execution follows the policy's configured service-start and/or system-event triggers. A policy may explicitly skip its service-start trigger.
6. Execution output, status and any resulting collected data are persisted locally and reported to the Server through NATS when delivery is available.

**OPEN DETAIL (DEC-083):** the owner has confirmed that unchanged policies are looped at the end of check-in, but has not yet specified whether the loop executes every active policy on every check-in or evaluates trigger eligibility and executes only policies whose triggers are due. Do not implement this detail by assumption. Policy runtime/language, signing/trust, author permissions, resource limits, cancellation, conflict behavior, offline validity and rollback also remain open. The language/runtime is explicitly deferred.

### Desired-state enforcement

A policy may continually maintain a desired system state. System-level event monitoring must detect relevant changes; the policy engine then evaluates the matching policy and performs the required action. New policy revisions run immediately after successful validation and local activation; unchanged policies are evaluated according to their configured triggers. The Agent must avoid duplicate/concurrent execution of the same policy revision/event and must minimize CPU, memory, disk I/O, network use and user-visible impact.


### Persistent outbound connections

**SELECTED TARGET (DEC-053/DEC-085):** a persistent outbound NATS WSS/TLS connection on TCP 443 is the Agent transport. WSS begins with an HTTPS-style HTTP Upgrade and then carries the NATS protocol over a persistent encrypted, full-duplex WebSocket; it is not ordinary HTTPS request/response traffic. NATS is the message switch between Agent and Master services. The Agent maintains the connection, validates the broker's provisioned NATS root CA (no DNS hostname/SAN matching), presents its individual device certificate for mutual TLS, subscribes only to its device-scoped command/policy subjects and publishes its authorized events/results. No Master-to-endpoint inbound connection and no periodic job polling.

**CURRENT IMPLEMENTATION:** the Agent still uses direct HTTPS request/response operations for enrollment, heartbeat, inventory, job polling and result reporting. This is transitional code to replace, not the approved target.

Use NATS-over-WebSocket PING/PONG keepalives to detect dead peers and preserve connection state. They are not business heartbeat events, job polls or telemetry samples, and they should not require a database write for each WebSocket ping. Set proxy idle timeouts longer than the configured NATS WebSocket ping interval.

A load balancer can distribute new TCP/WebSocket connections but cannot migrate an established WebSocket session between NATS processes. If a node fails, the Agent reconnects to another configured or advertised WSS broker URL with backoff/jitter. This is a reconnection, not transparent live session migration. The >1,000,000 endpoint objective is not a tested capacity; measure memory per connection, file descriptors, TLS/WSS CPU, network rate, message rates, JetStream load, command latency and failure recovery.

**SUPERSEDED BY DEC-088 AND LIVE-QUALIFIED:** the broker trust contract is standard Go PKIX chain, validity, ServerAuth and DNS/IP SAN verification against the configured broker endpoint, followed by an exact provisioned SPIFFE URI identity check. `InsecureSkipVerify=false` is mandatory. Agent PR #13's prior custom verifier using `InsecureSkipVerify=true` and the no-DNS-match proposal remain rejected. The actual Agent WSS client is live-qualified against pinned NATS Server 2.15.3 using this standard verification path.

The Server data-encryption certificate remains distinct from NATS WSS/TLS identities. The Agent validates the broker trust chain, validity and server-auth purpose without DNS hostname/SAN matching, and its own device identity must be revocable. Do not expose the native NATS listener to endpoint networks. Use a dedicated public IP for WSS on TCP 443, separate from the browser HTTPS listener. Shared-IP/SNI routing is not a default and remains unsupported until the no-DNS-match custom TLS dialer and end-to-end mTLS are proven. A TLS-terminating reverse proxy must not break per-device mTLS.

### Service lifecycle and support

**OWNER-APPROVED REQUIREMENT:** Linux Agent runs as root and Windows Agent runs as SYSTEM, with no interactive endpoint-user prompt, so the service can inspect and manage the full endpoint and hardware. The service must run continuously, start on boot, recover its connection and policy state after restart, and preserve encrypted local database data across upgrades. Windows service installation/update/recovery and protected ACL/key storage remain incomplete. macOS launchd is deferred. Security hardening must protect the privileged service without removing its required management capability.

## 15. Implementation status for new scope

- Existing Linux systemd service: initial implementation.
- Local settings JSON with restrictive Linux permissions: implemented; new retention/reconnect/trust settings still need to be added and normalized.
- Encrypted local segment format and server-key wrapping: not implemented yet.
- Migration of pending job journal out of config: not complete.
- Telemetry providers, hierarchical rollups, upload protocol and local retention cleanup: not implemented.
- Server data-encryption certificate provisioning, device mTLS identity issuance/rotation and revocation: not implemented.
- Persistent connector protocol and broker integration: not implemented.
- Windows service and macOS launchd: not implemented.


## P5.1.1 — Agent runtime transport scheme guard

This milestone adds a runtime security boundary that was missing from the first Linux installer implementation:

- Agent startup and one-shot enrollment parse and validate the configured server base URL before sending credentials or device traffic.
- HTTPS is accepted by default and uses Go's standard certificate and hostname verification.
- HTTP is rejected unless the root/Administrator-protected config explicitly contains `allow_insecure_http: true`.
- The Linux installer writes this flag only after the operator explicitly uses `--allow-http` or confirms the interactive warning. The setting is persisted in the local JSON config; an installer prompt without a persisted setting is not treated as durable authorization.
- Upgrade/repair checks existing configuration. Existing HTTP configs from versions that did not persist consent fail closed until the operator migrates to HTTPS or explicitly reruns with `--allow-http` for an isolated test LAN. Existing HTTPS configs have the insecure flag reset to false.
- Tests cover HTTPS, explicit HTTP opt-in, legacy HTTP config rejection, invalid schemes, URL userinfo, paths, query/fragment, malformed inputs and the refusal to follow redirects to an unencrypted endpoint.

This is transport-scheme hardening only. It is not mutual TLS, device certificate enrollment, certificate rotation/revocation, signed command authentication, Windows service support, or real endpoint qualification. Do not use HTTP outside an isolated test LAN.

## P5.1.2 — Customer CA trust bundle

This increment adds optional support for private/customer HTTPS trust anchors without weakening the default Go TLS verifier.

- `server_ca_file` is an optional local config path. An empty value uses normal operating-system trust only.
- The PEM file must be a regular non-symlink file, between 1 byte and 1 MiB, and contain only PEM `CERTIFICATE` blocks that parse as CA signing certificates (`IsCA`, valid basic constraints and `KeyUsageCertSign`).
- Unix files that are group- or world-writable are rejected. The file identity is checked between `Lstat` and open to detect path replacement during open.
- Validated custom roots are appended to the operating-system trust pool, not used to replace public/system roots.
- TLS retains Go's normal certificate chain and hostname verification and enforces TLS 1.2 minimum when a custom trust pool is configured. No insecure-skip-verify option exists.
- Redirect refusal from P5.1.1 remains in effect.
- Tests cover valid and malformed bundles, non-CA certificates, trailing data, unsupported PEM blocks, oversized files, symlinks, unsafe permissions, a trusted private-CA TLS server, wrong hostname and wrong issuer.

This is server-authentication trust configuration only. It does not add device/client certificates, mTLS, certificate issuance/rotation/revocation, or a native Windows service. A trusted administrator must provision the CA file locally and reference it from the protected agent configuration, for example:

```json
{
  "server_url": "https://euryphos.example.com",
  "server_ca_file": "/etc/euryphos/pki/server-roots.pem",
  "allow_insecure_http": false
}
```

Do not set `allow_insecure_http` when using a CA bundle; private CA trust is provided by the certificate pool, not an HTTP exception.

## P5.1.2a — Linux installer CA bootstrap

The P5.1.2 runtime trust bundle is configurable before the first enrollment through the Linux installer:

- New install-only `--server-ca-file PATH` option and `EURYPHOS_SERVER_CA_FILE` environment equivalent.
- The installer writes the supplied path into `server_ca_file` before starting the one-shot enrollment process, so the Go agent loads and validates the bundle before sending enrollment credentials.
- Existing config values are preserved when re-running an un-enrolled setup; existing enrolled installations are not silently modified by the install-only option.
- The bundle must already exist locally on the endpoint. It is not downloaded by the installer, and it contains public trust certificates only.
- For an already enrolled agent, add or change `server_ca_file` in the root/Administrator-protected config and restart the service.
- The CI workflow checks the installer option and config write; shell syntax remains required.

Historical implementation note (superseded by DEC-052): older server builds used opt-in HTTPS and a plaintext port-80 compatibility API. Do not use this as deployment guidance. The required design is HTTPS-only from first launch with no port-80 listener.

## P5.1.3a — Linux endpoint-local device key and CSR foundation

The agent now prepares a unique endpoint identity locally after enrollment on Linux. The server PKI contract already defines `PurposeEndpointDevice`, common name `Euryphos agent endpoint_device`, client-auth EKU and the exact URI SAN `urn:euryphos:device:<device-id>`; the client CSR uses that contract.

- Generate an ECDSA P-256 private key on the endpoint and a matching PKCS#10 CSR.
- The CSR subject contains only the fixed common name; the only SAN is the exact device URI. DNS/IP/email SANs and extra CSR extensions are rejected.
- Store the private key and CSR as separate files beside the configured agent JSON, not in JSON. Linux directory access must be owner-only; both files are mode 0600, created without replacement, fsynced and checked as regular non-symlink files on startup.
- Device ID, CSR signature, P-256 key type, private-key/CSR key match and exact URI identity are revalidated on startup. Existing keys are never silently replaced; a partial or mismatched pair blocks startup for explicit recovery.
- The CSR is local only in this milestone. It is not uploaded, and existing bearer-token authentication remains unchanged.
- Windows and macOS do not create file-backed endpoint private keys in this increment. They remain on bearer identity until DPAPI/Keychain-backed storage is implemented and runtime-qualified.

Tests cover identifier bounds, CSR signature and exact SAN validation, wrong device ID, wrong private key, tampering/extra SANs, protected file creation and modes, idempotent startup, partial-state refusal, symlink refusal and directory permissions.

### Historical P5.1 device identity implementation notes — transitional HTTP/mTLS groundwork

The PR records below document code implemented on the old direct HTTPS/mTLS Agent API path. They are useful key/CSR, certificate-validation and renewal-storage foundations, but are **not the owner-approved runtime architecture**. Do not expand the direct Agent HTTP API or retain it as the final device message/renewal transport. The target is NATS WSS/TLS bootstrap followed by per-device X.509 authentication and NATS-carried renewal, as defined above.

- **P5.1.3b — completed historical HTTPS/mTLS foundation:** Agent PR #5 merged at `5f66946de4eedbe9a1ee8bee42a5f8208946795d`; the Server issued only for a matching approved legacy device, and the Agent stored the returned certificate chain. This approved-device/bearer HTTP dependency is not the target enrollment model.
- **P5.1.3c1 — Server legacy HTTP mTLS listener merged:** Euryphos PR #49 at `f37a7fb06c1db2c87e4ada01b589ca8d4b870565`. The listener is a transitional direct Agent API path, disabled by default; it is not the target NATS device transport.
- **P5.1.3c2 — Agent client merged:** PR #9 at `eef93ede1b3841c04cf8e1486b0012b161ecab8d`; dedicated URL routing, client-certificate presentation, no bearer header on device routes and fail-closed behavior are implemented. Agent CI #46899659093 and Go validation #46899659223 passed.
- **P5.1.3c3 — qualification harness merged:** PR #10 at `eccb391b522f113f23d393b476156eea73bb6c0f`. CI #46900877581 and #46900879304 passed. Actual disposable Debian 13 CT execution remains outstanding.
- **P5.1.3d1 — Server legacy HTTPS/mTLS renewal staging merged:** PR #50 at `122f19d3e1a8adc99c41c81f04d727eaa5f1192d`. This provides staged-key/certificate storage foundation on the old mTLS route; it does not complete automatic NATS renewal or new-session verification.
- **P5.1.3d1a — Agent-side renewal staging: implemented in open PR #11, current CI passed.** Current head `d6c72695d9b7b030e5dff4365db6002b441ccbc3`; push #46953380527 and PR #46953396745/#46953396824 passed tests, vet, Linux build, Windows amd64 and macOS arm64 cross-builds. It generates a second protected key/CSR, submits over current mTLS, validates the staged certificate against the new private key and persists rotation ID/staged files without changing the active identity. Not merged yet.
- **P5.1.3d2 — Proof-of-possession activation:** use the staged identity to prove control of the new private key and activate it through a server-side atomic cutover. Preserve recovery metadata for the prior certificate.
- **P5.1.3d3 — Revocation and CRL lifecycle:** revoke the old certificate only after successful activation, publish/update the CRL through the protected PKI workflow, verify rejection, and test interrupted-rotation recovery.
- Implement persistent Agent NATS WSS/TLS transport under DEC-053. Current HTTP polling is transitional; remove it from normal runtime after NATS enrollment, messages and recovery are complete.

**Renewal target correction:** routine renewal is owner-approved automatic, without per-device approval. The final verification step is a new NATS WSS/TLS session authenticated by the replacement certificate, not an HTTPS heartbeat. The old certificate is retired only after that new session is verified. See the Server certificate lifecycle document for the full sequence.

## Certificate lifecycle flow

The canonical cross-repository flow diagrams and prioritized gap audit are in the [Euryphos Server certificate renewal flow document](https://github.com/gitarman94/Euryphos/blob/main/docs/CERTIFICATE_RENEWAL_FLOW.md).

## P5.1.3c3 — Disposable Debian 13 live qualification (legacy HTTPS/mTLS harness)

**The opt-in `TestLiveDeviceMTLSQualification` harness is merged in Agent PR #10.** It reads an existing protected Agent config via `EURYPHOS_MTLS_TEST_CONFIG` and verifies HTTPS bootstrap/listener URLs, protected key/certificate matching, valid mTLS heartbeat, wrong-device rejection, no bearer fallback when the certificate is missing, and browser HTTPS availability without a device certificate.

Run from the Agent source checkout as root on a disposable Debian 13 CT:

```bash
EURYPHOS_MTLS_TEST_CONFIG=/etc/euryphos/agent.json go test ./cmd/euryphos-agent -run '^TestLiveDeviceMTLSQualification$' -count=1 -v
```

The live test is skipped during normal CI. It changes the test device's last-seen/hostname metadata; never run it against a production endpoint. Actual CT execution remains outstanding.

## P5.1.3c2 — Agent-side dedicated mTLS transport (merged; historical HTTPS path)

**P5.1.3c2 merged in PR #9 at `eef93ede1b3841c04cf8e1486b0012b161ecab8d`. Agent CI #46899659093 and Go validation #46899659223 passed, including tests, vet, Linux build, Windows amd64 and macOS arm64 cross-builds. Live server-agent qualification remains outstanding.**

- Adds optional `agent_api_url` / `EURYPHOS_AGENT_API_URL` to identify the dedicated Agent API listener independently of the browser/legacy HTTPS origin.
- Device heartbeat, inventory, job claim/result and claim-reconciliation requests use that dedicated URL when configured. Enrollment and the one-time approved-device certificate request remain on the existing HTTPS origin.
- The dedicated transport presents the endpoint's protected P-256 key and issued leaf-plus-intermediate chain. The chain and key are re-read and checked against the exact device ID, URI SAN, client-auth EKU, key usage, issuer relationship and validity window at each TLS handshake.
- Device API requests on the dedicated listener contain **no bearer Authorization header**. If the certificate is missing, malformed, expired or cannot be loaded, the request fails closed; it does not retry or fall back to the bearer endpoint.
- While the endpoint is awaiting administrator approval, it retries certificate issuance over the existing HTTPS enrollment origin and does not send normal device API traffic over the legacy bearer route when dedicated mTLS is configured.
- Both the dedicated listener URL and the enrollment/certificate-issuance origin must use HTTPS when mTLS mode is enabled, even if the local legacy HTTP test exception is otherwise set. Existing `server_ca_file` trust is reused for listener server-certificate verification; normal hostname and chain verification remain enabled. Redirects remain refused.
- The implementation is currently Linux-only because Windows DPAPI-backed and macOS Keychain-backed device private-key storage are not implemented.
- Added tests for certificate presentation, bearer-header absence, dedicated-listener routing and refusal to fall back when the client certificate is unavailable.

**Validation boundary:** P5.1.3c2 is merged and CI-validated. Server P5.1.3c1 is also merged. Actual Debian 13 end-to-end qualification remains outstanding; keep the server listener disabled on production fleets until that passes. Legacy bearer transport remains active only when the dedicated mTLS URL is not configured; enabling the URL is an explicit fail-closed cutover, not an automatic fallback mode.

## P5.1.3b — Endpoint CSR submission and protected certificate receipt (historical HTTPS path)

**Merged in Agent PR #5 at `5f66946de4eedbe9a1ee8bee42a5f8208946795d`.** The matching server implementation is Euryphos PR #46 at `12c3cbb9920abe5e03c92166652e0c416560c65a`. Agent PR checks #46884539366/#46884798020 and post-merge `main` #46885041518 passed. Server PR checks #46885323497/#46885337755 passed; its post-merge `main` run #46885718604 is the current gate.

The Agent changes add the client half of the server-issued device identity flow:

- Historical behavior only: after legacy device approval, the Linux Agent submits its locally protected CSR to `POST /api/v1/devices/{id}/identity/certificate` with its existing device bearer token over HTTPS. The target NATS bootstrap issues after valid restricted enrollment without this approval gate or bearer flow.
- The server response must declare `status=issued`, echo the exact local device ID, and contain a bounded PEM leaf-plus-direct-intermediate chain.
- The agent verifies the endpoint leaf has the exact endpoint-device common name and URI SAN, solely the client-auth EKU, digital-signature key usage, valid dates, and a public key matching the local P-256 private key. The intermediate must be a constrained CA which signs the leaf.
- The chain is stored separately as a protected owner-only file alongside the agent JSON. The private key remains local. The certificate path is persisted in config; the certificate contents and key contents are not stored in JSON.
- Existing certificates are validated on startup. A malformed, expired, mismatched or identity-substituted certificate blocks silent replacement. The agent retries a missing certificate periodically; exact CSR retries return the same server-side certificate.
- Windows/macOS receipt waits for native DPAPI/Keychain private-key storage and native service lifecycle work.

Initial certificate issuance uses the existing device bearer credential over HTTPS. Once `agent_api_url` is configured, heartbeat, inventory and job operations use the dedicated mTLS listener with no bearer header or fallback. Renewal is still separate: the server-side P5.1.3d1 staging endpoint is merged, but Agent-side staging, proof-of-possession activation and old-certificate revocation/CRL publication are not yet implemented.

## Repository audit checkpoint — 2026-12-02

The repository was included in the Euryphos server/agent production-readiness review.

- Latest audit-revision main CI: run [#46779113073](https://github.com/gitarman94/Euryphos-Agent/actions/runs/46779113073), commit `6f7a13665c42fbade178fb1933cc5ff57437e88e`, passed Go module tidy verification, Go tests/vet, Linux build, Windows amd64 and macOS arm64 cross-builds, and the signed-release workflow contract checks. The release workflow's tagged-release module metadata validation also passed in run [#46779234470](https://github.com/gitarman94/Euryphos-Agent/actions/runs/46779234470). Earlier architecture-only validation is recorded in run #46304564469.
- This is source/CI evidence only. It does not establish runtime support on a physical Linux or Windows endpoint, and a macOS cross-build is not macOS support.
- The Agent remains early development and is not production-ready. Linux root service behavior is consistent with the owner-approved service requirement; Windows SYSTEM implementation, privileged-service hardening and real-host qualification remain open.
- The source-bootstrap installer retrieves the current public `main` source archive and builds locally; that bootstrap is not protected by signed release provenance. The release workflow now generates provenance attestations for archives/checksums, but the installer does not yet verify them and a signed agent update/rollback path remains required.
- The Agent currently contains an explicit HTTP test-lab exception in the legacy API path. This is transitional code and is not an approved deployment mode. DEC-052 requires HTTPS for browser/administrator/Setup HTTP surfaces; DEC-053 requires normal Agent management over NATS WSS/TLS. Retire the legacy HTTP path and its test exception when NATS messaging is complete.
- Windows inventory code and a Windows cross-build exist, but no Windows service installer/lifecycle exists. macOS is not implemented.
- Persistent NATS Agent transport remains unimplemented; DEC-053 now approves it as the target. Durable offline queue/telemetry, patch/configuration execution and signed self-update also remain incomplete; general software distribution is out of scope.
- GPS collection remains locally disabled by default. Remote policy must not override local privacy settings.
- No complete server-to-agent NATS bootstrap, certificate-authenticated check-in, inventory, policy execution, task/result, service-control, upgrade, rollback or reboot-recovery drill has been completed on real endpoints.

Do not promote a platform to supported or label a release production-ready until its installer, service lifecycle, secure transport, inventory, job behavior, update/rollback and recovery paths pass documented real-target qualification.

The test is skipped in ordinary CI unless the environment variable is explicitly set. It deliberately updates the test device's last-seen/hostname metadata; never point it at a production endpoint. Actual Debian 13 CT execution remains outstanding. The server-side `TestDeviceMTLSListenerPerformsRealTLSClientAuthentication` also needs current-head execution.

- **P5.1.3d — Renewal, rotation and revocation:** implement automatic renewal (no per-device approval), staged overlap, proof-of-possession, verified replacement NATS WSS/TLS session, old-certificate revocation/CRL enforcement and explicit recovery.
- **OWNER-APPROVED TARGET (DEC-053):** persistent Agent NATS WSS/TLS transport. The current implementation still polls the HTTPS API; implement the broker connection, per-device authentication/ACLs, durable message flow and reconnect recovery before treating the target as available.

## P5.1.3c2 — Agent-side dedicated mTLS transport (merged)

**P5.1.3c2 merged in PR #9 at `eef93ede1b3841c04cf8e1486b0012b161ecab8d`. Agent CI #46899659093 and Go validation #46899659223 passed, including tests, vet, Linux build, Windows amd64 and macOS arm64 cross-builds. Live server-agent qualification remains outstanding.**

- Adds optional `agent_api_url` / `EURYPHOS_AGENT_API_URL` to identify the dedicated Agent API listener independently of the browser/legacy HTTPS origin.
- Device heartbeat, inventory, job claim/result and claim-reconciliation requests use that dedicated URL when configured. Enrollment and the one-time approved-device certificate request remain on the existing HTTPS origin.
- The dedicated transport presents the endpoint's protected P-256 key and issued leaf-plus-intermediate chain. The chain and key are re-read and checked against the exact device ID, URI SAN, client-auth EKU, key usage, issuer relationship and validity window at each TLS handshake.
- Device API requests on the dedicated listener contain **no bearer Authorization header**. If the certificate is missing, malformed, expired or cannot be loaded, the request fails closed; it does not retry or fall back to the bearer endpoint.
- While the endpoint is awaiting administrator approval, it retries certificate issuance over the existing HTTPS enrollment origin and does not send normal device API traffic over the legacy bearer route when dedicated mTLS is configured.
- Both the dedicated listener URL and the enrollment/certificate-issuance origin must use HTTPS when mTLS mode is enabled, even if the local legacy HTTP test exception is otherwise set. Existing `server_ca_file` trust is reused for listener server-certificate verification; normal hostname and chain verification remain enabled. Redirects remain refused.
- The implementation is currently Linux-only because Windows DPAPI-backed and macOS Keychain-backed device private-key storage are not implemented.
- Added tests for certificate presentation, bearer-header absence, dedicated-listener routing and refusal to fall back when the client certificate is unavailable.

**Validation boundary:** this branch has not yet passed GitHub Actions or a live handshake against the matching server P5.1.3c listener. Do not configure `agent_api_url` in production until the server listener is merged and the cross-repository integration test passes. Legacy bearer transport remains available only when the dedicated mTLS URL is not configured; enabling the URL is an explicit fail-closed cutover, not an automatic fallback mode.

## P5.1.3b — Endpoint CSR submission and protected certificate receipt

**Merged in Agent PR #5 at `5f66946de4eedbe9a1ee8bee42a5f8208946795d`.** The matching server implementation is Euryphos PR #46 at `12c3cbb9920abe5e03c92166652e0c416560c65a`. Agent PR checks #46884539366/#46884798020 and post-merge `main` #46885041518 passed. Server PR checks #46885323497/#46885337755 passed; its post-merge `main` run #46885718604 is the current gate.

The Agent changes add the client half of the server-issued device identity flow:

- After the device has been approved, the Linux agent submits its existing locally protected CSR to `POST /api/v1/devices/{id}/identity/certificate` with its existing device bearer token over the configured HTTPS origin.
- The server response must declare `status=issued`, echo the exact local device ID, and contain a bounded PEM leaf-plus-direct-intermediate chain.
- The agent verifies the endpoint leaf has the exact endpoint-device common name and URI SAN, solely the client-auth EKU, digital-signature key usage, valid dates, and a public key matching the local P-256 private key. The intermediate must be a constrained CA which signs the leaf.
- The chain is stored separately as a protected owner-only file alongside the agent JSON. The private key remains local. The certificate path is persisted in config; the certificate contents and key contents are not stored in JSON.
- Existing certificates are validated on startup. A malformed, expired, mismatched or identity-substituted certificate blocks silent replacement. The agent retries a missing certificate periodically; exact CSR retries return the same server-side certificate.
- Windows/macOS receipt waits for native DPAPI/Keychain private-key storage and native service lifecycle work.

This milestone does **not** switch heartbeat, inventory or job transport to client certificates. All agent requests still use the bearer token. The certificate will be used only after the server has a dedicated agent mTLS listener (P5.1.3c) and device-record/CRL enforcement. Rotation remains separate (P5.1.3d).

## Repository audit checkpoint — 2026-12-02

The repository was included in the Euryphos server/agent production-readiness review.

- Latest audit-revision main CI: run [#46779113073](https://github.com/gitarman94/Euryphos-Agent/actions/runs/46779113073), commit `6f7a13665c42fbade178fb1933cc5ff57437e88e`, passed Go module tidy verification, Go tests/vet, Linux build, Windows amd64 and macOS arm64 cross-builds, and the signed-release workflow contract checks. The release workflow's tagged-release module metadata validation also passed in run [#46779234470](https://github.com/gitarman94/Euryphos-Agent/actions/runs/46779234470). Earlier architecture-only validation is recorded in run #46304564469.
- This is source/CI evidence only. It does not establish runtime support on a physical Linux or Windows endpoint, and a macOS cross-build is not macOS support.
- The Agent remains early development and is not production-ready. Linux root service behavior is owner-required; Windows SYSTEM service implementation, privileged-service hardening and actual platform qualification remain open.
- The source-bootstrap installer retrieves the current public `main` source archive and builds locally; that bootstrap is not protected by signed release provenance. The release workflow now generates provenance attestations for archives/checksums, but the installer does not yet verify them and a signed agent update/rollback path remains required.
- HTTP is allowed only through explicit opt-in for isolated test LAN use. Production deployments require HTTPS and the planned transport identity/mTLS work.
- Windows inventory code and a Windows cross-build exist, but no Windows service installer/lifecycle exists. macOS is not implemented.
- Persistent NATS transport, durable offline queue/telemetry, patch/configuration execution and signed self-update remain incomplete; general software distribution is out of scope.
- GPS collection remains locally disabled by default. Remote policy must not override local privacy settings.
- No complete server-to-agent NATS bootstrap, certificate-authenticated check-in, inventory, policy execution, task/result, service-control, upgrade, rollback or reboot-recovery drill has been completed on real endpoints.

Do not promote a platform to supported or label a release production-ready until its installer, service lifecycle, secure transport, inventory, job behavior, update/rollback and recovery paths pass documented real-target qualification.



## Owner-approved scalability objective — no fixed endpoint ceiling

**OWNER-APPROVED OBJECTIVE:** Design Euryphos for effectively unbounded horizontal growth; the eventual deployment may exceed one million managed endpoints. The previously mentioned 300,000 figure was an arbitrary example, not a ceiling, target or capacity claim.

Literal infinite capacity cannot be guaranteed. The architecture must avoid arbitrary fixed ceilings and provide a credible path to horizontal partitioning, service scaling and capacity expansion. Actual capacity must be established by load tests and operational qualification at progressively larger scales.

**Current state:** single-node Debian 13 + local SQLite reference deployment; not qualified for million-device or horizontally scaled production operation.

**Approved:** persistent Agent-to-NATS messaging and an independently scalable broker tier. **Not selected:** replacing SQLite, remote database vendor, database partitioning, exact NATS cluster size/gateway topology, multi-region/HA topology or a fixed capacity.

Required future design/validation:
- Define endpoint-count and growth scenarios, including >1 million.
- Model per-device state, inventory volume, telemetry, jobs, audit and certificate lifecycle at scale.
- Identify partition keys and cross-partition operations without committing to a design prematurely.
- Define service boundaries, statelessness, queueing/backpressure and failure isolation.
- Benchmark enrollment, heartbeat, inventory ingestion, job dispatch/results, certificate renewal and audit throughput.
- Test noisy-neighbor isolation, reconnect storms, server/broker/database failures, rolling upgrades and recovery.
- Publish measured limits and tested topology; never describe a target as achieved capacity without evidence.



## Standing owner working instructions

Follow [OWNER_WORKING_AGREEMENT.md](OWNER_WORKING_AGREEMENT.md) in the server repository. Owner approval labels are mandatory. Do not treat existing code or assistant proposals as approval. Keep routine progress reports concise and include completed, not completed, approval needed, validation and exact documentation links.


---

# Owner decision update — instruction TTL and force cancellation (2026-12-03)

The following behavior is approved for the Agent and supersedes the earlier open wording in DEC-027 where the two conflict.

## Delivery TTL

- Delivery TTL applies only before the Agent has received/accepted an instruction for execution.
- If the delivery deadline expires before Agent receipt/acceptance, the Agent must reject the stale instruction even if a broker or local queue presents it.
- Once the Agent has received/accepted an instruction before the deadline, delivery TTL expiry does not invalidate it, even if it has not started and remains locally queued. The Agent may execute/finish it and must durably preserve and return its output/result to the Server.
- Result retention is governed by its separate result TTL.
- Delivery TTL is not an execution timeout. Any separate execution-time limit must be explicitly defined and must not be silently conflated with delivery TTL.

## Fleet-wide force cancellation

- An authorized Force cancel request applies to the instruction ID across every target device executing it.
- Connected Agents attempt to terminate the matching process and its managed child-process tree and report the actual outcome.
- An offline Agent cannot receive the request and may continue executing until it reconnects. This is an unavoidable distributed connectivity limitation.
- On reconnect, outstanding force-cancellation requests are checked as a top-priority operation before the Agent accepts or starts ordinary queued work.
- The Agent must persist cancellation/execution state locally, stop matching work still running, prevent matching pending work from starting, and report work that completed while disconnected without rerunning it.
- A cancellation request or broker acknowledgment is not proof of process termination. The Agent's confirmed outcome is authoritative for that endpoint.
- The Server retains cancellation controls until the affected Agents reconcile them. Exact tombstone retention and OS-specific process-tree semantics remain to be designed.

## Source review — confirmed current implementation gaps

Reviewed source files include cmd/euryphos-agent/main.go, device_transport.go, device_identity.go and the repository README.

- The Agent currently uses direct HTTP(S) request/response for enrollment, heartbeat, inventory, job polling and result reporting. It does not yet maintain the approved outbound NATS WSS/TLS connection.
- The current cycle posts heartbeat, reconciles claim-retirement tombstones, resumes a single persisted PendingJob if present, otherwise polls the Server's HTTP jobs/next endpoint. Force-cancel reconciliation is not implemented.
- The in-flight PendingJob journal has since been migrated from JSON configuration into encrypted local SQLite. Per-instruction result retention, delivery-deadline and cancellation state remain outstanding.
- The Agent has durable claim-retirement tombstones, but no Force-cancel message handler, Force-cancel tombstones or process-tree cancellation implementation.
- The current execution context uses a configured job timeout. This timeout is separate from delivery TTL and must remain conceptually separate in the redesign.
- Current executable actions include inventory refresh and typed service control. Linux patch scan/install now use native apt-get, dnf and pacman commands without shell interpolation; installation requires root. Non-Linux patch execution remains explicitly unsupported. Configuration apply, reboot, shutdown and Agent update remain recognized but return executor-not-implemented. General software install/uninstall is rejected by the Server and classified as unsupported by the Agent.
- Device-specific certificate and mTLS HTTP foundations exist, but they do not constitute the approved Agent-to-NATS WSS/TLS messaging implementation.
- The Agent README and handoff describe NATS as the approved target and HTTP polling as transitional. These are consistent with the source reviewed.

These are first-pass findings, not a complete audit of every Agent source file, installer, platform provider or CI workflow.

# Owner-approved Agent scheduling and compliance-first refactoring — 2026-12-03

## Heartbeat, check-in and randomized staggering

- Heartbeat and other check-in intervals are configured by the customer in the Agent configuration file and expressed in seconds.
- The Agent configuration includes a random-stagger window defaulting to **600 seconds (10 minutes)**. Recommend **900 seconds (15 minutes) or greater** for larger deployments.
- Each Agent independently randomizes initial startup/connection, periodic check-in timing and reconnect attempts. A fleet-wide outage, Server/broker restart or service restart must not cause synchronized reconnection bursts.
- Use bounded randomized retry backoff/jitter. Apply the same load-spreading principle to inventory synchronization and policy synchronization, not only heartbeat traffic.
- Keep liveness heartbeat, full inventory refresh and policy synchronization as distinct schedules. Urgent instructions/notifications arrive over the persistent NATS/WSS/TLS connection without waiting for a periodic check-in.
- Do not invent additional cadence defaults. Exact configuration key names, heartbeat/inventory defaults, randomization distribution and retry bounds must be specified, documented and tested before release.

## Immediate work priority: fix existing implementation before new development

Audit the existing Agent source and classify findings as **FIX**, **COMPLETE**, **VALIDATE**, **DEVELOP** or **DECISION**. The first three categories concern existing code and take priority over absent capabilities. Identify the exact source evidence, owner requirement, severity, dependencies, corrective change and regression/acceptance test for every finding. Continue the audit across the runtime, configuration, durable local state, transport, platform inventory providers, service lifecycle, installers, release pipeline and CI. Do not equate a file or stub existing with a completed capability. Preserve useful foundations and existing device data; do not delete or replace behavior until dependencies and recovery/security properties have been traced.

The current source-review gap list is preliminary. Correct approved architecture/security contradictions first, then remaining functional and platform compliance gaps. Validate fixes before opening the separate new-development phase. Keep genuinely missing capabilities in a distinct DEVELOPs list, ordered by dependency, and do not silently promote open DECISION items into implementation.

## Focused source audit — Agent scheduling and cadence (2026-12-03)

**Implementation status: startup staggering and bounded reconnect backoff implemented and CI-validated in run [47202873093](https://github.com/gitarman94/Euryphos-Agent/actions/runs/47202873093).** Reviewed and changed `cmd/euryphos-agent/main.go` configuration/startup loop and added `cmd/euryphos-agent/schedule.go` with deterministic unit tests.

### Current source behavior

- `Config.IntervalSeconds` is the single periodic cycle interval; its default is 30 seconds and values below 5 are silently replaced with 30.
- `Config.InventoryIntervalSeconds` defaults to 900 seconds; values below 60 are silently replaced with 900.
- The main loop now draws independent cryptographically random offsets in `[0, random_stagger_seconds]` before one-shot enrollment, at startup and before each routine cycle. The default stagger window is 600 seconds; 900 seconds or greater is recommended for large deployments. Routine delay is the customer-configured interval plus a fresh uniform offset from the stagger window.
- Each cycle performs heartbeat and HTTP job polling sequentially; inventory is uploaded when the in-memory elapsed-time check reaches its interval. This is the transitional HTTP polling path, not the approved persistent NATS/WSS connection.
- Execution heartbeat uses a separate fixed 30-second ticker in `startJobHeartbeat`.
- Failed cycles now use bounded exponential retry backoff with equal jitter, capped by the configured stagger window (and never below the configured base interval). A zero stagger setting disables the added startup delay and retry jitter.
- `lastInventoryAt` is in-memory only; a service restart causes inventory to be considered due immediately. Fleet staggering must account for this so restart does not create a synchronized full-inventory burst.

### Required correction

**Implemented in this increment:** configurable `random_stagger_seconds` with 600-second default, one independent uniform offset before enrollment/startup establishing the per-Agent routine phase, bounded exponential retry with equal jitter, and validation of negative/unrepresentable values. Existing seconds-based cycle and inventory intervals remain compatible. **Still required:** apply equivalent scheduling to persistent NATS reconnect, separate liveness/inventory/policy schedules, separate the fixed job-execution heartbeat, and fleet simulation under 100,000-agent startup/outage conditions.

### Validation completed and remaining

- Unit tests cover the 600-second default constant, inclusive startup delay bounds, independent draws, bounded exponential retry caps, equal-jitter range and zero-stagger behavior. These tests passed in Agent CI [47202873093](https://github.com/gitarman94/Euryphos-Agent/actions/runs/47202873093).
- Remaining: fleet simulation for simultaneous enrollment/startup, service restart, network/broker outage and repeated reconnect failures; verify inventory is not synchronized after restart; integrate the schedule with NATS reconnect and separate liveness/inventory/policy schedules.

**Classification:** COMPLETE for the bounded startup/retry correction. COMPLETE/VALIDATE remains open for fleet simulation, NATS reconnect, independent inventory/policy schedules and inventory restart staggering.


## Corrected security bypass — HTTPS-only Agent URL enforcement (2026-12-03)

**Code correction committed to Agent main:**
- `cmd/euryphos-agent/main.go`: `validateServerURL` no longer permits the `http://` scheme, regardless of the legacy `allow_insecure_http` value. The configuration field remains parseable so existing JSON configuration files do not fail decoding, but it has no authorization effect.
- `cmd/euryphos-agent/transport_test.go`: changed the URL-validation matrix to assert HTTP rejection even when the legacy override is true; updated the actionable error assertion.
- This closes the Agent-side plaintext-transport opt-in. It does **not** complete the overall HTTPS/NATS transport milestone: the Server still exposes a compatibility HTTP API listener and the Agent still uses the transitional HTTPS request/response path rather than approved NATS WSS/TLS messaging. Those are separate cross-repository corrections and remain open.

**Validation:** source and regression tests have been committed. Agent CI [47201581587](https://github.com/gitarman94/Euryphos-Agent/actions/runs/47201581587) passed tests, vet, Linux build and Windows/macOS cross-builds. No overall transport backlog item is closed by this bounded Agent-side change.


## Linux patch execution — implemented, CI qualification pending (2026-12-03)

- `patch.scan` maps to `apt-get -s upgrade`, `dnf check-update` or `pacman -Qu`.
- `patch.install` maps to `apt-get upgrade -y`, `dnf upgrade --refresh -y` or `pacman -Syu --noconfirm`.
- Commands are invoked directly with `exec.CommandContext`; no shell interpolation or administrator-supplied command string is accepted.
- Patch installation is rejected unless the Agent runs as root. Command output is capped at 64 KiB. DNF and pacman scan exit codes that indicate available updates are treated as successful scans.
- Tests cover package-manager command selection, unsupported manager/action rejection, executor dispatch and error propagation without actually running system updates.
- Windows and macOS patch execution are not implemented. This is a bounded Linux capability, not cross-platform patch-management completion.
- Validation: Agent CI [47201581587](https://github.com/gitarman94/Euryphos-Agent/actions/runs/47201581587) passed Go tests, vet, Linux build and Windows/macOS cross-builds.


## Agent implementation increment — Linux patch actions and encrypted PendingJob journal (2026-12-03)

**Validated on main:** [Agent CI run 47201581587](https://github.com/gitarman94/Euryphos-Agent/actions/runs/47201581587) passed module tidy, release provenance checks, installer syntax, HTTPS transport contract, all Go tests, vet, Linux build, Windows cross-build and macOS cross-build.

### Linux patch executor
- `patch.scan`: apt-get simulation, DNF check-update or pacman query.
- `patch.install`: apt-get upgrade, DNF upgrade or pacman full system upgrade; requires root.
- Direct process invocation only; no shell interpolation or caller-supplied command string. Output is capped at 64 KiB.
- General application install/uninstall remains unsupported. Windows/macOS patch executors and Atomic/image-based Linux qualification remain open.

### Encrypted local execution journal
- PendingJob is stored in SQLite with AES-256-GCM authenticated encryption and per-key associated data.
- Unix encryption key file is created exclusively with owner-only permissions; Windows key material is protected with DPAPI.
- Legacy JSON PendingJob state migrates to SQLite. Conflicting records, missing keys, malformed keys and unreadable encrypted state fail closed rather than silently discarding execution state.
- Restart recovery, plaintext absence, wrong-key rejection, ciphertext tampering and journal key-binding tests are included.
- This increment does not yet implement the full durable instruction/result/TTL/cancellation model.

### Remaining P0 Agent work
Persistent NATS WSS/TLS messaging and JetStream delivery remain the primary architecture blocker. Delivery TTL, force cancellation, reconnect-priority reconciliation and process-tree termination remain unimplemented. The existing HTTP polling path is transitional.


## Agent scheduling correction — enrollment, startup, routine staggering and bounded retry (2026-12-03)

- Added `random_stagger_seconds`, default **600 seconds**; recommend **900 seconds or greater** for larger deployments.
- Each Agent draws independent cryptographic uniform offsets from zero through the configured window before one-shot enrollment, at service startup and before each routine check-in cycle.
- Failed cycle attempts use exponential backoff with equal jitter; the cap is the greater of the configured cycle interval and stagger window, never below the configured interval.
- Setting the stagger window to zero disables added startup delay and retry jitter. Negative or duration-overflowing values are rejected.
- Unit tests use injected random sources to verify bounds, exponential caps, error handling and independent draws.
- The current periodic interval and inventory interval remain separate existing settings. The legacy HTTP cycle still combines heartbeat/job polling; the final NATS transport must separate liveness, inventory and policy schedules.
- Fleet-scale simulation, NATS reconnect behavior, separate liveness/inventory/policy schedules and job-execution heartbeat cadence remain open.


## Startup/enrollment staggering follow-up (2026-12-03)

The random startup offset is applied once before either one-shot enrollment or the first normal Agent check-in, so mass enrollment deployments are spread as well as service restarts. It establishes a stable per-Agent routine-check-in phase; successful check-ins then wait exactly the configured interval. An earlier per-cycle jitter implementation was removed because adding up to 600 seconds to every interval would violate customer-configured cadence. The cadence-preserving correction passed Agent CI [47202873093](https://github.com/gitarman94/Euryphos-Agent/actions/runs/47202873093), including tests, vet and Linux/Windows/macOS builds.


## DEC-085 Go TLS compatibility blocker — verified against real NATS WSS (2026-12-03)

- A focused Agent WSS client experiment used the pinned `nats.go v1.48.0` custom dialer, a blank TLS `ServerName`, explicit trusted roots, client certificate, `VerifyConnection` URI identity pinning and `InsecureSkipVerify=false`.
- Go `crypto/tls` rejects the handshake before the custom verification callback with: `tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config`. The same failure occurred in a real NATS Server v2.15.3 WSS integration test; see Agent CI [run 47205041234](https://github.com/gitarman94/Euryphos-Agent/actions/runs/47205041234).
- This confirms the candidate custom dialer in DEC-085 cannot meet the owner-approved combination using the current Go TLS API. The experimental client and NATS dependency were removed from Agent main so the branch does not retain a broken transport or red CI.
- Do not work around this by adding DNS/IP SAN matching or enabling `InsecureSkipVerify`; both violate the recorded owner decision. Agent runtime remains on its transitional HTTPS path until the owner resolves the trust-model conflict. Server-side WSS/auth-callout work must not be represented as end-to-end Agent transport completion.
- Owner decision required: either permit standard IP-SAN verification against the dedicated WSS public IP (no DNS hostname matching, no `InsecureSkipVerify`), or permit a custom verifier that manually validates chain, validity, serverAuth EKU and exact SPIFFE URI while setting `InsecureSkipVerify=true`. No option is implemented pending explicit selection.


## DEC-086 FOSS SBOM and vulnerability pipeline (2026-12-03)

- Agent CI now uses pinned Syft v1.57.2 (Apache-2.0), Grant v0.7.0 (Apache-2.0) and govulncheck v1.10.0 (BSD-3-Clause). Syft and Grant release archives are verified against pinned checksum-manifest digests; their official release SBOM assets are also checksum-verified.
- The pipeline downloads exact Go module sources for the project and scanner dependencies, generates SPDX JSON and CycloneDX JSON SBOMs, scans the Go module cache for license files, and applies a fail-closed Grant allow-list. Missing, unknown or unapproved licenses stop CI for review.
- govulncheck generates a JSON vulnerability report retained as a 90-day CI artifact. Findings are report-only until the existing vulnerability baseline is reviewed and an explicit severity/waiver process is approved.
- The Go vulnerability database is CC-BY-4.0; the pipeline retains scan output, not database records.
- CI qualification is pending. Do not describe the pipeline as green or the Agent dependency graph as license-cleared until the Grant report is reviewed.


## DEC-085 custom broker verifier prototype — draft PR #13 (not approved)

Draft PR [#13](https://github.com/gitarman94/Euryphos-Agent/pull/13) contains a TLS configuration prototype that sends a routing-only SNI name and uses a mandatory `VerifyConnection` callback to verify the broker PKIX chain, validity, ServerAuth purpose and exact SPIFFE URI. Its tests exercise a real Go TLS/mTLS handshake, URI-only broker certificates without DNS/IP SANs, wrong broker identities, cross-deployment allowlists, strict PEM/URI parsing, and defensive isolation of the allowlist and trust-root pool.

**Security decision blocker:** this prototype sets `InsecureSkipVerify=true` to suppress Go's DNS/IP name matcher. The current owner-approved DEC-053 text explicitly prohibits `InsecureSkipVerify`. The prototype therefore conflicts with the current approved security rule and is **PROPOSED — NOT APPROVED**. Do not merge, integrate or ship it until the owner explicitly clarifies/changes that rule or a different implementation satisfies it. The branch also does not yet implement a persistent NATS WSS client or a real NATS WebSocket protocol handshake; passing TLS tests is not transport qualification.


## Continuation checkpoint — 2026-12-05

- Agent `main` latest observed commit: `8869412394383c8261f40903643a50a252d143bb`. Its Go validation passed; its FOSS supply-chain job failed.
- Draft PR [#13](https://github.com/gitarman94/Euryphos-Agent/pull/13), head `5183670bbd11000a7cbd9564dc92fe5f1127342f`, contains the proposed DEC-085 custom broker verifier. Go validation passed; the supply-chain job failed because the scanner-source SBOM still contains unresolved/unknown license evidence and GPL-2.0-only findings not admitted by the current strict policy.
- PR #13 uses `InsecureSkipVerify=true` with a mandatory custom `VerifyConnection` callback to perform PKIX chain/validity, ServerAuth-only EKU and exact SPIFFE URI allowlist verification while sending DNS SNI for routing. This is a technical proposal only and conflicts with the currently recorded `InsecureSkipVerify=false` requirement. Do not merge, ship or describe it as approved.
- The Go TLS API constraint is confirmed: with `InsecureSkipVerify=false`, a non-empty `ServerName` triggers DNS/IP name verification; an empty `ServerName` is rejected before custom verification. The current proposal changes the verifier mode and therefore needs explicit owner approval. No silent policy change is permitted.
- The SBOM failure must be resolved from exact package/license evidence. Do not broadly allow unknown licenses, suppress packages or treat a scanner's license as covering all its transitive dependencies. The scanner-source inventory currently captures unrelated fixture/license files and needs a precise review of package attribution before policy changes.
- Persistent Agent NATS/WSS runtime and bootstrap remain unimplemented. Continue safe, independent Agent work while the DEC-085 trust decision and FOSS scanner gate remain open.


## Continuation checkpoint — 2026-12-05

- Draft PR [#13](https://github.com/gitarman94/Euryphos-Agent/pull/13) proposes a broker verifier for the no-DNS-name-match requirement. It uses `InsecureSkipVerify=true` plus mandatory custom PKIX, validity, ServerAuth EKU and exact SPIFFE URI verification. This conflicts with the current recorded `InsecureSkipVerify=false` requirement. It remains draft and blocked pending explicit owner security approval.
- PR #13 Go validation, vet, Linux build and Windows/macOS cross-builds passed on the tested head. The revised scanner SBOM/license workflow reached all three scanner-license checks with no denied packages, but the run was cancelled by a subsequent commit before a final successful workflow conclusion. The current PR head has fresh validation pending; do not report the supply-chain gate as passed until that run completes.
- The PR #13 branch revises the scanner gate to use checksum-verified official Syft/Grant SBOMs, scoped Go module inventories, exact package/version license evidence with upstream source links, and retained SBOM/report artifacts. Its last complete run reached all three scanner-license checks with no denied packages but was cancelled by a later commit; final CI on the current PR head is still required. The current main branch supply-chain gate remains failing. Unknown licenses must not be blanket-allowed and no package may be suppressed.
- Persistent Agent NATS/WSS runtime, per-device NATS ACLs, durable messaging/reconnect recovery, proof-of-possession activation/revocation and real Debian 13 qualification remain incomplete.


## Randomized Agent scheduling implementation — 2026-12-05

**Status: implemented on main; CI pending.** The legacy HTTP runtime now applies independent scheduling offsets rather than synchronized fixed timers:

- Startup/enrollment begins after an independently generated uniform delay in `[0, random_stagger_seconds]`; default configured window remains 600 seconds.
- Successful routine heartbeat/check-in cycles use a fresh random offset after the configured interval. To preserve the configured liveness envelope, the added offset is capped at the smaller of the configured stagger and 25% of the check-in interval. This is bounded jitter, not a replacement for the configured interval.
- Full inventory synchronization is independently scheduled at the configured inventory interval plus a fresh uniform offset across the entire configured stagger window. The initial full inventory is no longer immediately due on every process restart. Explicit `inventory.refresh` jobs still run immediately and reset the next scheduled inventory time.
- Failed cycles continue to use bounded equal-jitter exponential retry backoff, capped by the larger of the configured interval and stagger window.

The scheduling helpers use cryptographic randomness and deterministic-source tests cover bounds and distribution windows. The default 600-second stagger is a legacy current default, not a universally approved production interval; the owner previously recommended at least 900 seconds for large deployments. Heartbeat interval and inventory interval remain customer-configurable and must be capacity-qualified. Policy sync cannot yet be scheduled independently because the policy runtime is not implemented. Urgent commands/notifications must arrive over the selected persistent NATS WSS/TLS transport when that transport is implemented; they must not wait for periodic check-in.

Commits: `4a367d362649aaf4f5f338a408f920cd310e1916`, `c000313e131cab4f3e0db4a50d47b39563cb4db4`, `9e4d6c0e2f76135fd9412b7f49086395cca4d807`, `561fe816d5ec08b45ab4f4d2d1d60b89be86011d`.


## Scheduling test fixture correction — 2026-12-05

The first Agent Go validation after randomized scheduling integration caught two test fixtures that still referenced the removed `lastInventoryAt` field. Updated them to use `nextInventoryAt`: the tombstone fixture places its next inventory deadline in the future to isolate tombstone reconciliation, and the explicit inventory-refresh test now asserts that a future next-run deadline was scheduled. No runtime behavior changed in this correction. Fresh CI on main commit `3e9c23def982f20b201836552adc31ca125a39b2` is pending.


## Agent API hybrid-PQC TLS client alignment — 2026-12-05

PR #20 on `security/align-agent-pqc-https-clients` aligns the Agent's HTTPS clients with the profiles already required by Server main:

- Repository toolchain is Go 1.27.4.
- Browser/HTTPS API requests require TLS 1.3 and only X25519 + ML-KEM-768, including when system trust roots are used.
- Dedicated endpoint mTLS requests require TLS 1.3 and only P-384 + ML-KEM-1024.
- Both paths keep standard PKIX and hostname verification; `InsecureSkipVerify=false`.
- Tests assert the actual negotiated TLS version and hybrid group for the dedicated mTLS path and the browser HTTPS path.

CI qualification is pending for PR #20. This does not implement Agent NATS WSS.

**Broker identity decision reconciliation:** Server `SECURITY_BASELINE.md` DEC-088 supersedes the older DEC-085 no-DNS-match statement in earlier Agent notes. The required broker verifier is standard DNS SAN verification against the configured endpoint plus exact provisioned SPIFFE URI SAN verification, with `InsecureSkipVerify=false`. The former custom-verifier prototype that sets `InsecureSkipVerify=true` is rejected. The NATS WSS runtime remains unimplemented; implement it only against this superseding identity rule and the required TLS 1.3 hybrid P-384 + ML-KEM-1024 profile.


## Restricted HTTPS bootstrap client alignment — 2026-12-06

The Agent branch `feature/restricted-bootstrap-enrollment-client` aligns the one-shot enrollment client and Linux installer with the Server's restricted bootstrap endpoint:

- Reads `EURYPHOS_AGENT_BOOTSTRAP_TOKEN` only for the one-shot enrollment call, unsets it from the process environment before startup staggering, and enforces the Server contract's 32–256 character bounds.
- Sends the credential only as an HTTPS `Authorization: Bearer` header. Username/password fields are not sent.
- Requires a well-formed Server-assigned device ID, unique device credential and `status=approved` response; does not assume a pending/manual approval stage.
- Creates the endpoint private key and CSR locally after receiving the Server-assigned ID.
- Linux installer accepts the shared credential through a temporary environment value or hidden interactive prompt, does not accept it on the command line, passes it only to the one-shot enrollment process, and does not place it in JSON configuration or the systemd unit.
- Regression coverage checks the HTTP contract, credential removal from the environment, and absence of the shared secret from persisted Agent configuration.

This is still the transitional HTTPS bootstrap route. It does not implement NATS request/reply bootstrap or persistent Agent WSS/NATS messaging. Agent bearer credentials remain transitional until the certificate-authenticated NATS path is delivered and qualified.


## Dedicated Agent API mTLS installer configuration — 2026-12-06

Agent already supports a separate `agent_api_url` for the dedicated device mTLS listener. The Linux installer now exposes that existing capability:

- `--agent-api-url https://host:8443` or `EURYPHOS_AGENT_API_URL` writes the non-secret `agent_api_url` setting to the protected Agent configuration.
- The URL is validated as an HTTPS base URL with no path/query/fragment and preserved during upgrade/repair unless an explicit replacement is supplied.
- The Agent uses the enrollment HTTPS origin for its one-time certificate request, then routes device API operations to the dedicated listener using the TLS 1.3 P-384 + ML-KEM-1024 client identity. It does not fall back to device bearer requests when the dedicated endpoint is configured.
- A configured dedicated endpoint requires a valid Server-issued device certificate; the Agent remains fail-closed while certificate issuance or local identity validation fails.

This only enables an already-implemented optional listener. Server-side provisioning/activation and Debian 13 runtime qualification of the dedicated Agent API listener remain separate acceptance requirements.

## Agent WSS broker identity and bootstrap inbox isolation — 2026-12-06

**Implementation in progress on branch `security/agent-wss-broker-identity`.** This is the Agent-side transport-security foundation for DEC-088; it does not yet replace the HTTPS polling runtime or claim end-to-end NATS messaging completion.

- Pins NATS Go client v1.48.0 and adds a WSS-only connection path. The transport requires TLS 1.3 and only `tls.SecP384r1MLKEM1024`.
- Broker trust comes from a separate explicit CA file; OS/browser roots are not appended. The file must be a regular non-symlink CA bundle, bounded to 1 MiB, and not group/world writable.
- Standard Go PKIX, validity, ServerAuth EKU and DNS/IP SAN verification remain enabled with `InsecureSkipVerify=false`. A mandatory `VerifyConnection` check additionally requires one exact broker SPIFFE URI from the provisioned deployment allowlist.
- The endpoint-certificate mode reads the existing protected device key/certificate at each TLS client-certificate request and revalidates the UUID-bound client-auth identity before presenting it.
- The bootstrap mode passes the shared credential only to the NATS CONNECT authentication fields. It is an explicit call argument and is not placed in Agent configuration.
- Every WSS session generates a 128-bit random `_INBOX.EURY.<token>` prefix and sends it as the NATS client name. The Server auth callout must derive a narrowly scoped subscription permission `<prefix>.*` from that name; it must not grant general `_INBOX.>` access. This prevents bootstrap users sharing the same extractable credential from subscribing to each other's correlated replies.
- Tests cover strict WSS URL and broker identity parsing, dedicated-root permissions, exact SPIFFE allowlisting, DNS identity verification, negotiated hybrid TLS handshake and isolated inbox permissions.

**Not yet integrated / production-qualified:** Server NATS still binds the native broker to loopback and has no Agent-facing WSS listener, bootstrap auth-callout, dynamic device authorization or business subjects. Agent installer/config does not yet expose the new broker settings, and the main runtime remains on its transitional HTTPS polling path. Do not configure this helper against a live fleet or describe it as completed NATS enrollment. The next cross-repository slice is the Server WSS listener and authorization service, followed by a real pinned-NATS WSS bootstrap integration test. Debian 13 / Proxmox CT qualification remains required.


---

## Consolidated NATS device authentication qualification

# NATS device authentication qualification

This diagnostic is an explicit operator/developer check; it does not itself enable the normal messaging session. The regular Agent service separately supports opt-in device-certificate-authenticated NATS WSS for work notifications, terminal results and running-job lease heartbeats. Ordinary device-presence heartbeat, inventory, claim acquisition and start acknowledgement remain HTTPS.

Run the Agent with `--nats-auth-check` after the device UUID, protected private key and Server-issued certificate have been saved. Configure the broker URL, broker DNS name, dedicated CA, deployment ID and exact broker SPIFFE identity using the `EURYPHOS_AGENT_NATS_*` environment variables already used by one-time enrollment.

The check opens an outbound WSS/TLS connection using only the individual device certificate (no shared bootstrap credential), publishes to that device's check-in subject, subscribes to that device's work subjects, then proves the broker rejects a publish and subscription for a different device UUID.

A successful result proves the live broker auth-callout accepted the certificate and applied the expected device-scoped permissions. It does not claim JetStream delivery, normal Agent message handling, external broker reachability or fleet-scale qualification. Those remain later milestones.


## Job and delivery-claim identity validation — 2026-12-08

Agent PR #46 merged as `5ab03efde12172c4d999bbe3380fa9fe8f0412d7`. Current main validates a Server-supplied job ID as a bounded, ASCII alphanumeric/hyphen/underscore path segment and a delivery claim ID as a canonical, non-nil UUID before accepting new work. The same validator is applied before execution, result submission, claim reconciliation, tombstone persistence/replay and pending-job restart recovery. Regression tests cover path separators, percent-encoded separators, query/fragment delimiters, backslashes, overlong IDs, malformed UUIDs and nil UUIDs.

This is an identity/path-boundary fix only; it does not change claim authority, expiry semantics or Force Cancel policy. Go validation, Windows process-tree tests and FOSS supply-chain checks passed before merge.

## 2026-12-08 — staged certificate renewal follow-up

Server PR #50 has merged the authenticated staged-renewal API, which accepts a CSR from the currently authenticated approved device mTLS identity and persists a staged replacement without activation/cutover. The Agent-side companion is still **not implemented on current main**.

Old Agent PR #11 contains a useful reference implementation (separate protected staged key/CSR/certificate files, mTLS-only request, rotation ID persistence, idempotent retry and active-identity preservation), but its branch is substantially stale and must not be merged. It has been closed in favor of the current-main tracking issue #47. Reimplement against the current Agent cycle/config/transport boundaries.

Server policy conflict found during review: DEC-003 specifies a customer-configurable renewal window with a 90-day default, while merged Server PR #50 currently uses a fixed 30-day constant. Server issue #106 tracks reconciliation. The Agent implementation must consume the Server-configured eligibility/policy and must not introduce an independent 30-day default.

Staging must remain separate from proof-of-possession activation, active key/certificate cutover and revocation. No automatic cutover is authorized by the merged server staging API.


## 2026-12-08 — P0.3.3 signed delivery expiry wiring and Agent PR reconciliation

### P0.3.3 implementation status

- **Agent PR #43** merged as `a7cbf16c4ee7c7b868f24b5d69619949f032e4ad`. The Agent verifies canonical signed expiry manifests against its encrypted trust snapshot, binds them to the device/job/claim and expiry, persists the exact manifest/signature and signer material in the encrypted pending-job record, refreshes trust before first durable acceptance, and safely recovers a previously recorded acceptance after restart without treating it as new late work.
- **Agent PR #44** merged as `729e1b5ee4fed14b869d7bd019b711afe694918f`. It advertises `signed-delivery-expiry-v1` only on requests sent through the dedicated device-mTLS transport. The capability header is not identity and is never sent on the legacy bearer path.
- **Server PR #104** merged. It supports a signed absolute delivery expiry, checks expiry and signer status at durable Agent acceptance, and records/audits late or revoked-signer outcomes. Delivery expiry is disabled unless `jobs.delivery_ttl_seconds` is explicitly configured with a positive value.
- Agent PR #45 merged as `33d22c5edfc0c5015171cd6e08d5bba7d643776d`. It launches checksum-pinned NATS Server 2.15.3 and exercises the actual Agent NATS bootstrap enrollment path over WSS/TLS 1.3 with P-384 + ML-KEM-1024, NATS auth-callout, the bootstrap token, scoped per-session reply inbox and correlated enrollment response. The corrected fixture exempts only the Master auth-callout responder in `auth_users`; the bootstrap Agent correctly remains subject to callout.
- Agent PR #46 merged as `5ab03efde12172c4d999bbe3380fa9fe8f0412d7`, validating bounded path-safe job IDs and canonical non-nil UUID claim IDs at all claim/execution/report/recovery boundaries.

### CI evidence

PR #45 push run [48082182860](https://github.com/gitarman94/Euryphos-Agent/actions/runs/48082182860) and pull-request run [48082199118](https://github.com/gitarman94/Euryphos-Agent/actions/runs/48082199118) both passed `validate`, `windows-process-tree` and `supply-chain`. Post-merge run [48082747465](https://github.com/gitarman94/Euryphos-Agent/actions/runs/48082747465) also passed all three jobs on the merged main commit. PR #46's validation, Windows process-tree and FOSS supply-chain checks passed before merge.

### Remaining paired qualification

The implementation is merged; end-to-end qualification is not complete. Keep Server issues [#95](https://github.com/gitarman94/Euryphos/issues/95) and [#96](https://github.com/gitarman94/Euryphos/issues/96) open until real Agent + Server + pinned-NATS tests cover expiry immediately before/at/after the boundary, late durable acceptance rejection, accepted-before-expiry retries across Agent restart, signer revocation, expired/revoked audit outcomes and duplicate/stale broker redelivery. The TTL remains opt-in; do not add an Agent-side duration default. Maximum offline signer-trust age is still an owner policy decision.

### Agent pull-request backlog reconciliation

No Agent pull requests remain open.

- PR #45 (live pinned-NATS bootstrap integration) merged after both branch workflows and post-merge main CI passed.
- PR #46 (job/claim identifier validation) merged after Go, Windows process-tree and supply-chain validation.
- PR #14 closed: its scheduler test-fixture changes were already on current main; its alternative scanner inventory was not required to restore the green main supply-chain gate, and its global product license allowlist widened to GPL-2.0-only/or-later, which was not approved.
- PR #16 closed: restricted bootstrap credential handling, installer prompt/environment handling, approved enrollment validation and no-replay recovery are superseded by current main. Its useful proposal to distinguish unknown execution outcomes as `indeterminate` remains tracked in [Agent issue #48](https://github.com/gitarman94/Euryphos-Agent/issues/48). The stale branch must not be merged; verify the paired Server result-status contract before implementing the narrow change.
- PR #17 closed: its documentation-only DEC-088 correction is superseded by current main's security baseline and implementation.
- PR #18 closed: Go 1.27.4 and TLS 1.3 hybrid API profiles are already present on current main; its proposed workflow change removed the supply-chain job and must not be merged.

### Current Agent follow-up queue

1. **P0.3 paired qualification** — Server #95/#96; complete Agent + Server acceptance, restart, expiry and replay tests. The implementation is merged (Server #104; Agent #43/#44); the remaining gate is paired boundary/restart/replay/revocation evidence plus Setup signer activation and owner policy for offline trust age.
2. **Interrupted outcome semantics** — Agent issue #48; confirm Server accepts and audits `indeterminate`, then change execution-deadline/restart reporting without altering confirmed success/failure/cancellation.
3. **Staged certificate renewal** — Agent issue #47; wait for Server issue #106 to resolve DEC-003's customer-configurable renewal-window policy. Never hard-code a separate Agent 30-day window or cut over the active identity automatically.
4. **Operational qualification** — Force Cancel natural-completion/restart/offline races, final XML configuration, public WSS ingress, Server CRL protected distribution/runtime enforcement [Server #107](https://github.com/gitarman94/Euryphos/issues/107), and Debian 13/Proxmox deployment.
5. **Regression readiness** — cross-repository requirement-to-test inventory and regression gate are tracked in [Server issue #108](https://github.com/gitarman94/Euryphos/issues/108). Add regression coverage with every change; establish repeatable workflow/platform/recovery baselines before product tuning.
6. **Later milestones** — P0.4 first-class Instructions, general policy/update/release signature integration, then policy/check-in synchronization and scale/failure qualification.

This section supersedes the preceding historical notes that said PR #45 was still draft or CI-pending, that PR #46 had not merged, or that signed expiry was only an unintegrated primitive. Those notes describe earlier checkpoints, not current main.
