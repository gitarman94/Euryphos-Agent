# Euryphos Agent — Project Handoff

**Updated:** 2026-12-30  
**Reviewed Agent code baseline:** `a5498e440870d3c3e855d3ec470e47c92f06dc66`  
**Reviewed Server product-code baseline:** `07ec85d07645300012ea868a1ae81b2669b07110`

Server PR [#209](https://github.com/gitarman94/Euryphos/pull/209) is merged into `main` as `2ce7282427a28d987e7798d30f6ae8cfd70fa7fc`. Setup now runs on the infrastructure controller and originates SSH to target infrastructure servers; the administrator workstation is browser-only and is never an SSH endpoint. Setup creates an ephemeral composite ML-DSA-44/Ed25519 SSH client keypair in controller process memory and exposes only its public key. The operator obtains a short-lived User CA-signed composite SSH user certificate and submits only that certificate and the User CA public key through the authenticated browser UI. Password SSH authentication is disabled in this alpha; the target must already trust the User CA public key through `TrustedUserCAKeys`, and first-use host identity is approved by out-of-band fingerprint. This flow is part of the current unsigned disposable alpha candidate. The separate browser HTTPS trust bootstrap remains: Setup prints its temporary public ML-DSA root and DER SHA-256 fingerprint for workstation-local copy/paste/import. That trust bootstrap does not require SSH/scp. The 256-bit URL-fragment Setup session token and TLS certificate validation remain required.

The current Server Setup candidate is publicly available as an unsigned disposable alpha: [direct download](https://github.com/gitarman94/Euryphos/releases/download/setup-alpha-07ec85d07645/euryphos-setup-test-candidate.zip), [public prerelease](https://github.com/gitarman94/Euryphos/releases/tag/setup-alpha-07ec85d07645), and [SHA-256 manifest](https://github.com/gitarman94/Euryphos/releases/download/setup-alpha-07ec85d07645/euryphos-setup-test-candidate-SHA256SUMS.txt). It is source-pinned to `07ec85d07645300012ea868a1ae81b2669b07110`; public ZIP SHA-256 `3a44279eb04a18a040f1079b81a7b5d01db6ec6ecd2bee4c8e52acb321c983f2`; Linux amd64 executable SHA-256 `a8f45b714d413071aab062ad5448856dfc3f0d9da76f27db647da47e9b9020c8`. Server exact-source Go validation [#52839179621](https://github.com/gitarman94/Euryphos/actions/runs/52839179621) passed all 41 validation steps, including browser trust, hybrid/composite OpenSSH 10.6p1 interoperability, Debian 13/systemd first-install, actual Setup-over-SSH and injected SSH-loss/read-only recovery. Paired NATS/Agent lifecycle [#52839179574](https://github.com/gitarman94/Euryphos/actions/runs/52839179574) passed. The previous `setup-alpha-8a5edc7f0d55` candidate is superseded and must not be used for remote installation. These are hosted CI/container results, not full-system VM qualification. The Agent product-code baseline remains unchanged; this Server increment makes no Agent runtime or transport changes.
## Current role and boundaries

The Agent is a separate endpoint service. Its supported management path is outbound authenticated NATS WSS/TLS on TCP 443. It has no inbound management listener, SSH capability or HTTPS management fallback. Server Setup runs on an infrastructure controller; the administrator's browser is only its configuration interface. Setup SSH originates from that controller to infrastructure target servers. The browser workstation is not an SSH endpoint, and Agents never receive SSH credentials or trust material.

Linux has the device-certificate-authenticated NATS session path. Windows builds and has protected local state, but Windows device-certificate/mTLS runtime support is not complete; do not infer parity from cross-compilation. macOS is deferred.

## Current cross-repository priority

The Server single-node install/alpha is first. Use the Server [Project Handoff](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md) and [Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) as canonical delivery order. Server #22 must pass full Debian 13/systemd/SELinux-Enforcing host qualification before Agent enrollment under Server #53.

Do not advance the paired NATS-only legacy transport retirement work (Server #194 / Agent #87) ahead of that dependency. Do not accept an Agent package for #53/release until the license disposition in Agent #97 is resolved without weakening DEC-086.

## Open Agent PRs

These are drafts, not merged work; verify their live heads and CI before acting:

- [#86](https://github.com/gitarman94/Euryphos-Agent/pull/86) — license inventory enforcement.
- [#87](https://github.com/gitarman94/Euryphos-Agent/pull/87) — retire HTTPS compatibility paths; downstream of Server #22/#53.
- [#90](https://github.com/gitarman94/Euryphos-Agent/pull/90) — broker CA trust permissions.
- [#91](https://github.com/gitarman94/Euryphos-Agent/pull/91) — NATS heartbeat test synchronization.
- [#97](https://github.com/gitarman94/Euryphos-Agent/pull/97) — dependency license SBOM discovery; disposition still blocks accepted Agent packaging.
- [#99](https://github.com/gitarman94/Euryphos-Agent/pull/99) — negotiated hybrid TLS for Agent NATS sessions; Gate 1 remains downstream of Gate 0.
- [#101](https://github.com/gitarman94/Euryphos-Agent/pull/101) and [#102](https://github.com/gitarman94/Euryphos-Agent/pull/102) — draft continuation/test work for the Server CRL-session enforcement and legacy HTTP mTLS path; not prerequisites for the Server-only Debian 13 alpha.

## Canonical references

- [Agent README](../README.md) — product behavior, supported platform state and current implementation.
- [Server Development Workflow](https://github.com/gitarman94/Euryphos/blob/main/docs/DEVELOPMENT_WORKFLOW.md) — owner-required delivery and comment rules.
- [Server Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) — the only cross-repository pending-work queue.
- [Server Crypto Transport Profile](https://github.com/gitarman94/Euryphos/blob/main/docs/CRYPTO_TRANSPORT_PROFILE.md) — cross-repository TLS/PQC/SSH requirements.
