# Euryphos Agent — Project Handoff

**Updated:** 2026-12-30  
**Reviewed Agent code baseline:** `cac3b073c716fa82346a267fe6e4a4790ab4a3e4`  
**Reviewed Server source baseline:** `9ad29e38848713f03b6fca207091f112bfd9dbf5`

The Server's current alpha increment adds terminal-to-browser copy/paste for its temporary public Setup root CA. Remote Setup prints the public PEM block and its DER SHA-256 fingerprint; the operator imports only the matching CA for TLS server authentication. This trust bootstrap does not require SSH/scp; SSH is initiated by the infrastructure-hosted Setup controller to target infrastructure servers. The administrator's browser workstation is never an SSH endpoint. The 256-bit URL-fragment Setup session token and TLS certificate validation remain required.

The previously published Server Setup alpha remains linked for provenance: [public GitHub prerelease](https://github.com/gitarman94/Euryphos/releases/tag/setup-alpha-8a5edc7f0d55): [direct download](https://github.com/gitarman94/Euryphos/releases/download/setup-alpha-8a5edc7f0d55/euryphos-setup-test-candidate.zip), [SHA-256 manifest](https://github.com/gitarman94/Euryphos/releases/download/setup-alpha-8a5edc7f0d55/euryphos-setup-test-candidate-SHA256SUMS.txt). Binary source pin `8a5edc7f0d553ba5ecc8160054051beeffa8f991`; release ZIP digest `47a916a66cf213a854564417ca27459126df0d73661b0f5be27558ae4d61bcc4`; Linux amd64 executable digest `0b656d8bb7b2ca52fac75cd2bd1ecb0aee9684e67f59a62c9d03490c387c2f0f`. Server exact-source validation [#52783804632](https://github.com/gitarman94/Euryphos/actions/runs/52783804632) passed all jobs, including Go/vet, supply chain, Chromium ML-DSA trust, hybrid/composite SSH and Debian 13/systemd first-install, Setup-over-SSH and SSH-loss recovery. This bundle predates the infrastructure-controller SSH correction in Server PR #209 and must not be used for remote installation or certificate-flow testing until a replacement is published. Full-system host qualification remains pending. The Agent product-code baseline remains unchanged; this increment makes no Agent runtime or transport changes.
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
