# Euryphos Agent — Project Handoff

**Updated:** 2026-12-30  
**Reviewed Agent code baseline:** `cac3b073c716fa82346a267fe6e4a4790ab4a3e4`  
**Reviewed Server code baseline:** `1c568729a386fab868159cb794a9138cb6209157`

The Server's current alpha increment adds terminal-to-browser copy/paste for its temporary public Setup root CA. The remote Setup terminal prints the public PEM block and its DER SHA-256 fingerprint; the operator imports only the matching CA for TLS server authentication. The trust bootstrap does not depend on SSH/scp, while the existing verified SSH session remains the separate Setup-to-Server administration channel. The 256-bit URL-fragment Setup session token and TLS certificate validation remain required. Exact-head Server Go validation [#52780951591](https://github.com/gitarman94/Euryphos/actions/runs/52780951591) is pending; the source-pinned candidate and Debian 13 container evidence will be linked from the Server [Project Handoff](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md) when available. The Agent product-code baseline remains unchanged; this increment makes no Agent runtime or transport changes.

## Current role and boundaries

The Agent is a separate endpoint service. Its supported management path is outbound authenticated NATS WSS/TLS on TCP 443. It has no inbound management listener, SSH capability or HTTPS management fallback. Server Setup SSH applies only to administrator-workstation-to-Server operations.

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
