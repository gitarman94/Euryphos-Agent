# Euryphos Agent development instructions

Follow the cross-repository [Development Workflow](https://github.com/gitarman94/Euryphos/blob/main/docs/DEVELOPMENT_WORKFLOW.md). It is authoritative for delivery cadence, testing, documentation and source-comment style.

At each session start:
1. Verify live Agent and Server main heads and relevant PRs.
2. Read this file and the current [Agent Project Handoff](docs/PROJECT_HANDOFF.md).
3. Use the Server [Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md) as the single cross-repository work queue.
4. Read only the product/architecture references required by the selected item.

Complete coherent work end-to-end and produce an integrated build/package or other runnable result for owner evaluation. Focused tests and CI are developer checks, not the deliverable. Do not expand scope, split large tasks unnecessarily or repeat broad validation without cause.

Agent invariants: no SSH, no inbound management listener and no HTTPS management fallback; normal management traffic is outbound NATS WSS/TLS on TCP 443. Preserve the approved TLS/PQC, device identity and authorization rules in the Server [Crypto Transport Profile](https://github.com/gitarman94/Euryphos/blob/main/docs/CRYPTO_TRANSPORT_PROFILE.md).

Keep this handoff short. Product behavior belongs in [README](README.md); cross-repository decisions and pending work belong in the Server repository.
