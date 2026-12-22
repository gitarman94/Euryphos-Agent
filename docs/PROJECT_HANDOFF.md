# Euryphos-Agent — Continuation Handoff

**Snapshot:** 2026-12-22. Server [AGENTS.md](https://github.com/gitarman94/Euryphos/blob/main/AGENTS.md),
[Project Handoff](https://github.com/gitarman94/Euryphos/blob/main/docs/PROJECT_HANDOFF.md)
and [Implementation Backlog](https://github.com/gitarman94/Euryphos/blob/main/docs/IMPLEMENTATION_BACKLOG.md)
are the canonical cross-repository continuation references.

## Authoritative main and review order

- Agent `main`: `23658c320f33d19acd055c323b9b533d9aa73e99`.
- Server `main`: `3afa20d6990912974ea238c84631ff9496ef8629`.
- Next action: independent review of Server [#196](https://github.com/gitarman94/Euryphos/pull/196)
  paired with Agent [#89](https://github.com/gitarman94/Euryphos-Agent/pull/89),
  then Server [#197](https://github.com/gitarman94/Euryphos/pull/197), followed by
  the separate Agent [#90](https://github.com/gitarman94/Euryphos-Agent/pull/90)
  runtime and [#91](https://github.com/gitarman94/Euryphos-Agent/pull/91) heartbeat
  reviews. These remain draft/open; no independent review or merge is claimed.

## Current Agent candidates

- **CRL consumer tests — Agent #89:** exact head
  `36be92b7a42921eb3aa1e2a230e53aaaf18a06af`, paired with Server #196
  `b75e6b7413416cd3cdb7975ab573b32c35330bf3`. Exact native pair run
  [51101299219](https://github.com/gitarman94/Euryphos/actions/runs/51101299219)
  passed on Linux amd64 / Go 1.27.5: focused CRL cases x10, both full suites,
  vet and four dedicated pinned-NATS tests without skips. Existing receipt and
  restart coverage remains. No freshness or established-session policy change.
- **Broker CA owner/DACL validation — Agent #90:** exact head
  `eebe63c4cf4b148136888aaf69b114a12226a507`. Unix requires the CA bundle to
  be owned by root or the effective Agent UID, rejects unverifiable owner
  metadata, and retains group/world-writable rejection. Windows validates the
  opened file handle's owner/DACL and rejects untrusted explicit/inherited
  write/control ACEs, null/missing DACLs, malformed/unsupported ACEs and
  missing-reader identity. Tests include SYSTEM/Administrators owner positives,
  no state-key/database mutation and duplicated-handle/opposite-name cases.
  Exact-head #90 passed all 6/6 checks, including Go tests, real pinned-NATS,
  vet, Linux/Windows/macOS builds, package assembly, Windows DACL/missing-key
  regression, process-tree and supply-chain:
  [run 51134242063](https://github.com/gitarman94/Euryphos-Agent/actions/runs/51134242063).
  Independent security review and #87 semantic overlap review remain required.
- **Heartbeat completion test — Agent #91:** exact head
  `2ca9699a8e3e366b83e9edf4344bf9473f26029b`. Test-only change waits for two
  delivered device/running-claim heartbeats with a bounded timeout, retains
  identity/sequence/NATS-only/no-HTTP assertions and joins the worker before
  inspecting state. Native Linux x100/full-suite/vet passed; all 6/6 exact-head
  checks passed, including pinned-NATS, vet, builds/package, process-tree and
  supply-chain [run 51132825992](https://github.com/gitarman94/Euryphos-Agent/actions/runs/51132825992).
  Test-maintainer review and #87 semantic overlap review remain required.

## Downstream overlap and scanner boundary

- Agent #87 / Server #194 remain the paired NATS-only legacy transport cleanup.
  #90 overlaps test/workflow files and #91 overlaps `cycle_test.go`; the patches
  apply cleanly to the #87 head, but semantic reconciliation and review are
  still required. Keep #87/#194 behind Server workstation W1/W2, #22, then #53.
- Agent #86 remains draft/open and fails strict DEC-086 license scanning with
  ten MPL-2.0 and one BSD-2-Clause-Views scanner-tool findings. Diagnostic
  alternative-scanner work has not produced a complete accepted inventory.
  Do not add ignores/allowances, change dependencies, or weaken license policy.

## Product and qualification boundaries

The Agent remains SSH-free and uses outbound authenticated NATS WSS/TLS on
TCP 443. No Agent HTTPS fallback, inbound management listener, SSH credentials
or host trust material. TLS 1.3 hybrid-PQC is required; no classical fallback.

Server-side owner workstation trust/restart, full Debian 13/systemd with
SELinux Enforcing under issue #22, then separate-host Agent qualification under
issue #53 remain outstanding. Complete #22 before #53. Server issue #107 still
requires owner decisions for CRL freshness and established-session revocation.
Gate 0 remains OPEN; Gate 1 remains BLOCKED. No release, host acceptance or
production readiness is claimed by PR checks or diagnostic runs.
