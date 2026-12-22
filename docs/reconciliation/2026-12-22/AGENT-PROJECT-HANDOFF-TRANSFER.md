# Euryphos-Agent — Continuation Handoff (transfer snapshot)

**Snapshot:** 2026-12-22. This is the Agent-specific handoff as captured in the supplied ZIP, preserved as historical evidence. The current Server `docs/PROJECT_HANDOFF.md` and backlog are authoritative for task ordering. Refresh current GitHub heads, PRs, checks and approvals before acting.

The local Windows checkout path and private temp path from the source were removed. The source checkout was at Agent main `23658c320f33d19acd055c323b9b533d9aa73e99` plus a separate scanner-worktree dirty state; do not reset or merge scanner history to carry runtime/heartbeat changes.

## Single next action at transfer

Obtain independent CRL review: Server #196 / Agent #89, then stacked Server #197,
before separately authorized integration. Independently run exact-patch native
Linux focused/full/vet and heartbeat x100, then paired pinned-NATS/package tests.
Keep runtime and heartbeat review separate. Scanner work still needs explicit
license disposition or approval of a complete exact-module/version alternative;
do not relax DEC-086, omit packages, tidy dependencies or infer acceptance from CI.

## Exact source / validation at transfer

- Agent #89 `36be92b7a42921eb3aa1e2a230e53aaaf18a06af`, Server #196
  `b75e6b7413416cd3cdb7975ab573b32c35330bf3`, stacked Server #197
  `3997625ae059817fc6aa6c8944d90c77be50994a`: draft/open, 6/24/24 checks pass,
  zero reviews. Existing #197 exact-pair evidence run 51108012615/artifact
  17567647621 is a test candidate only, not a release.
- Runtime/heartbeat reconciliation was local at this snapshot. #87 overlap
  was a separate fixture, not #87/#89 combined integration. Windows
  combined/overlap focused/full/vet pass; heartbeat-only/combined/overlap x100
  each pass without skips/failures. Isolated known runtime/heartbeat failures
  remain recorded. All four pass Linux-target vet/compile, not native Linux.
  Opened-handle regression passes and detects path-based inspection via overlay.
- Docs head `fbf79e23a3fbe38990378b88383b6f43b8092572`, run 51109371098 passed.
  Server #195 `c03353974df78b1be5b7009e1a5a3bed12ee61c3`: push passed;
  PR run 51109365921 cancelled, not passed. These checks do not validate
  subsequent uncommitted documentation edits.
- Agent main unchanged `23658c320f33d19acd055c323b9b533d9aa73e99`; scanner
  #86 draft/open `0b7dd9741caf5547f2fc70eb64e50f69c0c93adc` had four successful
  and two failed checks. Original scanner/runtime worktrees and untracked
  implementation files were preserved. Diagnostic branches are separate from
  integration/review approval.

## Native Linux validation recorded in the transfer

Four exact detached Agent fixtures on Go 1.27.5 / Linux amd64 passed focused,
heartbeat x100, full tests and vet:

| Fixture | Exact candidate commit | Native Linux run |
|---|---|---|
| Baseline | `7cecc5dd32edbe14a2b5b8a4fcb8be0ab977f2ba` | 51093120057 |
| Runtime-only | `6aa60e7f3894427bf0524cd035f7942201801f7c` | 51093165572 |
| Heartbeat-only | `ca14d860e0b9ef00a58b5090d1c45680a435b951` | 51093184086 |
| Combined | `841454b88b40e9209044d7c8619ee93cda80ce76` | 51093203723 |

These native Linux runs are distinct from the Windows-only transfer audit
summarized in Agent #94. Both sets must remain visible; do not collapse them
into a single result table or claim all source variants were validated on both
platforms. Exact commands, logs and artifacts belong to their owning runs and
the portable handoff evidence.

Windows runtime-only heartbeat repeated testing reproduced sequence-one
failures in 5/10 attempts; the combined synchronized test passed 100/100 in
161.961 seconds. PowerShell/CIM payload collection occurs before test override;
30 ms sleep is not a two-delivery completion guarantee. Preserve the separate
heartbeat review and runtime scope.

## Scanner diagnostics recorded at transfer

- Scanner candidate `6bec6ee21c157b245c912d2753296029cee126a7`, run
  51093224719: all regressions pass, reporting x3 included; both evaluator
  graphs fail on all three targets; authoritative gate still denies the same
  11 scanner modules.
- Module-pattern diagnosis `5b9a7d22cd033b88835c9101c0b5d052ef10b998`, run
  51094624203: all 39 Agent / 88 scanner patterns attempted on each target;
  25 / 72 fail respectively. Retained missing-go.sum/readonly-go.mod/test-import
  errors; no dependency drift. This is not a compliant alternative-scanner
  evaluation.
- Server CRL diagnostic `379b2bb1d06bb7fc78c0bc215285dafd722ebc7e` passes six
  CRL tests x10/full/vet on run 51094470001; it does not qualify Agent
  supply-chain policy.

## Downloadable package — not policy accepted / not a release

[Run 51093424009](https://github.com/gitarman94/Euryphos/actions/runs/51093424009),
[artifact 17562116450](https://github.com/gitarman94/Euryphos/actions/runs/51093424009/artifacts/17562116450):
combined Agent source above, Linux amd64 / Go 1.27.5, `vcs.modified=false`,
internal BUILD-INFO/SHA256SUMS. Actual unpacked Agent passes Server lifecycle/
rotation; both Agent pinned-NATS tests also pass, with no live-run skips. Server
head `a65c9c927dd8d61f9865367505216119a4b357af`; NATS v2.15.3 checksum pinned.
ZIP SHA-256 `a915efce1d924a64a1e8da3197f510370fc532e2ac34d11eb0a4163b6f471df8`;
inner Agent tar `f143b8d34dc8f98bf1216a51373423dc699f5550d819c9b7853feb230bd1c80a`.
Expires 2027-01-21T15:19:19Z. Unsigned diagnostics, not eligible for A1
without accepted scanner/package policy and review. No Windows device-mTLS
parity claim.

## Remaining dependencies

W1/W2 → complete Server #22 → accepted Agent package + A1 → A5 → independent
source review → production approval. No workstation/full-host results; W2 still
needs maintainer-approved observable transaction boundary/console procedure.
Independent owner/DACL/runtime/CRL review and freshness/session-policy decisions
remain external. Gate 0 OPEN, Gate 1 BLOCKED. NATS-only/SSH-free boundary and
approved transport/trust policy remain unchanged; no host trust/service changes.

The original report, hashes and Windows evidence reside in the transfer's
private evidence set. The public patch/audit archive in Agent #94 is a selected
and sanitized subset, not a byte-for-byte copy of the entire private evidence
set.
