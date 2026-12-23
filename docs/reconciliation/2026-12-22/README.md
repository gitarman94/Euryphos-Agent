# Agent reconciliation evidence — 2026-12-22

This directory preserves the independently reviewable runtime and heartbeat patches and the local validation audit from the supplied reconciliation transfer. It is historical engineering evidence, not a release, acceptance record, or authorization to merge.

## Exact source and patch records

- Runtime patch: `agent-runtime.patch`, SHA-256 `133bc10a5821fe12ce94d1a51439737a58da5af4b1e0db96183009b6a9a9786c`.
- Heartbeat patch: `agent-heartbeat.patch`, SHA-256 `e4b61c85b07222b53ca83eff9b5150f00bd22a7b496de85b0ff6d69fd34861a0`.
- Both patches were prepared against Agent #89 `36be92b7a42921eb3aa1e2a230e53aaaf18a06af`; the overlap fixture used Agent #87 `4e5dbd6a35e71d60ac8c928ad1b9d134d390c26e`.
- Reconciliation records state that both patches reproduced on #89 and applied independently to #87. They are preserved as separate artifacts; do not apply them blindly to a newer branch.

The runtime patch is an earlier scoped candidate. The current Agent [PR #90](https://github.com/gitarman94/Euryphos-Agent/pull/90) adds stronger Unix owner checks and further tests. The heartbeat regression is represented in [PR #91](https://github.com/gitarman94/Euryphos-Agent/pull/91). Those PRs remain the current GitHub review surfaces; this archive prevents loss of the original patch/evidence context.

## Validation record and limits

- The transfer's Windows/amd64 validation used Go 1.27.5 and readonly/offline modules.
- Combined and #87-overlap Windows focused/full/vet checks passed; heartbeat repetition passed 100/100.
- The Windows audit is separate from four native Linux amd64 fixture runs recorded in `AGENT-PROJECT-HANDOFF-TRANSFER.md`: baseline run 51093120057, runtime-only 51093165572, heartbeat-only 51093184086, and combined 51093203723. The handoff records focused/full/vet and heartbeat x100 passing for each fixture.
- Platform/fixture-dependent CRL, renewal and live-NATS scenarios were skipped in ordinary Windows suites. This does not qualify those scenarios.
- A separate combined Agent package candidate run 51093424009 / artifact 17562116450 records Server lifecycle/rotation and both Agent pinned-NATS tests passing without live-run skips against NATS 2.15.3. This is unsigned diagnostic output, not a policy-approved release, installed-host acceptance or independent review; verify its source and archive hashes before reuse.
- Local Windows owner/DACL review and independent source review remain outstanding.
- The machine-specific absolute paths from the source transfer have been redacted in the preserved audit record.

See [RECONCILIATION.md](RECONCILIATION.md), [AGENT-PROJECT-HANDOFF-TRANSFER.md](AGENT-PROJECT-HANDOFF-TRANSFER.md), [VALIDATION-AUDIT.json](VALIDATION-AUDIT.json), and the per-scope result/hash records. The patches do not change license policy, transport architecture, identity or release state.


## Preserved validation artifacts

- `VALIDATION-AUDIT-SUMMARY.md`: outcome matrix and limits.
- `validation-runtime.json`, `validation-heartbeat.json`, `validation-combined.json`, `validation-overlap.json`: per-copy structured validation audit, including failed tests and skips.
- `evidence-combined-RESULT.json`, `evidence-heartbeat-RESULT.json`, `evidence-overlap-RESULT.json`: concise outcomes.
- Corresponding `evidence-*-SHA256.json`: checksums for the original run evidence files.
- `ORIGINAL-CANDIDATE-HASHES.json`: hashes of the nine transferred source files with machine-specific absolute paths removed.
- `TRANSFER-VALIDATION.json`: transfer-level validation/approval record.
- `agent-runtime.patch` and `agent-heartbeat.patch`: original separate source patches.

The raw Git metadata, duplicate full repository checkouts, and CRLF-only copies were not imported as source because they are not product changes and contain machine-specific paths. Their substantive changed files are represented by the exact patches and candidate source hashes above.


See [PRESERVATION-GAP-REGISTER.md](PRESERVATION-GAP-REGISTER.md) for the exact current list of uploaded items and omissions.

## Preservation boundary — important

This PR retains the original separate runtime/heartbeat patches and structured
summaries/hashes, plus the original Agent-specific handoff. It is **not** a
byte-for-byte publication of the entire transfer ZIP. Raw per-test event streams,
all full stdout/stderr logs, the original top-level live-state JSON records,
the complete session-artifact manifest, and the PowerShell fixture/validation
tools are not yet present in this PR. Their omission is explicit so a passing
summary is not mistaken for the complete source evidence set. The ZIP's
source variants and exact changed docs are reconciled in the Server PR #195
records; no duplicate Git metadata or machine-specific local paths are imported.
