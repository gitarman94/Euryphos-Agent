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
- Linux-target vet and test-binary cross-compilation passed, but those are not native Linux execution.
- Platform/fixture-dependent CRL, renewal and live-NATS scenarios were skipped in ordinary Windows suites. This does not qualify those scenarios.
- Native Linux focused/full/vet and paired pinned-NATS/package validation remained outstanding in the transfer.
- Local Windows owner/DACL review and independent source review remain outstanding.
- The machine-specific absolute paths from the source transfer have been redacted in the preserved audit record.

See [RECONCILIATION.md](RECONCILIATION.md), [VALIDATION-AUDIT.json](VALIDATION-AUDIT.json), and the per-scope result/hash records. The patches do not change license policy, transport architecture, identity or release state.


## Preserved validation artifacts

- `VALIDATION-AUDIT-SUMMARY.md`: outcome matrix and limits.
- `validation-runtime.json`, `validation-heartbeat.json`, `validation-combined.json`, `validation-overlap.json`: per-copy structured validation audit, including failed tests and skips.
- `evidence-combined-RESULT.json`, `evidence-heartbeat-RESULT.json`, `evidence-overlap-RESULT.json`: concise outcomes.
- Corresponding `evidence-*-SHA256.json`: checksums for the original run evidence files.
- `ORIGINAL-CANDIDATE-HASHES.json`: hashes of the nine transferred source files with machine-specific absolute paths removed.
- `TRANSFER-VALIDATION.json`: transfer-level validation/approval record.
- `agent-runtime.patch` and `agent-heartbeat.patch`: original separate source patches.

The raw Git metadata, duplicate full repository checkouts, and CRLF-only copies were not imported as source because they are not product changes and contain machine-specific paths. Their substantive changed files are represented by the exact patches and candidate source hashes above.
