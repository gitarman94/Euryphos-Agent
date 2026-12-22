# Preservation gap register — 2026-12-22 ZIP

**Status: INCOMPLETE.** This PR is a selected evidence subset, not a full byte-for-byte copy of the supplied transfer. The previous statement that no substantive progress was left out was incorrect.

## Source archive identity and durable artifact

Outer `github.zip`: SHA-256 `f79ec45c0111f5418eef0652a47dc37835415917f09a5ca23d2549699a7f52de`.
Embedded `Euryphos-Handoff-20261222.zip`: SHA-256 `6788dff3c5ef78978d101e85ab76da9530ad881f3cf7455ea11c723c99e37f27`.
Inner transfer contains 132 raw evidence files, 18 changed-source snapshots and 9 validation-tool/overlay records.

A sanitized local archive was built: `euryphos-handoff-preserved-20261222.tar.xz`, SHA-256 `fb5d3721e949ba8569a1d1e0768d8dc6c76dedb7315407c8518d6e6865674481`, 255 entries / 3,299,895 uncompressed bytes. It passed a scan for the source workstation username, employer name and absolute Windows user path. **The archive is not yet in GitHub.**

## Already in this PR

- Original separate `agent-runtime.patch` and `agent-heartbeat.patch`, with original SHA-256 hashes.
- Structured Windows validation audit JSON, summary, results, selected source/evidence hashes and reconciliation notes.
- Sanitized Agent-specific handoff including native Linux baseline/runtime-only/heartbeat-only/combined runs and the checksum-pinned Agent package / NATS candidate evidence.
- Original patch bases and relationship to Agent #87/#89, plus links to current implementation PRs #90/#91.
- README now distinguishes the selected archive from complete source/evidence preservation.
- The unique broker-CA OS adapter/test files and corresponding shared loader, state-journal regression and native Windows CI changes from the separate `Euryphos-Agent-Windows` worktree are consolidated in canonical Agent PR [#90](https://github.com/gitarman94/Euryphos-Agent/pull/90). PR #90 includes additional Unix service-identity/root ownership checks and stronger Windows opened-handle/DACL regressions. The implementation lives in this single Agent repository: common runtime/transport code stays shared; build-tagged files contain only Unix/Windows filesystem-security primitives. Do not copy the stale Windows worktree over current Agent source or create a separate OS-specific Agent tree. The temporary duplicate PR [#95](https://github.com/gitarman94/Euryphos-Agent/pull/95) was closed unmerged in favor of #90. PR #90 remains draft pending fresh exact-head Linux/Windows tests and independent review.

## Still absent as original repository files

1. The full 132 raw evidence files: complete focused/full/vet logs, test-event streams, heartbeat x100 stdout, source-before/source-after JSON, exact process/exit records, and raw evidence manifests. Some scanner reports exist as Actions artifacts, but not the complete source bundle.
2. All nine original validation-tool records: `Verify-Handoff.ps1`, `validate.ps1`, `finish-validation.ps1`, interrupted-process manifest, opened-handle overlay source/result/command/exit/stdout/stderr, and associated metadata.
3. All 18 runtime/heartbeat/overlap source snapshot files as exact original snapshots. Their implementation is represented by separate patches and selected hashes, but not every complete snapshot file is individually committed.
4. The full `Euryphos-Agent-Windows/docs/PROJECT_HANDOFF.md` (99,611 bytes). The smaller `AGENT-PROJECT-HANDOFF-TRANSFER.md` in this PR is a redacted summary, not a lossless copy.
5. Original top-level `FINAL-LIVE-STATE.json`, `TRANSFER-LIVE-STATE.json`, `SESSION-ARTIFACTS.sha256.json`, original `SHA256SUMS.json`, `VALIDATION-AUDIT.json`, and all before-edit handoff/backlog snapshots. Selected summaries/derived manifests are present, but not every original record.
6. The sanitized `tar.xz` bundle described above has not been uploaded.

## Completion required

Publish and re-download/hash-verify the sanitized archive in this PR (or another durable GitHub location); commit relevant validation scripts and text manifests; map every original source snapshot to either an exact GitHub file or a verified patch/base reconstruction; preserve the full Windows handoff or a reviewed checksummed lossless replacement; reconcile superseded before-edit documents without silently discarding unique decisions. No blind branch overlay.

No merge, independent approval, DEC-086 disposition, host acceptance or release authorization is implied.
