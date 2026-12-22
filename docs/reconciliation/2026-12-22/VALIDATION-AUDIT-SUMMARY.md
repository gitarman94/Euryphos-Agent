# Validation audit summary — 2026-12-22

These are transfer-origin validation records for the separate Agent runtime and heartbeat patches. They are not evidence of native Linux execution, live broker qualification, or product acceptance. Exact structured records are retained in `validation-runtime.json`, `validation-heartbeat.json`, `validation-combined.json`, and `validation-overlap.json`.

| Candidate | Windows focused | Windows full suite | Linux-target vet | Linux test binary | Heartbeat x100 |
|---|---:|---:|---:|---:|---:|
| Runtime patch only on Agent #89 | Pass | **Fail** — unchanged heartbeat test expects sequence progression | Pass | Cross-compile pass | Not run in this scope |
| Heartbeat patch only on Agent #89 | **Fail** — four broker-CA/TLS assertions and missing-state-key assertion | **Fail** — same five assertions | Pass | Cross-compile pass | Pass, 100/100, zero skips |
| Combined runtime + heartbeat on Agent #89 | Pass | Pass, 271 tests passed | Pass | Cross-compile pass | Pass, 100/100, zero skips |
| Both patches over Agent #87 overlap fixture | Pass | Pass, 236 tests passed | Pass | Cross-compile pass | Pass, 100/100, zero skips |

Additional recorded details:

- Runtime-only had 270 passing tests and one failure: `TestJobHeartbeatRenewsDeviceAndRunningClaimOverNATSOnly`. This reproduces why the heartbeat synchronization patch is independently required.
- Heartbeat-only had 238 passing tests and the five named failures listed in `validation-heartbeat.json`; the runtime patch is independently required.
- Combined and #87-overlap full suites had respectively 36 and 30 skips. The skipped set is recorded in the JSON audit. These are platform/fixture-dependent device certificate, renewal, CRL, mTLS and pinned-NATS scenarios; they are not counted as passes.
- The three heartbeat x100 checks completed with zero failures and zero skips. Linux checks were `go vet` and test-binary cross-compilation only, not native Linux execution.
- The test harness recorded the source tree unchanged. The Windows opened-handle/opposite-name security regression passed; a path-based inspection overlay failed the same two opposite-trust cases, demonstrating that the test detects the regression.
- The original transfer included full test event/log files. This repository retains their structured audit, result summaries, per-run evidence hash manifests and original separate patch artifacts. Machine-specific checkout paths were redacted from published evidence.

## Required validation before integration

1. Reapply runtime-only, heartbeat-only, combined and #87-overlap changes from the preserved patches against the exact current review baselines in separate clean worktrees.
2. Run focused/full/vet natively on Linux with readonly modules, then heartbeat x100.
3. Run Server + Agent against the pinned NATS version using the unpacked Agent package. All required live cases must execute without skips.
4. Obtain independent Windows owner/DACL and source review.
5. Resolve any differences with current Agent PRs #90/#91 and retirement PR #87; do not blindly overlay an earlier patch onto a newer head.

The current review surfaces remain Agent #90 (broker CA permissions), #91 (deterministic heartbeat), and #87 (HTTP compatibility retirement). This archive preserves the original patch versions and evidence context; it does not supersede those PRs.
