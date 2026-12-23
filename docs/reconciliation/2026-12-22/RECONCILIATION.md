# Agent runtime / heartbeat reconciliation

Local development evidence from 2026-12-22. No merge, deployment, release, policy acceptance, independent approval or host qualification is implied.

## Exact sources and separate patches

- Runtime and heartbeat patches are separate and self-contained on Agent #89 `36be92b7a42921eb3aa1e2a230e53aaaf18a06af`.
- A distinct overlap fixture used Agent #87 `4e5dbd6a35e71d60ac8c928ad1b9d134d390c26e`; it is not a combined #87/#89 integration claim.
- Runtime patch SHA-256: `133bc10a5821fe12ce94d1a51439737a58da5af4b1e0db96183009b6a9a9786c`. Eight paths, including the four permission files and focused Windows CI hunk. Preserves opened-object security descriptor inspection, trusted reader/SYSTEM/Administrators ownership, explicit/inherited untrusted-write rejection, Unix writable-bit rejection, and missing-key no-mutation checks. Adds SYSTEM/Administrators owner positives, missing-reader rejection and an actual duplicated-handle/opposite-name regression. Original runtime code is carried unchanged; additional source changes are regression coverage.
- Heartbeat patch SHA-256: `e4b61c85b07222b53ca83eff9b5150f00bd22a7b496de85b0ff6d69fd34861a0`. One file, `cmd/euryphos-agent/cycle_test.go`: waits for two delivered device/claim heartbeats, increasing sequence, pending/claim identity, five-second completion deadline, no HTTP and joined worker. No production heartbeat behavior change.
- The source transfer recorded 9/9 canonical Git file contents matching on the reconstructed #89 candidate. It records both patches applying cleanly to #87, retaining HTTP-retirement changes. Module files, CRL/receipt/restart/renewal/rotation production code and original dirty worktrees were preserved during that local reconciliation.

## Validation

Go 1.27.5 Windows/amd64, `GOFLAGS=-mod=readonly`, `GOWORK=off`, `GOTOOLCHAIN=local`, `GOPROXY=off`, `CGO_ENABLED=0`.

| Copy | Focused Windows | Full Windows | Windows vet | Heartbeat x100 | Linux-target vet / compile |
|---|---|---|---|---|---|
| Runtime-only on #89 | pass | expected unchanged heartbeat sequence-1 failure | pass | not included | pass / pass |
| Heartbeat-only on #89 | known four CA-mode and missing-key assertion failures | same five known failures | pass | 100/100 pass | pass / pass |
| Combined on #89 | pass | pass | pass | 100/100 pass | pass / pass |
| Both patches on #87 | pass | pass | pass | 100/100 pass | pass / pass |

Repetition runs recorded zero skips/failures and successful package completion. Full-suite counts: runtime 270/36 passes/skips; heartbeat 238/36; combined 271/36; #87 overlap 236/30. Exact failures and skipped test names are retained in `VALIDATION-AUDIT.json`.

The opened-handle regression passed on runtime-containing copies. A source overlay replacing handle inspection with name inspection failed both opposite-trust subtests as intended; source was not changed by that negative check.

**Not done:** no fresh native Linux execution or packaged live-broker validation for these two patches. Cross-compilation is not execution. Platform-dependent device identity/CRL/renewal and fixture-dependent live-NATS tests remained skipped in the ordinary Windows suites.

## Required follow-up

1. Run exact-patch native Linux focused/full/vet and heartbeat x100 on an authorized executor.
2. Run paired pinned-NATS and package tests with the unpacked Agent; required live tests must execute without skips.
3. Obtain independent Windows owner/DACL review and independent source review.
4. Reconcile exact source overlap with Agent #87/#89 and current PRs #90/#91 before integration.

Do not use this archive as authority to bypass current GitHub PR review, dependency order, owner decisions or product acceptance gates.
