# Euryphos-Agent - Continuation Handoff

**Snapshot:** 2026-12-22. Diagnostic publication and GitHub Ubuntu execution
authorized; no merge, release, deployment or policy change. Canonical ordered
queue: Server docs/IMPLEMENTATION_BACKLOG.md; Server AGENTS.md applies.

## Single next action

Obtain independent review in dependency order: unchanged Server #196 / Agent #89,
then stacked Server #197, before separately authorized integration. Runtime/heartbeat
scopes remain separate. Scanner work still requires explicit license disposition
or approval/review of a complete exact-module/version alternative. Do not relax
DEC-086, omit packages, tidy dependencies or infer acceptance from older main CI.

## Exact source / validation

- Server-only serialization draft #197 `3997625ae059817fc6aa6c8944d90c77be50994a`
  is stacked on unchanged #196 and pins unchanged Agent #89. Protected CRL lock/tests
  and revoked-Master new-session regression retain the current receipt/restart
  lifecycle and #194/#87 boundaries. Exact-pair native run
  [51108012615](https://github.com/gitarman94/Euryphos/actions/runs/51108012615)
  passes: all 14 commands zero, six protected-store tests x10, four consumer tests
  x10, both focused/full suites/vet and four live tests plus Master new-session
  subtest without skips. Ordinary fixture/host skips are not qualification.
  Artifact 17567647621 verified against ZIP digest, 114 evidence hashes,
  package/unpacked manifests and unchanged-source records. ZIP SHA-256
  `f23470f693fc7c73481860f2320549e327a0e479d686ca7d38e2460e01d3b38b`;
  inner Agent tar `da91271cb5efff958c8bfe88fdfca1430db53a18d6ff32ce2de53e83a7afc3df`.
  Linux amd64/Go 1.27.5; expires 2027-01-21T16:23:42Z. **TEST CANDIDATE ONLY,
  NOT POLICY ACCEPTED, NOT A RELEASE.** No Agent product, module, freshness or
  established-session policy changes. Prior docs run 51103570414 passed at
  `2d16209a29d8a27dbe2608047f3d6acaeb9b9d12`.
  Durable [paired evidence](https://github.com/gitarman94/Euryphos-Agent/pull/89#issuecomment-7958675269).
- Agent #89 `36be92b7a42921eb3aa1e2a230e53aaaf18a06af`, Server #196
  `b75e6b7413416cd3cdb7975ab573b32c35330bf3`, both draft/open. Agent push
  51101283273 passes; [paired native run 51101299219](https://github.com/gitarman94/Euryphos/actions/runs/51101299219)
  passes: all 13 command exits zero, four new CRL tests x10, both focused/full
  suites and vet, four dedicated pinned-NATS tests without skips on Linux amd64 /
  Go 1.27.5. Ordinary suites skip fixture-dependent NATS/OpenSSH/host tests;
  this does not qualify hosts. Missing/future/signature-invalid consumer tests
  use surviving NATS-named support, not retired HTTP fixtures. Zero existing
  test removals (Server 737 -> 739, Agent 194 -> 195); receipt/restart tests and
  module files unchanged. Shared natsclient x10/vet passes locally; Linux test
  binaries cross-compile only. Windows CA/heartbeat failures remain separate.
  No Agent runtime/age/session/license change or acceptance of prior candidates.
  Source/evidence: `C:\Users\mlcopela\AppData\Local\Temp\1\euryphos-crl-consumers-20261222`.
  [Artifact 17566206500](https://github.com/gitarman94/Euryphos/actions/runs/51101299219/artifacts/17566206500)
  downloaded; 108 evidence hashes, package/unpacked manifests and unchanged-source
  checks verified. ZIP SHA-256
  `de9f7b6926d3cd4b002f54906add44160c058aa02411d5468b8ef25e46afcf39`;
  inner Agent tar `27d31af0c8c1197dee544a3cb8ba49667b5c3fd7ad5e229f8a396163156e8ffb`.
  Expires 2027-01-21T15:54:50Z. **TEST CANDIDATE ONLY, NOT POLICY ACCEPTED,
  NOT A RELEASE.** Actual unpacked binary exercised by Server lifecycle tests.
  All 24 Server / 6 Agent exact-head checks pass; independent reviews absent.
  Durable evidence: [Agent #89](https://github.com/gitarman94/Euryphos-Agent/pull/89#issuecomment-7957828770)
  and [Server #196](https://github.com/gitarman94/Euryphos/pull/196#issuecomment-7957828251).
- Main unchanged `23658c320f33d19acd055c323b9b533d9aa73e99`; #86 draft/open
  `0b7dd9741caf5547f2fc70eb64e50f69c0c93adc` still four successful/two failed
  checks. Original scanner/runtime worktrees and untracked implementation files
  preserved. Diagnostic branches are separate from integration/review approval.
- Baseline `7cecc5dd32edbe14a2b5b8a4fcb8be0ab977f2ba`, runtime-only
  `6aa60e7f3894427bf0524cd035f7942201801f7c`, heartbeat-only
  `ca14d860e0b9ef00a58b5090d1c45680a435b951`, combined
  `841454b88b40e9209044d7c8619ee93cda80ce76`: native Linux runs
  51093120057 / 51093165572 / 51093184086 / 51093203723 pass focused,
  heartbeat x100 each, full tests and vet. Ordinary exact-head CI passes.
- Windows runtime-only heartbeat reproduces 5/10 failures (sequence 1); combined
  synchronized test passes 100/100, 161.961 s. Windows PowerShell/CIM payload
  collection occurs before test override; 30 ms sleep is not a two-delivery
  completion guarantee. Preserve separate heartbeat review and runtime scope.
- Scanner `6bec6ee21c157b245c912d2753296029cee126a7`, run 51093224719:
  all regressions pass, reporting x3 included; both evaluator graphs fail on all
  three targets; authoritative gate still denies same 11 scanner modules.
- Pattern diagnosis `5b9a7d22cd033b88835c9101c0b5d052ef10b998`, run
  51094624203: all 39 Agent/88 scanner patterns attempted on each target;
  25/72 fail respectively. Retained missing-go.sum/readonly-go.mod/test-import
  errors, no dependency drift. Not a compliant alternative-scanner evaluation.
- Server CRL diagnostic `379b2bb1d06bb7fc78c0bc215285dafd722ebc7e` passes
  six CRL tests x10/full/vet on 51094470001; does not qualify Agent supply chain.

## Downloadable package - NOT POLICY ACCEPTED / NOT A RELEASE

[Run 51093424009](https://github.com/gitarman94/Euryphos/actions/runs/51093424009),
[artifact 17562116450](https://github.com/gitarman94/Euryphos/actions/runs/51093424009/artifacts/17562116450):
combined Agent source above, Linux amd64/Go 1.27.5, vcs.modified=false, internal
BUILD-INFO/SHA256SUMS. Actual unpacked Agent passes Server lifecycle/rotation;
both Agent pinned-NATS tests also pass, no live-run skips. Server head
`a65c9c927dd8d61f9865367505216119a4b357af`; NATS v2.15.3 checksum pinned.
ZIP SHA-256 `a915efce1d924a64a1e8da3197f510370fc532e2ac34d11eb0a4163b6f471df8`;
inner Agent tar `f143b8d34dc8f98bf1216a51373423dc699f5550d819c9b7853feb230bd1c80a`.
Expires 2027-01-21T15:19:19Z. Unsigned diagnostics, not eligible for A1 without
accepted scanner/package policy and review. No Windows device-mTLS parity claim.

## Remaining dependencies

W1/W2 -> complete Server #22 -> accepted Agent package + A1 -> A5 -> independent
source review -> production approval. No workstation/full-host results; W2 still
needs maintainer-approved observable transaction boundary/console procedure.
Independent owner/DACL/runtime/CRL review and freshness/session-policy decisions
remain external. Gate 0 OPEN, Gate 1 BLOCKED. NATS-only/SSH-free boundary and
approved transport/trust policy remain unchanged; no host trust/service changes.

Private report, hashes, Windows logs and review-only W2 proposal:
`C:\Users\mlcopela\AppData\Local\Temp\1\euryphos-native-20261222`.
2,992 downloaded evidence files hash-verified; expected core integration/host
skips explicitly audited, none unexpected. Frozen transfer checksum remains
`4f926d540b560d7ce314c8379089f3967f71f7cb6a0dab30930bc9e1fcb785eb`.
Canonical Server handoff has current continuation; evidence on owning issues/PRs.
