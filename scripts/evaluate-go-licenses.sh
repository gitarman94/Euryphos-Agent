#!/usr/bin/env bash
# Diagnostic-only evaluation of google/go-licenses v2.0.1 under DEC-086.
# This does not replace Syft/Grant, create an approved SBOM, or authorize a
# license exception. All candidate failures remain visible in the artifact.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUTPUT_DIR="${OUTPUT_DIR:-${ROOT}/artifacts/go-licenses-evaluation}"
TOOLS_DIR="${OUTPUT_DIR}/tools"
REPORTS_DIR="${OUTPUT_DIR}/reports"
mkdir -p "$TOOLS_DIR" "$REPORTS_DIR"

command -v go >/dev/null || { echo "go is required" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GOBIN="$TOOLS_DIR/bin"
mkdir -p "$GOBIN"

SCANNER_MODULE="github.com/google/go-licenses/v2"
SCANNER_VERSION="v2.0.1"
SCANNER_BIN="${GOBIN}/go-licenses"
PROJECT_GOMODCACHE="$(go env GOMODCACHE)"
SCANNER_GOMODCACHE="${tmp}/scanner-module-cache"
mkdir -p "$SCANNER_GOMODCACHE"
[[ "$SCANNER_GOMODCACHE" != "$PROJECT_GOMODCACHE" ]] || {
  echo "candidate scanner module cache must be isolated from the project cache" >&2
  exit 1
}

echo "Installing pinned candidate ${SCANNER_MODULE}@${SCANNER_VERSION} into an isolated Go module cache"
GOMODCACHE="$SCANNER_GOMODCACHE" GOSUMDB=sum.golang.org go install "${SCANNER_MODULE}@${SCANNER_VERSION}"
test -x "$SCANNER_BIN"
go version -m "$SCANNER_BIN" > "${OUTPUT_DIR}/scanner-buildinfo.txt"
grep -Fq "$(printf 'mod\t%s\t%s\t' "$SCANNER_MODULE" "$SCANNER_VERSION")" "${OUTPUT_DIR}/scanner-buildinfo.txt"
sha256sum "$SCANNER_BIN" > "${OUTPUT_DIR}/scanner-binary.sha256"

SCANNER_SOURCE="${SCANNER_GOMODCACHE}/github.com/google/go-licenses/v2@${SCANNER_VERSION}"
[[ -f "${SCANNER_SOURCE}/go.mod" ]] || {
  echo "Pinned scanner module source is missing from the module cache" >&2
  exit 1
}

scan_tree() {
  local name="$1"
  local source="$2"
  local target="$3"
  local goos="$4"
  local goarch="$5"
  local target_dir="${REPORTS_DIR}/${name}/${goos}/${goarch}"
  mkdir -p "$target_dir"

  echo "Scanning ${name} for ${goos}/${goarch}"
  (
    cd "$source"
    GOOS="$goos" GOARCH="$goarch" go list -deps -test -json ./...
  ) > "${target_dir}/packages.jsonl"

  (
    cd "$source"
    GOOS="$goos" GOARCH="$goarch" "$SCANNER_BIN" report --include_tests ./...
  ) > "${target_dir}/licenses.csv" 2> "${target_dir}/go-licenses.stderr"

  printf '%s\n' "$goos/$goarch" >> "$target"
}

scan_candidate() {
  local name="$1"
  local source="$2"
  local raw="${REPORTS_DIR}/${name}"
  local packages_stream="${raw}/all-packages.jsonl"
  local modules="${raw}/modules.jsonl"
  local targets="${raw}/targets.txt"
  mkdir -p "$raw"
  : > "$packages_stream"
  : > "$targets"

  scan_tree "$name" "$source" "$targets" linux amd64
  scan_tree "$name" "$source" "$targets" windows amd64
  scan_tree "$name" "$source" "$targets" darwin arm64

  cat "${raw}/linux/amd64/packages.jsonl" \
      "${raw}/windows/amd64/packages.jsonl" \
      "${raw}/darwin/arm64/packages.jsonl" > "$packages_stream"

  jq -s '
    [
      .[]
      | select(.Module != null and .Module.Path != null)
      | .Module
      | {
          Path,
          Version: (.Version // ""),
          Sum: (.Sum // ""),
          GoModSum: (.GoModSum // ""),
          Main: (.Main // false),
          Indirect: (.Indirect // false),
          Replace: (.Replace // null)
        }
    ]
    | unique_by([.Path, .Version])
    | .[]
  ' "$packages_stream" > "$modules"

  local reports=()
  local stderr_logs=()
  local first_party_args=()
  if [[ "$name" == "agent" ]]; then
    first_party_args+=(--first-party-license-file "${ROOT}/LICENSE")
  fi
  for target in linux/amd64 windows/amd64 darwin/arm64; do
    reports+=(--report "${raw}/${target}/licenses.csv")
    stderr_logs+=(--stderr "${raw}/${target}/go-licenses.stderr")
  done

  python3 "${ROOT}/scripts/check-go-licenses-coverage.py" \
    --modules "$modules" \
    --policy "${ROOT}/.github/sbom-license-policy.yaml" \
    "${reports[@]}" \
    "${stderr_logs[@]}" \
    "${first_party_args[@]}" \
    --output "${raw}/license-inventory.json"
}

scan_candidate agent "$ROOT"
scan_candidate go-licenses "$SCANNER_SOURCE"

cat > "${OUTPUT_DIR}/evaluation-summary.txt" <<SUMMARY
Candidate scanner: ${SCANNER_MODULE}@${SCANNER_VERSION}
Scanner binary SHA-256: $(cut -d' ' -f1 "${OUTPUT_DIR}/scanner-binary.sha256")
Targets: linux/amd64, windows/amd64, darwin/arm64
Policy: ${ROOT}/.github/sbom-license-policy.yaml (read-only)
Scope: Agent dependency tree and scanner's own dependency tree, including test imports
Authorization: NONE. This is a diagnostic candidate evaluation only.
Existing Syft/Grant gate: unchanged and remains authoritative.
SUMMARY

echo "Candidate report evaluation completed. This result does not authorize replacing the existing gate."
