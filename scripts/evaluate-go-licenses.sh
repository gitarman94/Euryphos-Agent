#!/usr/bin/env bash
# Diagnostic-only evaluation of google/go-licenses v2.0.1 under DEC-086.
# This does not replace Syft/Grant, create an approved SBOM, or authorize a
# license exception. All candidate failures remain visible in the artifact.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
OUTPUT_DIR="${OUTPUT_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/euryphos-go-licenses-evaluation}"
# Keep candidate binaries/reports outside the source tree. The product SBOM
# scans the repository directory; placing a scanner binary under ROOT would
# silently add the scanner and its own dependencies to the Agent product SBOM.
ROOT_REAL="$(realpath -m "$ROOT")"
OUTPUT_DIR="$(realpath -m "$OUTPUT_DIR")"
case "$OUTPUT_DIR/" in
  "$ROOT_REAL/"*)
    echo "go-licenses evaluation output must be outside the repository source tree" >&2
    exit 1
    ;;
esac
case "$ROOT_REAL/" in
  "$OUTPUT_DIR/"*)
    echo "go-licenses evaluation output must not contain the repository source tree" >&2
    exit 1
    ;;
esac

TOOLS_DIR="${OUTPUT_DIR}/tools"
REPORTS_DIR="${OUTPUT_DIR}/reports"
mkdir -p "$TOOLS_DIR" "$REPORTS_DIR"

command -v go >/dev/null || { echo "go is required" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

tmp="$(mktemp -d "${TMPDIR:-/tmp}/euryphos-go-licenses.XXXXXXXX")"
cleanup_tmp() {
  local status=$?
  local cleanup_error=0
  local cache="${tmp}/scanner-module-cache"
  trap - EXIT

  # Go's module cache deliberately makes extracted module directories read-only.
  # Restore write permission on directories only, inside this script's private
  # mktemp tree, so rm can unlink their contents without changing source files.
  if [[ -d "$cache" && ! -L "$cache" ]]; then
    find "$cache" -type d -exec chmod u+rwx {} + || cleanup_error=1
  fi
  if [[ -d "$tmp" && ! -L "$tmp" ]]; then
    rm -rf -- "$tmp" || cleanup_error=1
  fi
  if [[ "$cleanup_error" -ne 0 ]]; then
    echo "WARNING: could not completely remove the isolated go-licenses temporary cache" >&2
    [[ "$status" -ne 0 ]] || status=1
  fi
  return "$status"
}
trap cleanup_tmp EXIT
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
  local report_target="$3"
  local goos="$4"
  local goarch="$5"
  local module_cache="$6"
  local target_dir="${REPORTS_DIR}/${name}/${goos}/${goarch}"
  mkdir -p "$target_dir"

  echo "Scanning ${name} for ${goos}/${goarch}"
  (
    cd "$source"
    if [[ -n "$module_cache" ]]; then
      GOMODCACHE="$module_cache" GOOS="$goos" GOARCH="$goarch" go list -deps -test -json ./...
      GOMODCACHE="$module_cache" go list -m -json all
    else
      GOOS="$goos" GOARCH="$goarch" go list -deps -test -json ./...
      go list -m -json all
    fi
  ) > "${target_dir}/combined-inventory.jsonl"
  python3 - "${target_dir}/combined-inventory.jsonl" "$target_dir" <<'PY'
import json
import sys
from pathlib import Path

source = Path(sys.argv[1])
target = Path(sys.argv[2])
raw = source.read_text(encoding="utf-8")
decoder = json.JSONDecoder()
offset = 0
packages = []
modules = []
while offset < len(raw):
    while offset < len(raw) and raw[offset].isspace():
        offset += 1
    if offset >= len(raw):
        break
    item, offset = decoder.raw_decode(raw, offset)
    if isinstance(item, dict) and "ImportPath" in item:
        packages.append(item)
    elif isinstance(item, dict) and "Path" in item:
        modules.append(item)
(target / "packages.jsonl").write_text(
    "".join(json.dumps(item, sort_keys=True) + "\n" for item in packages),
    encoding="utf-8",
)
(target / "modules.jsonl").write_text(
    "".join(json.dumps(item, sort_keys=True) + "\n" for item in modules),
    encoding="utf-8",
)
PY

  python3 "${ROOT}/scripts/go-licenses-module-patterns.py" \
    --modules "${target_dir}/modules.jsonl" \
    --output "${target_dir}/module-package-patterns.txt"
  mapfile -t module_patterns < "${target_dir}/module-package-patterns.txt"
  if [[ "${#module_patterns[@]}" -eq 0 ]]; then
    echo "Selected module graph generated no go-licenses package patterns for ${name} (${goos}/${goarch})" >&2
    exit 1
  fi

  # ./... covers the current project's own packages. Explicit module patterns
  # also load every package tree in every selected dependency module, including
  # indirect/test/tool modules not imported by the Agent's production package.
  (
    cd "$source"
    if [[ -n "$module_cache" ]]; then
      GOMODCACHE="$module_cache" GOOS="$goos" GOARCH="$goarch" "$SCANNER_BIN" report --include_tests ./... "${module_patterns[@]}"
    else
      GOOS="$goos" GOARCH="$goarch" "$SCANNER_BIN" report --include_tests ./... "${module_patterns[@]}"
    fi
  ) > "${target_dir}/licenses.csv" 2> "${target_dir}/go-licenses.stderr"

  printf '%s\\n' "$goos/$goarch" >> "$report_target"
}

scan_candidate() {
  local name="$1"
  local source="$2"
  local raw="${REPORTS_DIR}/${name}"
  local packages_stream="${raw}/all-packages.jsonl"
  local module_stream="${raw}/all-modules.jsonl"
  local modules="${raw}/modules.jsonl"
  local targets="${raw}/targets.txt"
  local module_cache=""
  if [[ "$name" == "go-licenses" ]]; then
    module_cache="$SCANNER_GOMODCACHE"
  fi
  mkdir -p "$raw"
  : > "$packages_stream"
  : > "$module_stream"
  : > "$targets"

  scan_tree "$name" "$source" "$targets" linux amd64 "$module_cache"
  scan_tree "$name" "$source" "$targets" windows amd64 "$module_cache"
  scan_tree "$name" "$source" "$targets" darwin arm64 "$module_cache"

  for target in linux/amd64 windows/amd64 darwin/arm64; do
    cat "${raw}/${target}/packages.jsonl" >> "$packages_stream"
    cat "${raw}/${target}/modules.jsonl" >> "$module_stream"
  done

  jq -s '
    [
      .[]
      | select(.Path != null)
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
  ' "$module_stream" > "$modules"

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
