#!/usr/bin/env bash
# Diagnostic-only evaluation of google/go-licenses v2.0.1 under DEC-086.
# This does not replace Syft/Grant, create an approved SBOM, or authorize a
# license exception. All candidate failures remain visible in the artifact.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
unique_output=0
if [[ -z "${OUTPUT_DIR:-}" ]]; then
  unique_output=1
  OUTPUT_DIR="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/euryphos-go-licenses-evaluation.XXXXXXXX"
fi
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

if [[ "$unique_output" -eq 1 ]]; then
  OUTPUT_DIR="$(mktemp -d "$OUTPUT_DIR")"
else
  if [[ -e "$OUTPUT_DIR" ]]; then
    if [[ ! -d "$OUTPUT_DIR" ]]; then
      echo "go-licenses evaluation output must be a new or empty directory: $OUTPUT_DIR" >&2
      exit 1
    fi
    existing_output="$(find "$OUTPUT_DIR" -mindepth 1 -maxdepth 1 -print -quit)"
    if [[ -n "$existing_output" ]]; then
      echo "go-licenses evaluation output must be a new or empty directory: $OUTPUT_DIR" >&2
      exit 1
    fi
  fi
  mkdir -p "$OUTPUT_DIR"
fi
echo "Diagnostic output: $OUTPUT_DIR"

TOOLS_DIR="${OUTPUT_DIR}/tools"
REPORTS_DIR="${OUTPUT_DIR}/reports"
SCANNER_MODULE="github.com/google/go-licenses/v2"
SCANNER_VERSION="v2.0.1"
# Claim the directory exclusively if another invocation passed the empty check
# concurrently. Never truncate another invocation's summary or evidence.
(
set -o noclobber
cat > "${OUTPUT_DIR}/evaluation-summary.txt" <<SUMMARY
Candidate scanner: ${SCANNER_MODULE}@${SCANNER_VERSION}
Evaluation state: in-progress; only a final result and exit status establish completion.
Targets: linux/amd64, windows/amd64, darwin/arm64
Policy: ${ROOT}/.github/sbom-license-policy.yaml (read-only)
Scope: Agent dependency tree and scanner's own dependency tree, including test imports
Authorization: NONE. This is a diagnostic candidate evaluation only.
Existing Syft/Grant gate: unchanged and remains authoritative.
SUMMARY
)

tmp=""
cleanup_evaluation() {
  local status=$?
  local cleanup_error=0
  local cache="${tmp}/scanner-module-cache"
  trap - EXIT

  # Go's module cache deliberately makes extracted module directories read-only.
  # Restore write permission on directories only, inside this script's private
  # mktemp tree, so rm can unlink their contents without changing source files.
  if [[ -n "$tmp" && -d "$cache" && ! -L "$cache" ]]; then
    find "$cache" -type d -exec chmod u+rwx {} + || cleanup_error=1
  fi
  if [[ -n "$tmp" && -d "$tmp" && ! -L "$tmp" ]]; then
    rm -rf -- "$tmp" || cleanup_error=1
  fi
  if [[ "$cleanup_error" -ne 0 ]]; then
    echo "WARNING: could not completely remove the isolated go-licenses temporary cache" >&2
    [[ "$status" -ne 0 ]] || status=1
  fi
  local result=failed
  if [[ "$status" -eq 0 ]]; then
    result=completed-not-authorized
  fi
  printf 'Evaluation result: %s\nExit status: %s\n' "$result" "$status" >> "${OUTPUT_DIR}/evaluation-summary.txt"
  exit "$status"
}
trap cleanup_evaluation EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$TOOLS_DIR" "$REPORTS_DIR"
command -v go >/dev/null || { echo "go is required" >&2; exit 2; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

tmp="$(mktemp -d "${TMPDIR:-/tmp}/euryphos-go-licenses.XXXXXXXX")"
export GOBIN="$TOOLS_DIR/bin"
mkdir -p "$GOBIN"

SCANNER_BIN="${GOBIN}/go-licenses"
PROJECT_GOMODCACHE="$(go env GOMODCACHE)"
SCANNER_GOMODCACHE="${tmp}/scanner-module-cache"
mkdir -p "$SCANNER_GOMODCACHE"
[[ "$SCANNER_GOMODCACHE" != "$PROJECT_GOMODCACHE" ]] || {
  echo "candidate scanner module cache must be isolated from the project cache" >&2
  exit 1
}

echo "Installing pinned candidate ${SCANNER_MODULE}@${SCANNER_VERSION} into an isolated Go module cache"
GOMODCACHE="$SCANNER_GOMODCACHE" GOSUMDB=sum.golang.org go install "${SCANNER_MODULE}@${SCANNER_VERSION}" > "${TOOLS_DIR}/install.log" 2>&1
test -x "$SCANNER_BIN"
go version -m "$SCANNER_BIN" > "${OUTPUT_DIR}/scanner-buildinfo.txt"
grep -Fq "$(printf 'mod\t%s\t%s\t' "$SCANNER_MODULE" "$SCANNER_VERSION")" "${OUTPUT_DIR}/scanner-buildinfo.txt"
sha256sum "$SCANNER_BIN" > "${OUTPUT_DIR}/scanner-binary.sha256"
printf 'Scanner binary SHA-256: %s\n' "$(cut -d' ' -f1 "${OUTPUT_DIR}/scanner-binary.sha256")" >> "${OUTPUT_DIR}/evaluation-summary.txt"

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
  # Retain the exact selected graph even if expanded package loading fails.
  # Do not tidy or permit dependency changes to make a diagnostic scan pass.
  (
    cd "$source"
    if [[ -n "$module_cache" ]]; then
      GOMODCACHE="$module_cache" GOOS="$goos" GOARCH="$goarch" go list -mod=readonly -m -json all
    else
      GOOS="$goos" GOARCH="$goarch" go list -mod=readonly -m -json all
    fi
  ) > "${target_dir}/modules.jsonl"
  (
    cd "$source"
    if [[ -n "$module_cache" ]]; then
      GOMODCACHE="$module_cache" GOOS="$goos" GOARCH="$goarch" go list -mod=readonly -deps -test -json ./...
    else
      GOOS="$goos" GOARCH="$goarch" go list -mod=readonly -deps -test -json ./...
    fi
  ) > "${target_dir}/packages.jsonl"
  cat "${target_dir}/packages.jsonl" "${target_dir}/modules.jsonl" > "${target_dir}/combined-inventory.jsonl"

  python3 "${ROOT}/scripts/go-licenses-module-patterns.py" \
    --modules "${target_dir}/modules.jsonl" \
    --output "${target_dir}/module-package-patterns.txt"
  mapfile -t module_patterns < "${target_dir}/module-package-patterns.txt"
  if [[ "${#module_patterns[@]}" -eq 0 ]]; then
    echo "Selected module graph generated no go-licenses package patterns for ${name} (${goos}/${goarch})" >&2
    exit 1
  fi

  # Include tests for the project being evaluated, but not for every
  # transitive dependency module. Upstream dependency test imports are not part
  # of the consuming project's selected package graph and can force go-licenses
  # to request go.mod changes under -mod=readonly. Evaluate all selected
  # dependency-module packages separately without their upstream tests.
  local project_report="${target_dir}/project-licenses.csv"
  local dependency_report="${target_dir}/dependency-licenses.csv"
  local project_stderr="${target_dir}/project-go-licenses.stderr"
  local dependency_stderr="${target_dir}/dependency-go-licenses.stderr"
  local project_scan_args=()
  # Agent test imports are part of the product's policy inventory. The scanner
  # tool itself is an evaluation tool: inventory its production packages and
  # selected dependencies, not its own upstream test tree.
  if [[ "$name" == "agent" ]]; then
    project_scan_args+=(--include_tests)
  fi
  : > "$project_report"
  : > "$project_stderr"
  (
    cd "$source"
    if [[ -n "$module_cache" ]]; then
      GOMODCACHE="$module_cache" GOFLAGS="${GOFLAGS:-} -mod=readonly" GOOS="$goos" GOARCH="$goarch" "$SCANNER_BIN" report "${project_scan_args[@]}" ./...
    else
      GOFLAGS="${GOFLAGS:-} -mod=readonly" GOOS="$goos" GOARCH="$goarch" "$SCANNER_BIN" report "${project_scan_args[@]}" ./...
    fi
  ) > "$project_report" 2> "$project_stderr"
  (
    cd "$source"
    if [[ -n "$module_cache" ]]; then
      GOMODCACHE="$module_cache" GOFLAGS="${GOFLAGS:-} -mod=readonly" GOOS="$goos" GOARCH="$goarch" "$SCANNER_BIN" report "${module_patterns[@]}"
    else
      GOFLAGS="${GOFLAGS:-} -mod=readonly" GOOS="$goos" GOARCH="$goarch" "$SCANNER_BIN" report "${module_patterns[@]}"
    fi
  ) > "$dependency_report" 2> "$dependency_stderr"
  cat "$project_stderr" "$dependency_stderr" > "${target_dir}/go-licenses.stderr"
  cat "$project_report" "$dependency_report" | LC_ALL=C sort -u > "${target_dir}/licenses.csv"

  printf '%s\n' "$goos/$goarch" >> "$report_target"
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

  local target goos goarch status
  local scan_failed=0
  : > "${raw}/scan-status.tsv"
  for target in linux/amd64 windows/amd64 darwin/arm64; do
    goos="${target%/*}"
    goarch="${target#*/}"
    # Capture failure without invoking the scan in an if/! condition, which
    # would disable errexit inside its functions. Each scan gets strict mode
    # in its own subshell; only the parent continues collecting diagnostics.
    set +e
    (
      set -Eeuo pipefail
      scan_tree "$name" "$source" "$targets" "$goos" "$goarch" "$module_cache"
    ) > "${raw}/${goos}-${goarch}.log" 2>&1
    status=$?
    set -e
    printf '%s\t%s\n' "$target" "$status" >> "${raw}/scan-status.tsv"
    if [[ "$status" -ne 0 ]]; then
      scan_failed=1
    fi
  done
  if [[ "$scan_failed" -ne 0 ]]; then
    echo "Incomplete ${name} diagnostic; see scan-status.tsv and target logs" >&2
    return 1
  fi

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
  test -s "${raw}/license-inventory.json"
}

evaluation_failed=0
for name in agent go-licenses; do
  source="$ROOT"
  if [[ "$name" == "go-licenses" ]]; then
    source="$SCANNER_SOURCE"
  fi
  set +e
  (
    set -Eeuo pipefail
    scan_candidate "$name" "$source"
  ) > "${REPORTS_DIR}/${name}.log" 2>&1
  status=$?
  set -e
  printf 'Candidate %s exit status: %s\n' "$name" "$status" >> "${OUTPUT_DIR}/evaluation-summary.txt"
  if [[ "$status" -ne 0 ]]; then
    evaluation_failed=1
  fi
done

if [[ "$evaluation_failed" -ne 0 ]]; then
  echo "Candidate evaluation failed; retained both candidate reports and per-target diagnostics" >&2
  exit 1
fi

echo "Candidate report evaluation completed. This result does not authorize replacing the existing gate."
