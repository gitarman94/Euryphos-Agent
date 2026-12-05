#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

readonly SYFT_VERSION="1.57.2"
readonly SYFT_CHECKSUMS_SHA256="73e421a829285be9a2af92d56ff93d8287c34f0515eaac7c2081f06031cab4bd"
readonly GRANT_VERSION="0.7.0"
readonly GRANT_CHECKSUMS_SHA256="cfdf48ce316ab118e838c1ea532f1b34fc63b2eebdc482469a93fdc5dba6b1a7"
readonly GOVULNCHECK_VERSION="v1.10.0"

: "${RUNNER_TEMP:=${TMPDIR:-/tmp}}"
TOOLS_DIR="${RUNNER_TEMP}/euryphos-agent-sbom-tools"
ARTIFACT_DIR="${ROOT}/artifacts/supply-chain"
rm -rf "$TOOLS_DIR" "$ARTIFACT_DIR"
mkdir -p "$TOOLS_DIR/bin" "$ARTIFACT_DIR"
: > "$ARTIFACT_DIR/govulncheck-modules.txt"

download_verified_release_tool() {
  local name="$1" version="$2" checksum_hash="$3" asset="$4" binary="$5"
  local base="https://github.com/anchore/$name/releases/download/v$version"
  local checksums="$TOOLS_DIR/${name}_${version}_checksums.txt"
  local archive="$TOOLS_DIR/$asset"
  local expected

  curl --fail --location --retry 3 --silent --show-error "$base/${name}_${version}_checksums.txt" -o "$checksums"
  printf '%s  %s\n' "$checksum_hash" "$checksums" | sha256sum --check --status || {
    echo "Pinned checksum-manifest digest mismatch for $name $version" >&2
    return 1
  }

  curl --fail --location --retry 3 --silent --show-error "$base/$asset" -o "$archive"
  expected="$(awk -v asset="$asset" '$2 == asset { print $1 }' "$checksums")"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || {
    echo "Pinned release checksum manifest does not contain $asset" >&2
    return 1
  }
  printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --status || {
    echo "Release archive checksum mismatch for $asset" >&2
    return 1
  }

  local extract="$TOOLS_DIR/${name}-${version}"
  mkdir -p "$extract"
  tar -xzf "$archive" -C "$extract" "$binary"
  install -m 0755 "$extract/$binary" "$TOOLS_DIR/bin/$name"
}

download_verified_release_tool syft "$SYFT_VERSION" "$SYFT_CHECKSUMS_SHA256" "syft_${SYFT_VERSION}_linux_amd64.tar.gz" syft
download_verified_release_tool grant "$GRANT_VERSION" "$GRANT_CHECKSUMS_SHA256" "grant_${GRANT_VERSION}_linux_amd64.tar.gz" grant

export PATH="$TOOLS_DIR/bin:$PATH"
syft version | grep -F "$SYFT_VERSION"
grant version | grep -F "$GRANT_VERSION"

GOBIN="$TOOLS_DIR/bin" go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
printf '%s\n' 'Go Vulnerability Database records are CC-BY-4.0; source: https://vuln.go.dev/' > "$ARTIFACT_DIR/govulncheck-data-attribution.txt"
govulncheck -version | tee "$ARTIFACT_DIR/govulncheck-version.txt"
grep -F "$GOVULNCHECK_VERSION" "$ARTIFACT_DIR/govulncheck-version.txt"

# Inventory the exact govulncheck binary before staging source licenses, so its
# complete transitive Go module graph is included alongside Syft and Grant.
syft "$TOOLS_DIR/bin/govulncheck" -o syft-json="$ARTIFACT_DIR/govulncheck.syft.json"
jq -r '.artifacts[]? | select(.type == "go-module" and .version != "" and .version != "UNKNOWN" and (.name | split("/")[0] | contains(".")) and .name != "golang.org/toolchain" and (.name | startswith("golang.org/x/telemetry") | not)) | "\(.name)@\(.version)"' "$ARTIFACT_DIR/govulncheck.syft.json" >> "$ARTIFACT_DIR/govulncheck-modules.txt"

for tool in syft grant; do
  case "$tool" in
    syft) version="$SYFT_VERSION" ;;
    grant) version="$GRANT_VERSION" ;;
  esac
  asset="${tool}_${version}_linux_amd64.sbom"
  base="https://github.com/anchore/$tool/releases/download/v$version"
  checksums="$TOOLS_DIR/${tool}_${version}_checksums.txt"
  curl --fail --location --retry 3 --silent --show-error "$base/$asset" -o "$ARTIFACT_DIR/$asset"
  expected="$(awk -v asset="$asset" '$2 == asset { print $1 }' "$checksums")"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || {
    echo "Pinned release checksum manifest does not contain $asset" >&2
    exit 1
  }
  printf '%s  %s\n' "$expected" "$ARTIFACT_DIR/$asset" | sha256sum --check --status || {
    echo "Official SBOM checksum mismatch for $asset" >&2
    exit 1
  }
done
printf 'golang.org/x/vuln@%s\n' "$GOVULNCHECK_VERSION" >> "$ARTIFACT_DIR/govulncheck-modules.txt"

# The checksum-verified Syft and Grant release SBOMs are authoritative
# inventories for those CI tools. Audit them directly rather than rescanning
# complete source trees that contain embedded fixture projects. For govulncheck,
# generate a binary SBOM and resolve its Go module source licenses.
go mod download all
# Build the product license set from actual non-test imports across every
# supported OS/architecture, not the full go.mod graph (which also contains
# test/code-generation-only modules that are not shipped in the Agent).
: > "$ARTIFACT_DIR/project-modules.txt"
for target in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do
  target_os="${target%/*}"
  target_arch="${target#*/}"
  GOOS="$target_os" GOARCH="$target_arch" CGO_ENABLED=0 go list -deps -json ./... |
    jq -r 'select(.Module.Path != null and .Module.Version != null and .Module.Version != "") | "\(.Module.Path)@\(.Module.Version)"' >> "$ARTIFACT_DIR/project-modules.txt"
done
sort -u "$ARTIFACT_DIR/project-modules.txt" -o "$ARTIFACT_DIR/project-modules.txt"
sort -u "$ARTIFACT_DIR/govulncheck-modules.txt" -o "$ARTIFACT_DIR/govulncheck-modules.txt"

LICENSE_SCAN_DIR="$TOOLS_DIR/license-scan"
PROJECT_LICENSE_SCAN_DIR="$LICENSE_SCAN_DIR/project"
GOVULNCHECK_LICENSE_SCAN_DIR="$LICENSE_SCAN_DIR/govulncheck"
mkdir -p "$PROJECT_LICENSE_SCAN_DIR" "$GOVULNCHECK_LICENSE_SCAN_DIR"

stage_module_sources() {
  local module_list="$1" destination="$2"
  while IFS= read -r module_version; do
    [[ -n "$module_version" ]] || continue
    module_json="$(go mod download -json "$module_version")"
    module_dir="$(printf '%s' "$module_json" | jq -r '.Dir // empty')"
    [[ -n "$module_dir" && -d "$module_dir" ]] || {
      echo "Go module source directory unavailable for $module_version" >&2
      return 1
    }
    target_name="$(printf '%s' "$module_version" | sha256sum | cut -c1-20)"
    target_dir="$destination/$target_name"
    mkdir -p "$target_dir"
    # Use an isolated module manifest so Syft inventories this compiled module only.
    # Its original go.mod graph includes build/test-only generators (e.g. ccgo/v3),
    # which are already represented in the complete source SBOM but are not shipped.
    module_path="${module_version%@*}"
    printf "module %s\\n" "$module_path" > "$target_dir/go.mod"

    # Copy only the module's root license declarations. Recursive source scans
    # incorrectly attribute licenses from test fixtures and bundled third-party
    # notices to the whole Go module (e.g. modernc.org/ccgo/v3's BSD root license
    # versus GPL test corpus files). Full source SBOMs remain retained separately.
    # Syft must see the module's canonical root license, not auxiliary
    # bundled-license inventories such as LICENSE-GPL for test/generated code.
    # Retain notices separately in the source SBOM; they are not module license
    # declarations and must not override the canonical LICENSE file.
    local license_file=""
    for candidate in LICENSE LICENSE.txt LICENSE.md COPYING; do
      if [[ -f "$module_dir/$candidate" ]]; then
        license_file="$module_dir/$candidate"
        break
      fi
    done
    if [[ -n "$license_file" ]]; then
      cp "$license_file" "$target_dir/LICENSE"
    else
      echo "No canonical root license file found for $module_version" >&2
      return 1
    fi
  done < "$module_list"
}

stage_module_sources "$ARTIFACT_DIR/project-modules.txt" "$PROJECT_LICENSE_SCAN_DIR"
stage_module_sources "$ARTIFACT_DIR/govulncheck-modules.txt" "$GOVULNCHECK_LICENSE_SCAN_DIR"

# Resolve Go module licenses from the local module cache and Go module proxy.
# Unknown/unlicensed packages still fail closed in their respective policy.
export SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true
export SYFT_GOLANG_SEARCH_REMOTE_LICENSES=true

syft dir:. -o spdx-json="$ARTIFACT_DIR/euryphos-agent.spdx.json"
syft dir:. -o cyclonedx-json="$ARTIFACT_DIR/euryphos-agent.cyclonedx.json"
syft "$TOOLS_DIR/bin/govulncheck" -o spdx-json="$ARTIFACT_DIR/govulncheck.spdx.json"

# The staged module trees contain only each module's canonical root LICENSE.
# Do not let Syft rediscover auxiliary test/fixture licenses from the full Go
# module cache and incorrectly attribute them to the shipped module.
export SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=false
syft "dir:$PROJECT_LICENSE_SCAN_DIR" \
  --select-catalogers go \
  --exclude '**/testdata/**' \
  --exclude '**/examples/**' \
  --exclude '**/fixtures/**' \
  --exclude '**/.github/**' \
  --exclude '**/vendor/**' \
  -o spdx-json="$ARTIFACT_DIR/project-go-modules.spdx.json"
run_grant_check() {
  local policy="$1" sbom="$2" report="$3"
  grant check --config "$policy" "$sbom" 2>&1 | tee "$report"
  grep -Eq 'Packages[[:space:]]+\[[1-9][0-9]* packages\]' "$report" || {
    echo "Grant did not load any packages from $sbom; refusing a false-green license check" >&2
    return 1
  }
  grep -Eq 'Scanned for license compliance[[:space:]]+\[[1-9][0-9]* packages' "$report" || {
    echo "Grant did not scan any packages from $sbom; refusing a false-green license check" >&2
    return 1
  }
}

run_grant_check .github/sbom-license-policy.yaml "$ARTIFACT_DIR/project-go-modules.spdx.json" "$ARTIFACT_DIR/project-module-license-report.txt"

syft "dir:$GOVULNCHECK_LICENSE_SCAN_DIR" \
  --select-catalogers go \
  --exclude '**/testdata/**' \
  --exclude '**/examples/**' \
  --exclude '**/fixtures/**' \
  --exclude '**/.github/**' \
  --exclude '**/vendor/**' \
  -o spdx-json="$ARTIFACT_DIR/govulncheck-go-modules.spdx.json"
run_grant_check .github/sbom-tool-license-policy.yaml "$ARTIFACT_DIR/govulncheck-go-modules.spdx.json" "$ARTIFACT_DIR/govulncheck-module-license-report.txt"

# Grant consumes Syft's native SBOM format. Avoid experimental format
# conversion here because conversion can discard license metadata.
run_grant_check .github/sbom-tool-license-policy.yaml "$ARTIFACT_DIR/syft_${SYFT_VERSION}_linux_amd64.sbom" "$ARTIFACT_DIR/syft-license-report.txt"
run_grant_check .github/sbom-tool-license-policy.yaml "$ARTIFACT_DIR/grant_${GRANT_VERSION}_linux_amd64.sbom" "$ARTIFACT_DIR/grant-license-report.txt"

# govulncheck returns 3 when vulnerabilities are found. Retain those findings
# as a report while still failing on scanner execution errors.
set +e
govulncheck -json ./... > "$ARTIFACT_DIR/govulncheck.json"
govulncheck_status=$?
set -e
printf '%s\n' "$govulncheck_status" > "$ARTIFACT_DIR/govulncheck-exit-status.txt"
if [[ "$govulncheck_status" -ne 0 && "$govulncheck_status" -ne 3 ]]; then
  echo "govulncheck failed with status $govulncheck_status" >&2
  exit "$govulncheck_status"
fi

printf 'Supply-chain artifacts written to %s\n' "$ARTIFACT_DIR"
