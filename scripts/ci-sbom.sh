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

# Download the exact Go modules named by the checksum-verified Syft/Grant release
# SBOMs so Syft can resolve their canonical source licenses from the local cache.
for tool in syft grant; do
  case "$tool" in
    syft) version="$SYFT_VERSION" ;;
    grant) version="$GRANT_VERSION" ;;
  esac
  module_list="$ARTIFACT_DIR/$tool-modules.txt"
  jq -r '.artifacts[]? | select(.type == "go-module" and .version != "" and .version != "UNKNOWN" and (.name | split("/")[0] | contains(".")) and .name != "golang.org/toolchain") | "\(.name)@\(.version)"' "$ARTIFACT_DIR/${tool}_${version}_linux_amd64.sbom" | sort -u > "$module_list"
  while IFS= read -r module_version; do
    [[ -n "$module_version" ]] || continue
    go mod download "$module_version" >/dev/null
  done < "$module_list"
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

# Resolve Go module licenses from the full module inventory. The complete source
# SBOM retains every dependency; the Go-only SBOM is used for the third-party
# license gate, excluding non-Go CI artifacts.
export SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true
export SYFT_GOLANG_SEARCH_REMOTE_LICENSES=true

syft dir:. -o spdx-json="$ARTIFACT_DIR/euryphos-agent.spdx.json"
syft dir:. -o cyclonedx-json="$ARTIFACT_DIR/euryphos-agent.cyclonedx.json"
syft "$TOOLS_DIR/bin/govulncheck" -o spdx-json="$ARTIFACT_DIR/govulncheck.spdx.json"
syft "$TOOLS_DIR/bin/govulncheck" --select-catalogers go -o spdx-json="$ARTIFACT_DIR/govulncheck-go-modules.spdx.json"
stage_tool_modules "$ARTIFACT_DIR/syft-modules.txt" "$TOOLS_DIR/license-scan/syft"
stage_tool_modules "$ARTIFACT_DIR/grant-modules.txt" "$TOOLS_DIR/license-scan/grant"
SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=false SYFT_GOLANG_SEARCH_REMOTE_LICENSES=false syft "dir:$TOOLS_DIR/license-scan/syft" --select-catalogers go -o spdx-json="$ARTIFACT_DIR/syft-go-modules.spdx.json"
SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=false SYFT_GOLANG_SEARCH_REMOTE_LICENSES=false syft "dir:$TOOLS_DIR/license-scan/grant" --select-catalogers go -o spdx-json="$ARTIFACT_DIR/grant-go-modules.spdx.json"
syft dir:. --select-catalogers go \
  --exclude '**/testdata/**' \
  --exclude '**/examples/**' \
  --exclude '**/fixtures/**' \
  --exclude '**/.github/**' \
  --exclude '**/vendor/**' \
  -o spdx-json="$ARTIFACT_DIR/euryphos-agent-go-modules.spdx.json"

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

stage_tool_modules() {
  local module_list="$1" destination="$2"
  local replace_file="$destination/replacements.txt"
  mkdir -p "$destination"
  : > "$replace_file"
  {
    printf "module euryphos.org/license-scan\\n\\ngo 1.27.4\\n\\nrequire (\\n"
    while IFS= read -r module_version; do
      [[ -n "$module_version" ]] || continue
      module_path="${module_version%@*}"
      version="${module_version##*@}"
      module_json="$(go mod download -json "$module_version")"
      module_dir="$(printf "%s" "$module_json" | jq -r ".Dir // empty")"
      [[ -n "$module_dir" && -d "$module_dir" ]] || { echo "Module source unavailable for $module_version" >&2; return 1; }
      target_name="$(printf "%s" "$module_version" | sha256sum | cut -c1-20)"
      target_dir="$destination/$target_name"
      mkdir -p "$target_dir"
      printf "module %s\\n" "$module_path" > "$target_dir/go.mod"
      find "$module_dir" -maxdepth 1 -type f \\
        \\( -iname 'LICENSE' -o -iname 'LICENSE.*' -o -iname 'LICENSE-*' \\
           -o -iname 'COPYING' -o -iname 'COPYING.*' -o -iname 'NOTICE' -o -iname 'NOTICE.*' \\) \\
        ! -iname '*3rd-party*' ! -iname '*third-party*' \\
        -exec cp -n {} "$target_dir/" \\;
      if [[ -d "$module_dir/LICENSES" ]]; then cp -a "$module_dir/LICENSES" "$target_dir/LICENSES"; fi
      printf "  %s %s\\n" "$module_path" "$version"
      printf "  %s => ./%s\\n" "$module_path" "$target_name" >> "$replace_file"
    done < "$module_list"
    printf ")\\n\\nreplace (\\n"
    cat "$replace_file"
    printf ")\\n"
  } > "$destination/go.mod"
  rm -f "$replace_file"
}
verify_module_inventory() {
  local module_list="$1" sbom="$2" module_version module_path version
  while IFS= read -r module_version; do
    [[ -n "$module_version" ]] || continue
    module_path="${module_version%@*}"
    version="${module_version##*@}"
    jq -e --arg name "$module_path" --arg version "$version" \
      'any(.packages[]; .name == $name and .versionInfo == $version)' "$sbom" >/dev/null || {
      echo "SBOM is missing compiled module $module_version from $module_list" >&2
      return 1
    }
  done < "$module_list"
}

verify_module_inventory "$ARTIFACT_DIR/project-modules.txt" "$ARTIFACT_DIR/euryphos-agent-go-modules.spdx.json"
verify_module_inventory "$ARTIFACT_DIR/govulncheck-modules.txt" "$ARTIFACT_DIR/govulncheck-go-modules.spdx.json"
verify_module_inventory "$ARTIFACT_DIR/syft-modules.txt" "$ARTIFACT_DIR/syft-go-modules.spdx.json"
verify_module_inventory "$ARTIFACT_DIR/grant-modules.txt" "$ARTIFACT_DIR/grant-go-modules.spdx.json"
run_grant_check .github/sbom-license-policy.yaml "$ARTIFACT_DIR/euryphos-agent-go-modules.spdx.json" "$ARTIFACT_DIR/project-module-license-report.txt"
run_grant_check .github/sbom-tool-license-policy.yaml "$ARTIFACT_DIR/govulncheck-go-modules.spdx.json" "$ARTIFACT_DIR/govulncheck-module-license-report.txt"

# Grant consumes Syft's native SBOM format. Avoid experimental format
# conversion here because conversion can discard license metadata.
run_grant_check .github/sbom-tool-license-policy.yaml "$ARTIFACT_DIR/syft-go-modules.spdx.json" "$ARTIFACT_DIR/syft-license-report.txt"
run_grant_check .github/sbom-tool-license-policy.yaml "$ARTIFACT_DIR/grant-go-modules.spdx.json" "$ARTIFACT_DIR/grant-license-report.txt"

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
