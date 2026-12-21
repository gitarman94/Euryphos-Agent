#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

source "$ROOT/scripts/ci-sbom-lib.sh"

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
: > "$ARTIFACT_DIR/tool-modules.txt"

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
jq -r '.artifacts[]? | select(.type == "go-module" and .version != "" and .version != "UNKNOWN" and (.name | split("/")[0] | contains(".")) and .name != "golang.org/toolchain" and (.name | startswith("golang.org/x/telemetry") | not)) | "\(.name)@\(.version)"' "$ARTIFACT_DIR/govulncheck.syft.json" >> "$ARTIFACT_DIR/tool-modules.txt"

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
  jq -r '.artifacts[]? | select(.type == "go-module" and .version != "" and .version != "UNKNOWN" and (.name | split("/")[0] | contains(".")) and .name != "golang.org/toolchain" and (.name | startswith("golang.org/x/telemetry") | not)) | "\(.name)@\(.version)"' "$ARTIFACT_DIR/$asset" >> "$ARTIFACT_DIR/tool-modules.txt"
done
printf 'golang.org/x/vuln@%s\n' "$GOVULNCHECK_VERSION" >> "$ARTIFACT_DIR/tool-modules.txt"

# Download exact source trees for every project and scanner module. Do not
# include the Go toolchain distribution or its telemetry metadata: these are
# build-host components, not Euryphos or scanner dependencies.
go mod download all
go list -m -json all | jq -r 'select(.Version != null and .Version != "" and .Path != "golang.org/toolchain" and (.Path | startswith("golang.org/x/telemetry") | not)) | "\(.Path)@\(.Version)"' > "$ARTIFACT_DIR/project-modules.txt"
cat "$ARTIFACT_DIR/tool-modules.txt" "$ARTIFACT_DIR/project-modules.txt" | sort -u > "$ARTIFACT_DIR/all-modules.txt"
syft dir:. -o spdx-json="$ARTIFACT_DIR/euryphos-agent.spdx.json"
syft dir:. -o cyclonedx-json="$ARTIFACT_DIR/euryphos-agent.cyclonedx.json"
SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
  SYFT_GOLANG_LOCAL_MOD_CACHE_DIR="$(go env GOMODCACHE)" \
  syft "$TOOLS_DIR/bin/govulncheck" -o spdx-json="$ARTIFACT_DIR/govulncheck.spdx.json"

# Keep the product dependency license gate scoped to Go modules discovered from
# the Agent source tree. The full SBOM above is the independent reference set;
# the cataloger-specific SBOM must contain exactly the same Go package count.
SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
  SYFT_GOLANG_LOCAL_MOD_CACHE_DIR="$(go env GOMODCACHE)" \
  syft dir:. --select-catalogers go -o spdx-json="$ARTIFACT_DIR/project-go-modules.spdx.json"
assert_spdx_go_inventory_matches \
  "$ARTIFACT_DIR/euryphos-agent.spdx.json" \
  "$ARTIFACT_DIR/project-go-modules.spdx.json" \
  "github.com/gitarman94/euryphos-agent"

# The Agent itself is not a third-party dependency. Exclude exactly the root
# module from the license decision while retaining its identity in the full SBOM.
exclude_spdx_package_by_name \
  "$ARTIFACT_DIR/project-go-modules.spdx.json" \
  "$ARTIFACT_DIR/project-dependencies.spdx.json" \
  "github.com/gitarman94/euryphos-agent"
LICENSE_POLICY_FAILURE=0
if grant check --config .github/sbom-license-policy.yaml \
  "$ARTIFACT_DIR/project-dependencies.spdx.json" 2>&1 | tee "$ARTIFACT_DIR/project-module-license-report.txt"; then
  echo "PASS: Agent project dependency license policy"
else
  LICENSE_POLICY_FAILURE=1
fi

# Build a separate dependency graph for each checksum-verified scanner release.
# A combined scanner graph is invalid because distinct release SBOMs can pin
# different versions of the same module path.
build_scanner_module_license_sbom() {
  local source_sbom="$1" name="$2"
  local scan_dir="$TOOLS_DIR/$name-module-license-scan"
  local output="$ARTIFACT_DIR/$name-module-sources.spdx.json"
  local module version

  mkdir -p "$scan_dir"
  {
    printf 'module euryphos-agent-scanner-license-inventory\n\ngo 1.27.0\n\nrequire (\n'
    jq -r '.artifacts[]? | select(.type == "go-module" and .version != "" and .version != "UNKNOWN" and .name != "golang.org/toolchain" and .name != "stdlib" and (.name | startswith("golang.org/x/telemetry") | not)) | [.name, .version] | @tsv' "$source_sbom" |
      while IFS="$(printf '\t')" read -r module version; do
        [[ -n "$module" && -n "$version" ]] || continue
        printf '  %s %s\n' "$module" "$version"
      done
    printf ')\n'
  } > "$scan_dir/go.mod"

  (cd "$scan_dir" && GOWORK=off go mod download all)

  SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
    SYFT_GOLANG_LOCAL_MOD_CACHE_DIR="$(go env GOMODCACHE)" \
    syft "dir:$scan_dir" --select-catalogers go -o spdx-json="$output"
  assert_scanner_spdx_inventory_matches "$source_sbom" "$output"

  # Reviewed overrides correct scanner detection only for exact module versions.
  while IFS="$(printf '\t')" read -r package version license; do
    [[ -n "$package" ]] || continue
    matches="$(jq --arg name "$package" --arg version "$version" '[.packages[] | select(.name == $name and .versionInfo == $version)] | length' "$output")"
    [[ "$matches" == "1" ]] || {
      echo "Expected exactly one $name SBOM package for reviewed license override $package@$version; found $matches" >&2
      return 1
    }
  done < <(jq -r --arg tool "$name" '.[] | select(.tools | index($tool)) | [.name, .version, .license] | @tsv' .github/scanner-license-overrides.json)

  jq --arg tool "$name" --slurpfile overrides .github/scanner-license-overrides.json '
    .packages |= map(
      . as $package
      | ([$overrides[0][] | select((.tools | index($tool)) and .name == $package.name and .version == $package.versionInfo)] | first) as $override
      | if $override == null then .
        else .licenseDeclared = $override.license
          | .licenseConcluded = $override.license
          | .licenseComments = ("DEC-086 reviewed exact-version override; source: " + $override.source + "; basis: " + $override.basis)
        end
    )
  ' "$output" > "$output.tmp"
  mv "$output.tmp" "$output"
  if grant check --config .github/sbom-license-policy.yaml "$output" 2>&1 | tee "$ARTIFACT_DIR/$name-module-license-report.txt"; then
    echo "PASS: $name scanner dependency license policy"
  else
    LICENSE_POLICY_FAILURE=1
  fi
}

build_scanner_module_license_sbom "$ARTIFACT_DIR/syft_${SYFT_VERSION}_linux_amd64.sbom" syft
build_scanner_module_license_sbom "$ARTIFACT_DIR/grant_${GRANT_VERSION}_linux_amd64.sbom" grant
if grant check --config .github/sbom-license-policy.yaml "$ARTIFACT_DIR/govulncheck.spdx.json" 2>&1 | tee "$ARTIFACT_DIR/govulncheck-license-report.txt"; then
  echo "PASS: govulncheck binary dependency license policy"
else
  LICENSE_POLICY_FAILURE=1
fi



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

if [[ "$LICENSE_POLICY_FAILURE" -ne 0 ]]; then
  echo "One or more dependency graphs contain licenses outside the strict DEC-086 allow-list; inspect each retained Grant report." >&2
  exit 1
fi

printf 'Supply-chain artifacts written to %s\n' "$ARTIFACT_DIR"
