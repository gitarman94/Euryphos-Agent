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
: "${GITHUB_SHA:=local}"
TOOLS_DIR="${RUNNER_TEMP}/euryphos-agent-sbom-tools"
ARTIFACT_DIR="${ROOT}/artifacts/supply-chain"
rm -rf "$TOOLS_DIR" "$ARTIFACT_DIR"
mkdir -p "$TOOLS_DIR/bin" "$ARTIFACT_DIR"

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

# govulncheck is installed from its exact Go module version. Go verifies the
# module through its checksum database; no unpinned @latest installation.
GOBIN="$TOOLS_DIR/bin" go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
printf '%s\n' 'Go Vulnerability Database records are CC-BY-4.0; source: https://vuln.go.dev/' > "$ARTIFACT_DIR/govulncheck-data-attribution.txt"
govulncheck -version | tee "$ARTIFACT_DIR/govulncheck-version.txt"
grep -F "$GOVULNCHECK_VERSION" "$ARTIFACT_DIR/govulncheck-version.txt"

# Preserve and verify the official SBOMs distributed with the exact scanner
# releases. These are the primary component inventories for Syft and Grant.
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

# Populate the Go module cache so Syft can resolve license files for the
# exact modules declared by the Agent's go.mod without copying entire source
# repositories (which contain unrelated workflows, examples and nested builds).
go mod download all

# Generate machine-readable SBOMs for the complete repository/module graph and
# the exact govulncheck binary used by this pipeline.
syft dir:. -o spdx-json="$ARTIFACT_DIR/euryphos-agent.spdx.json"
syft dir:. -o cyclonedx-json="$ARTIFACT_DIR/euryphos-agent.cyclonedx.json"
SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
  SYFT_GOLANG_LOCAL_MOD_CACHE_DIR="$(go env GOMODCACHE)" \
  syft "$TOOLS_DIR/bin/govulncheck" -o spdx-json="$ARTIFACT_DIR/govulncheck.spdx.json"

# Keep the product's dependency license gate scoped to the modules actually
# selected by Euryphos. Evaluate each external scanner independently from its
# checksum-verified official release SBOM (Syft/Grant) or exact installed
# binary SBOM (govulncheck). This avoids conflating three distinct inventories
# into one synthetic source tree while preserving fail-closed license checks
# for every adopted scanner and the product dependency graph.
SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
  SYFT_GOLANG_LOCAL_MOD_CACHE_DIR="$(go env GOMODCACHE)" \
  syft dir:. --select-catalogers go -o spdx-json="$ARTIFACT_DIR/project-go-modules.spdx.json"

# Apply only reviewed, exact-version upstream license evidence. Every override
# must match exactly one package; no missing or ambiguous mapping is accepted.
while IFS="$(printf '\t')" read -r package version license; do
  [[ -n "$package" ]] || continue
  matches="$(jq --arg name "$package" --arg version "$version" '[.packages[] | select(.name == $name and .versionInfo == $version)] | length' "$ARTIFACT_DIR/project-go-modules.spdx.json")"
  [[ "$matches" == "1" ]] || {
    echo "Expected exactly one SBOM package for reviewed license override $package@$version; found $matches" >&2
    exit 1
  }
done < <(jq -r '.[] | [.name, .version, .license] | @tsv' .github/sbom-license-overrides.json)

# The product itself is not a third-party dependency and may use its separate
# commercial license. Retain it in the full SBOM, but exclude only that root
# package from the third-party dependency license decision.
root_count="$(jq '[.packages[] | select(.name == "github.com/gitarman94/euryphos-agent")] | length' "$ARTIFACT_DIR/project-go-modules.spdx.json")"
[[ "$root_count" == "1" ]] || {
  echo "Expected exactly one Euryphos-Agent root package in the Go SBOM; found $root_count" >&2
  exit 1
}
jq --slurpfile overrides .github/sbom-license-overrides.json '
  . as $document
  | [$document.packages[] | select(.name == "github.com/gitarman94/euryphos-agent") | .SPDXID] as $project_ids
  | .packages |= map(
      . as $package
      | ([$overrides[0][] | select(.name == $package.name and .version == $package.versionInfo)] | first) as $override
      | if $override == null then .
        else .licenseDeclared = $override.license
          | .licenseConcluded = $override.license
          | .licenseComments = ("DEC-086 reviewed exact-version override; source: " + $override.source + "; basis: " + $override.basis)
        end
    )
  | .packages |= map(select(.name != "github.com/gitarman94/euryphos-agent"))
  | .relationships |= map(
      select(
        (.spdxElementId as $id | $project_ids | index($id) | not)
        and (.relatedSpdxElement as $id | $project_ids | index($id) | not)
      )
    )
' "$ARTIFACT_DIR/project-go-modules.spdx.json" > "$ARTIFACT_DIR/project-dependencies.spdx.json"
grant check --config .github/sbom-license-policy.yaml "$ARTIFACT_DIR/project-dependencies.spdx.json" 2>&1 | tee "$ARTIFACT_DIR/project-module-license-report.txt"

# Enrich each official scanner release SBOM with license evidence from the
# exact Go module source versions it declares. The upstream release SBOM is the
# inventory authority; this derived SBOM adds local license-file discovery.
build_scanner_module_license_sbom() {
  local source_sbom="$1" name="$2"
  local scan_dir="$TOOLS_DIR/$name-module-license-scan"
  local output="$ARTIFACT_DIR/$name-module-sources.spdx.json"
  local module version

  mkdir -p "$scan_dir"
  {
    printf 'module euryphos-scanner-license-inventory\n\ngo 1.23.0\n\nrequire (\n'
    jq -r '.artifacts[]? | select(.type == "go-module" and .version != "" and .version != "UNKNOWN" and .name != "golang.org/toolchain" and .name != "stdlib" and (.name | startswith("golang.org/x/telemetry") | not)) | [.name, .version] | @tsv' "$source_sbom" |
      LC_ALL=C sort -u |
      while IFS="$(printf '\t')" read -r module version; do
        [[ -n "$module" && -n "$version" ]] || continue
        printf '  %s %s\n' "$module" "$version"
      done
    printf ')\n'
  } > "$scan_dir/go.mod"

  # Resolve the complete scanner dependency module graph in one Go command.
  # This avoids re-resolving and re-downloading overlapping transitive graphs
  # once per module in large official scanner SBOMs.
  (cd "$scan_dir" && GOWORK=off go mod download all)

  SYFT_GOLANG_SEARCH_LOCAL_MOD_CACHE_LICENSES=true \
    SYFT_GOLANG_LOCAL_MOD_CACHE_DIR="$(go env GOMODCACHE)" \
    syft "dir:$scan_dir" --select-catalogers go -o spdx-json="$output"

  # Apply exact, reviewed upstream software-license evidence where Syft
  # associates documentation or bundled notice files with the Go module's
  # code package. Each override is scoped to one scanner and exact version.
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
  grant check --config .github/sbom-license-policy.yaml "$output" 2>&1 | tee "$ARTIFACT_DIR/$name-module-license-report.txt"
}


build_scanner_module_license_sbom "$ARTIFACT_DIR/syft_${SYFT_VERSION}_linux_amd64.sbom" syft
build_scanner_module_license_sbom "$ARTIFACT_DIR/grant_${GRANT_VERSION}_linux_amd64.sbom" grant
grant check --config .github/sbom-license-policy.yaml "$ARTIFACT_DIR/govulncheck.spdx.json" 2>&1 | tee "$ARTIFACT_DIR/govulncheck-license-report.txt"

# JSON mode preserves findings without making an untriaged vulnerability
# baseline block every source change. govulncheck uses exit code 3 when it finds
# vulnerabilities; treat that as a report, but fail on actual scanner errors.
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
