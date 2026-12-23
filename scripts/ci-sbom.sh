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
LICENSE_SCAN_DIR="$TOOLS_DIR/license-scan"
MODULE_SOURCE_MAP="$ARTIFACT_DIR/module-source-map.tsv"
: > "$MODULE_SOURCE_MAP"
mkdir -p "$LICENSE_SCAN_DIR"
while IFS= read -r module_version; do
  [[ -n "$module_version" ]] || continue
  module_json="$(go mod download -json "$module_version")"
  module_dir="$(printf '%s' "$module_json" | jq -r '.Dir // empty')"
  [[ -n "$module_dir" && -d "$module_dir" ]] || {
    echo "Go module source directory unavailable for $module_version" >&2
    exit 1
  }
  target_name="$(printf '%s' "$module_version" | sha256sum | cut -c1-20)"
  target_dir="$LICENSE_SCAN_DIR/$target_name"
  mkdir -p "$target_dir"
  module_path="$(printf '%s' "$module_version" | sed 's/@[^@]*$//')"
  module_version_only="$(printf '%s' "$module_version" | sed 's/^.*@//')"

  # A minimal manifest lets Syft associate only this release's root license
  # files with the exact module path. It is generated from the pinned module
  # graph because legacy modules may not ship a root go.mod.
  printf 'module %s\n\ngo 1.27.0\n' "$module_path" > "$target_dir/go.mod"
  if ! grep -Fxq "module $module_path" "$target_dir/go.mod" ||
     ! grep -Fxq "go 1.27.0" "$target_dir/go.mod"; then
    echo "Generated go.mod manifest is invalid for $module_version" >&2
    exit 1
  fi

  # Scan the module's own license evidence, not its embedded test fixtures,
  # examples, vendored projects or unrelated nested package manifests. The
  # full module/version graph remains in all-modules.txt and the release SBOM.
  shopt -s nullglob nocaseglob
  for evidence in "$module_dir"/LICENSE "$module_dir"/LICENSE.* \
                  "$module_dir"/COPYING "$module_dir"/COPYING.* \
                  "$module_dir"/NOTICE "$module_dir"/NOTICE.* \
                  "$module_dir"/PATENTS "$module_dir"/PATENTS.*; do
    [[ -f "$evidence" ]] && cp "$evidence" "$target_dir/"
  done
  shopt -u nullglob nocaseglob

  printf '%s\t%s\t%s\n' "$target_name" "$module_path" "$module_version_only" >> "$MODULE_SOURCE_MAP"
done < "$ARTIFACT_DIR/all-modules.txt"

# Syft identifies each staged Go module from its go.mod and attaches detected
# root-level license files. Restore the exact module version from the pinned
# source map; Syft cannot infer a module's released version from go.mod alone.
jq -Rn '
  reduce inputs as $line ({};
    ($line | split("\t")) as $parts |
    .[$parts[0]] = {name: $parts[1], version: $parts[2]}
  )
' "$MODULE_SOURCE_MAP" > "$ARTIFACT_DIR/module-source-map.json"

syft dir:. -o spdx-json="$ARTIFACT_DIR/euryphos-agent.spdx.json"
syft dir:. -o cyclonedx-json="$ARTIFACT_DIR/euryphos-agent.cyclonedx.json"
syft "$TOOLS_DIR/bin/govulncheck" -o spdx-json="$ARTIFACT_DIR/govulncheck.spdx.json"
syft "dir:$LICENSE_SCAN_DIR" -o spdx-json="$ARTIFACT_DIR/go-module-sources.spdx.json"

expected_modules="$(wc -l < "$MODULE_SOURCE_MAP" | tr -d '[:space:]')"
discovered_modules="$(jq '[.packages[] | select((.sourceInfo // "") | contains("acquired package info from go module information:"))] | length' "$ARTIFACT_DIR/go-module-sources.spdx.json")"
if [[ "$discovered_modules" != "$expected_modules" ]]; then
  echo "Syft discovered $discovered_modules of $expected_modules staged Go module manifests" >&2
  exit 1
fi

jq --slurpfile module_map "$ARTIFACT_DIR/module-source-map.json" '
  .packages |= map(
    if ((.sourceInfo // "") | contains("acquired package info from go module information:")) then
      (.sourceInfo | capture("/(?<id>[0-9a-f]{20})/go\\.mod$").id) as $module_id |
      ($module_map[0][$module_id] // error("missing pinned version for Go module source " + $module_id)) as $module |
      .versionInfo = $module.version |
      .externalRefs |= map(
        if .referenceCategory == "PACKAGE-MANAGER" and (.referenceLocator | startswith("pkg:golang/")) then
          .referenceLocator = (.referenceLocator + "@" + $module.version)
        else . end
      )
    else . end
  )
' "$ARTIFACT_DIR/go-module-sources.spdx.json" > "$ARTIFACT_DIR/go-module-sources.versioned.spdx.json"
mv "$ARTIFACT_DIR/go-module-sources.versioned.spdx.json" "$ARTIFACT_DIR/go-module-sources.spdx.json"

set +e
grant check --config .github/sbom-license-policy.yaml "$ARTIFACT_DIR/go-module-sources.spdx.json" 2>&1 | tee "$ARTIFACT_DIR/module-license-report.txt"
grant_status=$?
set -e
printf '%s\n' "$grant_status" > "$ARTIFACT_DIR/grant-exit-status.txt"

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
if [[ "$grant_status" -ne 0 ]]; then
  echo "Grant license policy check failed with status $grant_status" >&2
  exit "$grant_status"
fi

printf 'Supply-chain artifacts written to %s\n' "$ARTIFACT_DIR"
