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

GOBIN="$TOOLS_DIR/bin" go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"
govulncheck -version | tee "$ARTIFACT_DIR/govulncheck-version.txt"
grep -F "$GOVULNCHECK_VERSION" "$ARTIFACT_DIR/govulncheck-version.txt"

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
  jq -r '.artifacts[]? | select(.type == "go-module" and .version != "" and .version != "UNKNOWN" and (.name | contains("."))) | "\(.name)@\(.version)"' "$ARTIFACT_DIR/$asset" >> "$ARTIFACT_DIR/tool-modules.txt"
done

go mod download all
sort -u "$ARTIFACT_DIR/tool-modules.txt" -o "$ARTIFACT_DIR/tool-modules.txt"
while IFS= read -r module_version; do
  [[ -n "$module_version" ]] || continue
  go mod download "$module_version"
done < "$ARTIFACT_DIR/tool-modules.txt"

syft dir:. -o spdx-json="$ARTIFACT_DIR/euryphos-agent.spdx.json"
syft dir:. -o cyclonedx-json="$ARTIFACT_DIR/euryphos-agent.cyclonedx.json"
syft "$TOOLS_DIR/bin/govulncheck" -o spdx-json="$ARTIFACT_DIR/govulncheck.spdx.json"

MODULE_CACHE="$(go env GOMODCACHE)"
syft "dir:$MODULE_CACHE" --select-catalogers go -o spdx-json="$ARTIFACT_DIR/go-module-cache.spdx.json"
grant check --config .github/sbom-license-policy.yaml "$ARTIFACT_DIR/go-module-cache.spdx.json" 2>&1 | tee "$ARTIFACT_DIR/module-license-report.txt"

govulncheck -json ./... > "$ARTIFACT_DIR/govulncheck.json"

printf 'Supply-chain artifacts written to %s\n' "$ARTIFACT_DIR"
