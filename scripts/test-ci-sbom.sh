#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
source "$ROOT/scripts/ci-sbom-lib.sh"

TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$TEST_DIR"' EXIT

manifest="$TEST_DIR/module/go.mod"
write_staged_go_module_manifest "github.com/example/dependency" "$manifest"
manifest_json="$(GOWORK=off go mod edit -json "$manifest")"
printf '%s\n' "$manifest_json" | jq -e '
  .Module.Path == "github.com/example/dependency" and .Go == "1.27.0"
' >/dev/null

map="$TEST_DIR/module-source-map.tsv"
printf 'aaaaaaaaaaaaaaaaaaaa\tgithub.com/example/one\tv1.0.0\n' > "$map"
printf 'bbbbbbbbbbbbbbbbbbbb\tgithub.com/example/two\tv2.0.0\n' >> "$map"

sbom="$TEST_DIR/modules.spdx.json"
cat > "$sbom" <<'JSON'
{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {
      "name": "github.com/example/one",
      "versionInfo": "v1.0.0",
      "sourceInfo": "acquired package info from go module information: /tmp/aaaaaaaaaaaaaaaaaaaa/go.mod"
    },
    {
      "name": "github.com/example/two",
      "versionInfo": "v2.0.0",
      "sourceInfo": "acquired package info from go module information: /tmp/bbbbbbbbbbbbbbbbbbbb/go.mod"
    }
  ]
}
JSON

assert_spdx_module_inventory "$sbom" "$map"

cat > "$TEST_DIR/empty.spdx.json" <<'JSON'
{"spdxVersion":"SPDX-2.3","packages":[]}
JSON
if assert_spdx_module_inventory "$TEST_DIR/empty.spdx.json" "$map"; then
  echo "Empty Go module SBOM unexpectedly passed inventory validation" >&2
  exit 1
fi

cat > "$TEST_DIR/incomplete.spdx.json" <<'JSON'
{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {
      "name": "github.com/example/one",
      "versionInfo": "v1.0.0",
      "sourceInfo": "acquired package info from go module information: /tmp/aaaaaaaaaaaaaaaaaaaa/go.mod"
    }
  ]
}
JSON
if assert_spdx_module_inventory "$TEST_DIR/incomplete.spdx.json" "$map"; then
  echo "Incomplete Go module SBOM unexpectedly passed inventory validation" >&2
  exit 1
fi

echo "PASS: staged go.mod is parseable and empty/incomplete module license SBOMs fail closed"
