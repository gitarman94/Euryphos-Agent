#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd)"
source "$ROOT/scripts/ci-sbom-lib.sh"

TEST_DIR="$(mktemp -d)"
trap 'rm -rf "$TEST_DIR"' EXIT

reference="$TEST_DIR/reference.spdx.json"
candidate="$TEST_DIR/candidate.spdx.json"
cat > "$reference" <<'JSON'
{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {"name":"github.com/gitarman94/euryphos-agent","SPDXID":"SPDXRef-Agent","sourceInfo":"acquired package info from go module information: /go.mod"},
    {"name":"github.com/example/one","SPDXID":"SPDXRef-One","sourceInfo":"acquired package info from go module information: /one/go.mod"},
    {"name":"github.com/example/two","SPDXID":"SPDXRef-Two","sourceInfo":"acquired package info from go module information: /two/go.mod"}
  ],
  "relationships": [
    {"spdxElementId":"SPDXRef-Agent","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-One"}
  ]
}
JSON
cp "$reference" "$candidate"

assert_spdx_go_inventory_matches \
  "$reference" "$candidate" "github.com/gitarman94/euryphos-agent"

dependencies="$TEST_DIR/project-dependencies.spdx.json"
exclude_spdx_package_by_name "$candidate" "$dependencies" "github.com/gitarman94/euryphos-agent"
jq -e '
  ([.packages[] | select(.name == "github.com/gitarman94/euryphos-agent")] | length) == 0
  and ([.packages[] | select(.name == "github.com/example/one" or .name == "github.com/example/two")] | length) == 2
  and ([.relationships[]? | select(.spdxElementId == "SPDXRef-Agent" or .relatedSpdxElement == "SPDXRef-Agent")] | length) == 0
' "$dependencies" >/dev/null

cat > "$TEST_DIR/incomplete.spdx.json" <<'JSON'
{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {"name":"github.com/gitarman94/euryphos-agent","SPDXID":"SPDXRef-Agent","sourceInfo":"acquired package info from go module information: /go.mod"},
    {"name":"github.com/example/one","SPDXID":"SPDXRef-One","sourceInfo":"acquired package info from go module information: /one/go.mod"}
  ],
  "relationships": []
}
JSON
if assert_spdx_go_inventory_matches \
  "$reference" "$TEST_DIR/incomplete.spdx.json" "github.com/gitarman94/euryphos-agent"; then
  echo "Incomplete Go module SBOM unexpectedly passed inventory validation" >&2
  exit 1
fi

cat > "$TEST_DIR/empty.spdx.json" <<'JSON'
{"spdxVersion":"SPDX-2.3","packages":[],"relationships":[]}
JSON
if assert_spdx_go_inventory_matches \
  "$reference" "$TEST_DIR/empty.spdx.json" "github.com/gitarman94/euryphos-agent"; then
  echo "Empty Go module SBOM unexpectedly passed inventory validation" >&2
  exit 1
fi

echo "PASS: Agent Go inventory parity, exact root exclusion, and empty/incomplete SBOM rejection"
