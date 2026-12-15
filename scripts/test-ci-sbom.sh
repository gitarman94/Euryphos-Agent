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
    {"name":"github.com/gitarman94/euryphos-agent","versionInfo":"v0.0.0","SPDXID":"SPDXRef-Agent","sourceInfo":"acquired package info from go module information: /go.mod"},
    {"name":"github.com/example/one","versionInfo":"v1.0.0","SPDXID":"SPDXRef-One","sourceInfo":"acquired package info from go module information: /one/go.mod"},
    {"name":"github.com/example/two","versionInfo":"v2.0.0","SPDXID":"SPDXRef-Two","sourceInfo":"acquired package info from go module information: /two/go.mod"}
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

cat > "$TEST_DIR/wrong-same-count.spdx.json" <<'JSON'
{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {"name":"github.com/gitarman94/euryphos-agent","versionInfo":"v0.0.0","SPDXID":"SPDXRef-Agent","sourceInfo":"acquired package info from go module information: /go.mod"},
    {"name":"github.com/example/one","versionInfo":"v1.0.0","SPDXID":"SPDXRef-One","sourceInfo":"acquired package info from go module information: /one/go.mod"},
    {"name":"github.com/attacker/substitute","versionInfo":"v9.9.9","SPDXID":"SPDXRef-Sub","sourceInfo":"acquired package info from go module information: /sub/go.mod"}
  ],
  "relationships": []
}
JSON
if assert_spdx_go_inventory_matches \
  "$reference" "$TEST_DIR/wrong-same-count.spdx.json" "github.com/gitarman94/euryphos-agent"; then
  echo "Same-count mismatched project inventory unexpectedly passed" >&2
  exit 1
fi

cat > "$TEST_DIR/incomplete.spdx.json" <<'JSON'
{
  "spdxVersion": "SPDX-2.3",
  "packages": [
    {"name":"github.com/gitarman94/euryphos-agent","versionInfo":"v0.0.0","SPDXID":"SPDXRef-Agent","sourceInfo":"acquired package info from go module information: /go.mod"},
    {"name":"github.com/example/one","versionInfo":"v1.0.0","SPDXID":"SPDXRef-One","sourceInfo":"acquired package info from go module information: /one/go.mod"}
  ],
  "relationships": []
}
JSON
if assert_spdx_go_inventory_matches \
  "$reference" "$TEST_DIR/incomplete.spdx.json" "github.com/gitarman94/euryphos-agent"; then
  echo "Incomplete Go module SBOM unexpectedly passed" >&2
  exit 1
fi

cat > "$TEST_DIR/empty.spdx.json" <<'JSON'
{"spdxVersion":"SPDX-2.3","packages":[],"relationships":[]}
JSON
if assert_spdx_go_inventory_matches \
  "$reference" "$TEST_DIR/empty.spdx.json" "github.com/gitarman94/euryphos-agent"; then
  echo "Empty Go module SBOM unexpectedly passed" >&2
  exit 1
fi

scanner_source="$TEST_DIR/scanner-source.syft.json"
scanner_spdx="$TEST_DIR/scanner.spdx.json"
cat > "$scanner_source" <<'JSON'
{
  "artifacts": [
    {"name":"github.com/example/scanner-one","version":"v1.0.0","type":"go-module"},
    {"name":"github.com/example/scanner-two","version":"v2.0.0","type":"go-module"},
    {"name":"stdlib","version":"go1.27.5","type":"go-module"},
    {"name":"golang.org/toolchain","version":"v1.27.5","type":"go-module"}
  ]
}
JSON
cat > "$scanner_spdx" <<'JSON'
{
  "packages": [
    {"name":"github.com/example/scanner-one","versionInfo":"v1.0.0","SPDXID":"SPDXRef-S1","sourceInfo":"acquired package info from go module information: /one/go.mod"},
    {"name":"github.com/example/scanner-two","versionInfo":"v2.0.0","SPDXID":"SPDXRef-S2","sourceInfo":"acquired package info from go module information: /two/go.mod"}
  ]
}
JSON
assert_scanner_spdx_inventory_matches "$scanner_source" "$scanner_spdx"

cat > "$TEST_DIR/scanner-wrong-same-count.spdx.json" <<'JSON'
{
  "packages": [
    {"name":"github.com/example/scanner-one","versionInfo":"v1.0.0","SPDXID":"SPDXRef-S1","sourceInfo":"acquired package info from go module information: /one/go.mod"},
    {"name":"github.com/attacker/substitute","versionInfo":"v9.9.9","SPDXID":"SPDXRef-S2","sourceInfo":"acquired package info from go module information: /sub/go.mod"}
  ]
}
JSON
if assert_scanner_spdx_inventory_matches \
  "$scanner_source" "$TEST_DIR/scanner-wrong-same-count.spdx.json"; then
  echo "Same-count mismatched scanner inventory unexpectedly passed" >&2
  exit 1
fi

cat > "$TEST_DIR/scanner-incomplete.spdx.json" <<'JSON'
{"packages":[{"name":"github.com/example/scanner-one","versionInfo":"v1.0.0","SPDXID":"SPDXRef-S1","sourceInfo":"acquired package info from go module information: /one/go.mod"}]}
JSON
if assert_scanner_spdx_inventory_matches "$scanner_source" "$TEST_DIR/scanner-incomplete.spdx.json"; then
  echo "Incomplete scanner SPDX inventory unexpectedly passed" >&2
  exit 1
fi

# License-evidence URLs must pin an immutable version tag or full commit SHA.
# Moving branch refs would make an "exact-version" override change meaning over time.
jq -e '
  all(.[];
    if (.source | startswith("https://github.com/")) then
      (.source | capture("^https://github\\.com/[^/]+/[^/]+/blob/(?<ref>[^/]+)/").ref)
      | test("^(?:[0-9a-f]{40}|v?[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?)$")
    else true end
  )
' "$ROOT/.github/scanner-license-overrides.json" >/dev/null || {
  echo "Scanner license evidence must use an immutable commit or version tag." >&2
  exit 1
}

echo "PASS: exact project/scanner module-version inventories, root exclusion, and incomplete inventory rejection"
