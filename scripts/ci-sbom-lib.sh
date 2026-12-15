#!/usr/bin/env bash
set -Eeuo pipefail

write_staged_go_module_manifest() {
  local module_path="$1"
  local manifest_path="$2"

  if [[ -z "$module_path" || "$module_path" =~ [[:space:]] ]]; then
    echo "Invalid Go module path for license inventory: $module_path" >&2
    return 1
  fi

  mkdir -p "$(dirname -- "$manifest_path")"
  printf 'module %s\n\ngo 1.27.0\n' "$module_path" > "$manifest_path"
}

assert_spdx_module_inventory() {
  local spdx_path="$1"
  local module_map_path="$2"
  local expected_modules actual_modules

  [[ -s "$spdx_path" ]] || {
    echo "Go module license SBOM is missing or empty: $spdx_path" >&2
    return 1
  }
  [[ -s "$module_map_path" ]] || {
    echo "Go module source map is missing or empty: $module_map_path" >&2
    return 1
  }

  expected_modules="$(awk -F '\t' 'NF >= 3 { count++ } END { print count + 0 }' "$module_map_path")"
  actual_modules="$(jq -er '[.packages[] | select((.sourceInfo // "") | startswith("acquired package info from go module information:"))] | length' "$spdx_path")"

  if [[ "$expected_modules" -le 0 || "$actual_modules" -ne "$expected_modules" ]]; then
    echo "Go module license SBOM inventory mismatch: expected $expected_modules module packages, found $actual_modules" >&2
    return 1
  fi
}
