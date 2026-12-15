#!/usr/bin/env bash
set -Eeuo pipefail

count_spdx_go_module_packages() {
  local spdx_path="$1"
  jq -er '[.packages[] | select((.sourceInfo // "") | startswith("acquired package info from go module information:"))] | length' "$spdx_path"
}

assert_spdx_go_inventory_matches() {
  local reference_path="$1"
  local candidate_path="$2"
  local root_module="$3"
  local expected_modules actual_modules root_count

  [[ -s "$reference_path" ]] || {
    echo "Reference SPDX inventory is missing or empty: $reference_path" >&2
    return 1
  }
  [[ -s "$candidate_path" ]] || {
    echo "Go module SPDX inventory is missing or empty: $candidate_path" >&2
    return 1
  }

  expected_modules="$(count_spdx_go_module_packages "$reference_path")"
  actual_modules="$(count_spdx_go_module_packages "$candidate_path")"
  root_count="$(jq --arg name "$root_module" '[.packages[] | select(.name == $name)] | length' "$candidate_path")"

  if [[ "$expected_modules" -le 0 || "$actual_modules" -ne "$expected_modules" || "$root_count" -ne 1 ]]; then
    echo "Go module SPDX inventory mismatch: reference=$expected_modules candidate=$actual_modules root-package-count=$root_count (expected exactly one root package: $root_module)" >&2
    return 1
  fi
}

exclude_spdx_package_by_name() {
  local input_path="$1"
  local output_path="$2"
  local package_name="$3"
  local package_count

  package_count="$(jq --arg name "$package_name" '[.packages[] | select(.name == $name)] | length' "$input_path")"
  [[ "$package_count" -eq 1 ]] || {
    echo "Expected exactly one SPDX root package $package_name; found $package_count" >&2
    return 1
  }

  jq --arg name "$package_name" '
    . as $document
    | [$document.packages[] | select(.name == $name) | .SPDXID] as $excluded_ids
    | .packages |= map(select(.name != $name))
    | .relationships |= map(
        select(
          (.spdxElementId as $id | $excluded_ids | index($id) | not)
          and (.relatedSpdxElement as $id | $excluded_ids | index($id) | not)
        )
      )
  ' "$input_path" > "$output_path"
}
