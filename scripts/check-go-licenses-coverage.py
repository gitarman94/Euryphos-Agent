#!/usr/bin/env python3
"""Fail-closed coverage and policy check for a go-licenses CSV scan.

This is an evaluation helper, not an approved replacement for the existing
DEC-086 SBOM/license gate. It requires every module in "go list -m -json all"
to have a known, explicitly allowed license reported by go-licenses.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Any


class ScanError(RuntimeError):
    pass


def load_json_stream(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8")
    decoder = json.JSONDecoder()
    modules: list[dict[str, Any]] = []
    offset = 0
    while offset < len(raw):
        while offset < len(raw) and raw[offset].isspace():
            offset += 1
        if offset >= len(raw):
            break
        try:
            item, offset = decoder.raw_decode(raw, offset)
        except json.JSONDecodeError as exc:
            raise ScanError(f"{path}: invalid go list module JSON at byte {exc.pos}: {exc}") from exc
        if not isinstance(item, dict) or not isinstance(item.get("Path"), str):
            raise ScanError(f"{path}: module entry lacks a Path field")
        modules.append(item)

    if not modules:
        raise ScanError(f"{path}: module inventory is empty")
    seen: set[str] = set()
    for module in modules:
        module_path = module["Path"]
        if module_path in seen:
            raise ScanError(f"{path}: duplicate selected module path {module_path}")
        seen.add(module_path)
    return modules


def load_policy(path: Path) -> set[str]:
    allowed: set[str] = set()
    in_allow = False
    require_license = False
    require_known = False
    ignores_nonempty = False

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line == "allow:":
            in_allow = True
            continue
        if line.startswith("require-license:"):
            in_allow = False
            require_license = line.split(":", 1)[1].strip().lower() == "true"
            continue
        if line.startswith("require-known-license:"):
            in_allow = False
            require_known = line.split(":", 1)[1].strip().lower() == "true"
            continue
        if line.startswith("ignore-packages:"):
            in_allow = False
            value = line.split(":", 1)[1].strip()
            ignores_nonempty = value not in ("", "[]")
            continue
        if in_allow and raw_line.startswith("  - "):
            value = raw_line[4:].strip().strip("'\"")
            if not value:
                raise ScanError(f"{path}: empty license in allow list")
            allowed.add(value)

    if not allowed:
        raise ScanError(f"{path}: DEC-086 allow list is empty or unreadable")
    if not require_license or not require_known:
        raise ScanError(f"{path}: DEC-086 must require a license and a known license")
    if ignores_nonempty:
        raise ScanError(f"{path}: DEC-086 package ignores are not permitted")
    return allowed


def module_for_package(package_path: str, modules: list[dict[str, Any]]) -> dict[str, Any] | None:
    matches = [
        module for module in modules
        if package_path == module["Path"] or package_path.startswith(module["Path"] + "/")
    ]
    if not matches:
        return None
    return max(matches, key=lambda module: len(module["Path"]))


def is_standard_library(package_path: str) -> bool:
    first = package_path.split("/", 1)[0]
    return "." not in first


def read_stderr_logs(paths: list[Path]) -> list[dict[str, Any]]:
    """Retain scanner warnings; fail only on explicit error/fatal diagnostics."""
    import re

    warnings: list[dict[str, Any]] = []
    failures: list[str] = []
    for path in paths:
        content = path.read_text(encoding="utf-8", errors="replace")
        for line in content.splitlines():
            if not line.strip():
                continue
            if re.search(r"(?i)(?:\\bERROR\\b|\\bFATAL\\b|^E\\d{4}\\s|\\bunknown license\\b|\\bfailed to (?:resolve|parse|inspect)\\b)", line):
                failures.append(f"{path}: {line}")
            else:
                warnings.append({"log": str(path), "message": line})
    if failures:
        raise ScanError("go-licenses emitted error/fatal diagnostics:\\n" + "\\n".join(failures[:80]))
    return warnings


def evaluate(
    modules: list[dict[str, Any]],
    reports: list[Path],
    allowed: set[str],
    stderr_warnings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if not reports:
        raise ScanError("no go-licenses reports were supplied")

    licenses_by_module: dict[str, set[str]] = {module["Path"]: set() for module in modules}
    report_rows = 0
    standard_library_rows = 0
    unmapped_packages: set[str] = set()

    for report_path in reports:
        with report_path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.reader(stream)
            for row_number, row in enumerate(reader, start=1):
                if not row or all(not value.strip() for value in row):
                    continue
                if len(row) != 3:
                    raise ScanError(
                        f"{report_path}:{row_number}: expected 3 CSV columns, got {len(row)}"
                    )
                package_path, _license_url, license_name = (value.strip() for value in row)
                if not package_path:
                    raise ScanError(f"{report_path}:{row_number}: empty package path")
                if not license_name or license_name.lower() in ("unknown", "unlicensed", "none"):
                    raise ScanError(
                        f"{report_path}:{row_number}: missing/unknown license for {package_path}"
                    )

                module = module_for_package(package_path, modules)
                if module is None:
                    if is_standard_library(package_path):
                        standard_library_rows += 1
                        continue
                    unmapped_packages.add(package_path)
                    continue

                licenses_by_module[module["Path"]].add(license_name)
                report_rows += 1

    if unmapped_packages:
        sample = ", ".join(sorted(unmapped_packages)[:30])
        raise ScanError(f"reported third-party packages do not map to selected modules: {sample}")

    missing = sorted(path for path, names in licenses_by_module.items() if not names)
    if missing:
        raise ScanError(
            "full module graph is not license-covered; no replacement can be accepted. "
            "Modules without a go-licenses package/license result: " + ", ".join(missing)
        )

    denied = {
        path: sorted(names - allowed)
        for path, names in licenses_by_module.items()
        if names - allowed
    }
    if denied:
        details = "; ".join(f"{path}: {', '.join(names)}" for path, names in sorted(denied.items()))
        raise ScanError(f"DEC-086 rejected candidate license results: {details}")

    inventory = []
    for module in sorted(modules, key=lambda item: item["Path"]):
        replacement = module.get("Replace") or {}
        inventory.append({
            "path": module["Path"],
            "version": module.get("Version") or ("workspace" if module.get("Main") else ""),
            "licenses": sorted(licenses_by_module[module["Path"]]),
            "main": bool(module.get("Main")),
            "indirect": bool(module.get("Indirect")),
            "replacement": {
                "path": replacement.get("Path", ""),
                "version": replacement.get("Version", ""),
            } if replacement else None,
            "go_sum": module.get("Sum", ""),
            "go_mod_sum": module.get("GoModSum", ""),
        })

    return {
        "scanner": "github.com/google/go-licenses/v2",
        "scanner_version": "v2.0.1",
        "status": "candidate-scan-pass-not-authorized",
        "module_count": len(modules),
        "covered_module_count": len(licenses_by_module),
        "licensed_package_rows": report_rows,
        "standard_library_rows": standard_library_rows,
        "stderr_warnings": stderr_warnings or [],
        "allowlist": sorted(allowed),
        "modules": inventory,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--modules", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--report", type=Path, action="append", required=True)
    parser.add_argument("--stderr", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    try:
        stderr_warnings = read_stderr_logs(args.stderr)
        modules = load_json_stream(args.modules)
        allowed = load_policy(args.policy)
        result = evaluate(modules, args.report, allowed, stderr_warnings)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(
            f"PASS: {result['covered_module_count']} selected modules have "
            f"known DEC-086-allowed licenses across {len(args.report)} platform scans"
        )
        print("NOTE: this candidate scan is not an approved SBOM or license-gate replacement")
        return 0
    except (OSError, ScanError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
