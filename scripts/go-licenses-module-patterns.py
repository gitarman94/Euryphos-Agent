#!/usr/bin/env python3
"""Generate go-licenses package patterns for every selected Go module.

The candidate evaluator must inspect the full module graph, not only packages
reachable from the current project's imports. Go-licenses accepts Go package
patterns, so each selected dependency is expanded as <module-path>/....
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


class PatternError(ValueError):
    pass


def read_modules(path: Path) -> list[dict[str, Any]]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PatternError(f"{path}: cannot read module inventory: {exc}") from exc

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
            raise PatternError(f"{path}: invalid module JSON at byte {exc.pos}: {exc}") from exc
        if not isinstance(item, dict) or not isinstance(item.get("Path"), str):
            raise PatternError(f"{path}: module record lacks a string Path")
        modules.append(item)

    if not modules:
        raise PatternError(f"{path}: selected module inventory is empty")

    seen: dict[str, str] = {}
    for module in modules:
        module_path = module["Path"]
        version = module.get("Version") or ""
        segments = module_path.split("/")
        if not module_path or any(char.isspace() for char in module_path):
            raise PatternError(f"{path}: invalid module path {module_path!r}")
        if module_path.startswith("/") or "//" in module_path or "\\" in module_path:
            raise PatternError(f"{path}: invalid module path {module_path!r}")
        if any(segment in {".", "..", "..."} for segment in segments):
            raise PatternError(f"{path}: module path cannot be used as a safe package pattern: {module_path!r}")
        if module_path in seen:
            raise PatternError(
                f"{path}: duplicate selected module path {module_path} "
                f"({seen[module_path]!r} and {version!r})"
            )
        seen[module_path] = version

    return modules


def package_patterns(modules: list[dict[str, Any]]) -> list[str]:
    patterns: list[str] = []
    for module in modules:
        module_path = module["Path"]
        if module.get("Main") is True:
            continue
        if module_path == "golang.org/toolchain":
            # The Go toolchain module provides the compiler/runtime, not a
            # third-party package dependency whose license is scanned here.
            continue
        version = module.get("Version")
        if not isinstance(version, str) or not version.strip():
            raise PatternError(
                f"selected third-party module {module_path} has no selected version"
            )
        patterns.append(module_path + "/...")

    result = sorted(set(patterns))
    if not result:
        raise PatternError("selected module graph contains no third-party package patterns")
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--modules", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    try:
        modules = read_modules(args.modules)
        patterns = package_patterns(modules)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text("".join(pattern + "\n" for pattern in patterns), encoding="utf-8")
        print(f"Prepared {len(patterns)} explicit third-party module package patterns")
        return 0
    except (OSError, PatternError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
