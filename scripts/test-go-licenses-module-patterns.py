#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "go-licenses-module-patterns.py"
SPEC = importlib.util.spec_from_file_location("go_licenses_module_patterns", SOURCE)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ModulePatternTests(unittest.TestCase):
    def read_inventory(self, records: list[dict]) -> list[dict]:
        with tempfile.TemporaryDirectory() as td:
            inventory = Path(td) / "modules.jsonl"
            inventory.write_text(
                "".join(json.dumps(record) + "\\n" for record in records),
                encoding="utf-8",
            )
            return MODULE.read_modules(inventory)

    def test_emits_every_selected_dependency_and_skips_main_and_toolchain(self) -> None:
        modules = self.read_inventory([
            {"Path": "modernc.org/cc/v3", "Version": "v3.0.0", "Indirect": True},
            {"Path": "github.com/example/direct", "Version": "v1.2.3", "Indirect": False},
            {"Path": "github.com/example/root", "Version": "", "Main": True},
            {"Path": "golang.org/toolchain", "Version": "go1.27.5", "Indirect": True},
            {"Path": "golang.org/x/tools", "Version": "v0.36.0", "Indirect": True},
        ])
        self.assertEqual(
            MODULE.package_patterns(modules),
            [
                "github.com/example/direct/...",
                "golang.org/x/tools/...",
                "modernc.org/cc/v3/...",
            ],
        )

    def test_rejects_empty_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inventory = Path(td) / "empty.jsonl"
            inventory.write_text("", encoding="utf-8")
            with self.assertRaisesRegex(MODULE.PatternError, "inventory is empty"):
                MODULE.read_modules(inventory)

    def test_rejects_duplicate_module_paths_even_if_versions_differ(self) -> None:
        with self.assertRaisesRegex(MODULE.PatternError, "duplicate selected module path"):
            self.read_inventory([
                {"Path": "example.com/lib", "Version": "v1.0.0"},
                {"Path": "example.com/lib", "Version": "v1.1.0"},
            ])

    def test_rejects_missing_third_party_version(self) -> None:
        modules = self.read_inventory([{"Path": "example.com/lib"}])
        with self.assertRaisesRegex(MODULE.PatternError, "no selected version"):
            MODULE.package_patterns(modules)

    def test_rejects_invalid_module_paths(self) -> None:
        for invalid in ("", "/absolute/module", "example.com//bad", "example.com/bad path", "example.com/../bad"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(MODULE.PatternError):
                    self.read_inventory([{"Path": invalid, "Version": "v1.0.0"}])

    def test_reads_concatenated_json_records_and_writes_sorted_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            inventory = Path(td) / "modules.jsonl"
            inventory.write_text(
                json.dumps({"Path": "example.com/z", "Version": "v1.0.0"}) + "\\n"
                + json.dumps({"Path": "example.com/root", "Version": "", "Main": True}) + "\\n"
                + json.dumps({"Path": "example.com/a", "Version": "v2.0.0"}),
                encoding="utf-8",
            )
            modules = MODULE.read_modules(inventory)
            self.assertEqual(
                MODULE.package_patterns(modules),
                ["example.com/a/...", "example.com/z/..."],
            )


if __name__ == "__main__":
    unittest.main()
