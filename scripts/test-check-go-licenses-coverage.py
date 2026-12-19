#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "check-go-licenses-coverage.py"
SPEC = importlib.util.spec_from_file_location("go_licenses_coverage", SOURCE)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class CoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.modules = [
            {"Path": "example.com/root", "Version": "v1.0.0", "Main": True},
            {"Path": "example.com/lib", "Version": "v1.2.0"},
            {"Path": "example.com/lib/sub", "Version": "v2.0.0"},
        ]
        self.report = self.root / "licenses.csv"
        self.report.write_text(
            "example.com/root/app,https://example.com/LICENSE,Apache-2.0\n"
            "example.com/lib/pkg,https://example.com/LICENSE,MIT\n"
            "example.com/lib/sub/pkg,https://example.com/LICENSE,BSD-3-Clause\n"
            "fmt,,BSD-3-Clause\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_policy_requires_known_licenses_and_no_ignores(self) -> None:
        policy = self.root / "policy.yaml"
        policy.write_text(
            "allow:\n  - Apache-2.0\n  - MIT\n"
            "require-license: true\nrequire-known-license: true\nignore-packages: []\n",
            encoding="utf-8",
        )
        self.assertEqual(MODULE.load_policy(policy), {"Apache-2.0", "MIT"})
        policy.write_text(
            "allow:\n  - MIT\n"
            "require-license: true\nrequire-known-license: true\nignore-packages: [example.com/ignored]\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ScanError, "ignores are not permitted"):
            MODULE.load_policy(policy)
        policy.write_text(
            "allow:\n  - MIT\n"
            "require-license: true\nrequire-known-license: false\nignore-packages: []\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ScanError, "known license"):
            MODULE.load_policy(policy)

    def test_first_party_epul_is_recorded_outside_dependency_allowlist(self) -> None:
        license_path = self.root / "LICENSE"
        license_path.write_text(
            "Euryphos Personal Use License (EPUL) 1.0\\n"
            "Copyright (c) Euryphos contributors.\\n",
            encoding="utf-8",
        )
        self.report.write_text(
            "example.com/root/cmd,https://example.com/LICENSE,Unknown\\n"
            "example.com/lib/pkg,https://example.com/LICENSE,MIT\\n"
            "example.com/lib/sub/pkg,https://example.com/LICENSE,BSD-3-Clause\\n",
            encoding="utf-8",
        )
        result = MODULE.evaluate(
            self.modules, [self.report],
            {"MIT", "BSD-3-Clause"},
            first_party_license_file=license_path,
        )
        by_path = {row["path"]: row for row in result["modules"]}
        self.assertEqual(result["covered_third_party_module_count"], 2)
        self.assertEqual(by_path["example.com/root"]["licenses"], [])
        self.assertEqual(
            by_path["example.com/root"]["first_party_license"]["label"],
            "Euryphos Personal Use License (EPUL) 1.0",
        )
        self.assertEqual(
            by_path["example.com/root"]["first_party_scanner_labels"],
            ["Unknown"],
        )
        self.assertEqual(
            by_path["example.com/lib"]["licenses"],
            ["MIT"],
        )
        self.assertNotIn("Euryphos Personal Use License (EPUL) 1.0", result["allowlist"])

    def test_first_party_license_header_is_exact_and_fail_closed(self) -> None:
        license_path = self.root / "LICENSE"
        license_path.write_text("Some other license\\n", encoding="utf-8")
        with self.assertRaisesRegex(MODULE.ScanError, "exact EPUL 1.0"):
            MODULE.load_first_party_license(license_path)

    def test_first_party_separation_does_not_allow_denied_dependencies(self) -> None:
        license_path = self.root / "LICENSE"
        license_path.write_text(
            "Euryphos Personal Use License (EPUL) 1.0\\n",
            encoding="utf-8",
        )
        self.report.write_text(
            "example.com/root/cmd,,Unknown\\n"
            "example.com/lib/pkg,,MPL-2.0\\n"
            "example.com/lib/sub/pkg,,BSD-3-Clause\\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ScanError, "DEC-086 rejected"):
            MODULE.evaluate(
                self.modules, [self.report],
                {"MIT", "BSD-3-Clause"},
                first_party_license_file=license_path,
            )

    def test_longest_module_prefix_and_standard_library(self) -> None:
        result = MODULE.evaluate(
            self.modules, [self.report],
            {"Apache-2.0", "MIT", "BSD-3-Clause"},
        )
        self.assertEqual(result["module_count"], 3)
        self.assertEqual(result["covered_module_count"], 3)
        self.assertEqual(result["standard_library_rows"], 1)
        by_path = {row["path"]: row["licenses"] for row in result["modules"]}
        self.assertEqual(by_path["example.com/lib"], ["MIT"])
        self.assertEqual(by_path["example.com/lib/sub"], ["BSD-3-Clause"])
        self.assertEqual(result["status"], "candidate-scan-pass-not-authorized")

    def test_missing_module_coverage_fails(self) -> None:
        self.report.write_text(
            "example.com/root/app,,Apache-2.0\n"
            "example.com/lib/pkg,,MIT\n",
            encoding="utf-8",
        )
        with self.assertRaises(MODULE.ScanError):
            MODULE.evaluate(self.modules, [self.report], {"Apache-2.0", "MIT"})

    def test_denied_license_fails(self) -> None:
        self.report.write_text(
            "example.com/root/app,,Apache-2.0\n"
            "example.com/lib/pkg,,MPL-2.0\n"
            "example.com/lib/sub/pkg,,BSD-3-Clause\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ScanError, "DEC-086 rejected"):
            MODULE.evaluate(
                self.modules, [self.report],
                {"Apache-2.0", "MIT", "BSD-3-Clause"},
            )

    def test_unknown_license_fails(self) -> None:
        self.report.write_text("example.com/lib/pkg,,Unknown\n", encoding="utf-8")
        with self.assertRaisesRegex(MODULE.ScanError, "unknown license"):
            MODULE.evaluate(self.modules, [self.report], {"MIT"})

    def test_unmapped_third_party_package_fails(self) -> None:
        self.report.write_text("unmapped.example/evil/pkg,,MIT\n", encoding="utf-8")
        with self.assertRaisesRegex(MODULE.ScanError, "do not map"):
            MODULE.evaluate(self.modules, [self.report], {"MIT"})

    def test_json_stream_rejects_duplicate_module_paths(self) -> None:
        path = self.root / "modules.jsonl"
        path.write_text(
            json.dumps({"Path": "example.com/lib"}) + "\n"
            + json.dumps({"Path": "example.com/lib"}) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ScanError, "duplicate"):
            MODULE.load_json_stream(path)

    def test_json_stream_accepts_concatenated_go_output(self) -> None:
        path = self.root / "modules.jsonl"
        path.write_text(
            json.dumps({"Path": "example.com/a", "Version": "v1"}) + "\n"
            + json.dumps({"Path": "example.com/b", "Version": "v2"}) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(len(MODULE.load_json_stream(path)), 2)

    def test_only_verified_first_party_license_discovery_error_is_separate(self) -> None:
        license_path = self.root / "LICENSE"
        license_path.write_text(
            "Euryphos Personal Use License (EPUL) 1.0\\n",
            encoding="utf-8",
        )
        MODULE.load_first_party_license(license_path)
        stderr = self.root / "stderr.log"
        stderr.write_text(
            'E1219 report.go:148] Error identifying license for "example.com/root/cmd": no license found\\n',
            encoding="utf-8",
        )
        warnings = MODULE.read_stderr_logs([stderr], self.modules, True)
        self.assertEqual(
            warnings[0]["classification"],
            "verified-first-party-license-recorded-separately",
        )

    def test_third_party_license_discovery_error_still_fails(self) -> None:
        license_path = self.root / "LICENSE"
        license_path.write_text(
            "Euryphos Personal Use License (EPUL) 1.0\\n",
            encoding="utf-8",
        )
        MODULE.load_first_party_license(license_path)
        stderr = self.root / "stderr.log"
        stderr.write_text(
            'E1219 report.go:148] Error identifying license for "example.com/lib/pkg": no license found\\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(MODULE.ScanError, "error/fatal"):
            MODULE.read_stderr_logs([stderr], self.modules, True)

    def test_stderr_warnings_are_preserved_but_fatal_errors_fail(self) -> None:
        warning = self.root / "warning.log"
        warning.write_text("W0000 non-Go assembly source could not be inspected\n", encoding="utf-8")
        result = MODULE.read_stderr_logs([warning], self.modules, False)
        self.assertEqual(len(result), 1)
        error = self.root / "error.log"
        error.write_text("E0001 failed to resolve license\n", encoding="utf-8")
        with self.assertRaisesRegex(MODULE.ScanError, "error/fatal"):
            MODULE.read_stderr_logs([error], self.modules, False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
