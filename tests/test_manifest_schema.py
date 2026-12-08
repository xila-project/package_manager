"""Repository-hosted JSON Schema regression tests for experimental version 3 manifests.

Requires: python -m pip install jsonschema==4.25.1
This test checks *editor-facing* structural validation. Runtime trust, hashing,
path uniqueness and cross-file shortcut resolution are checked in Rust.
"""
import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_URL = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/package-manifest.schema.json"
SCHEMA = json.loads((ROOT / "schemas/package-manifest.schema.json").read_text(encoding="utf-8"))
FIXTURE = json.loads((ROOT / "tests/fixtures/package-workflow-manifest.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)


class ManifestSchemaTests(unittest.TestCase):
    def test_schema_is_valid_and_points_to_canonical_github_path(self):
        Draft202012Validator.check_schema(SCHEMA)
        self.assertEqual(SCHEMA["$id"], SCHEMA_URL)
        self.assertEqual(FIXTURE["$schema"], SCHEMA_URL)

    def test_standalone_executable_package(self):
        VALIDATOR.validate(FIXTURE)
        self.assertEqual(FIXTURE["format_version"], 4)
        package = copy.deepcopy(FIXTURE)
        package["$schema"] = None
        VALIDATOR.validate(package)

    def test_application_bundle(self):
        bundle = copy.deepcopy(FIXTURE)
        bundle["files"].append({
            "path": "resources/icon.png",
            "size": 3,
            "sha256": "a" * 64,
        })
        bundle["files"].append({
            "path": "shortcuts/example.json",
            "size": 120,
            "sha256": "b" * 64,
        })
        VALIDATOR.validate(bundle)

    def test_rejects_invalid_shortcut_paths_and_sizes(self):
        for path, size in [
            ("shortcut.json", 16),
            ("shortcuts", 16),
            ("shortcuts/.main.json", 16),
            ("shortcuts/nested/main.json", 16),
            ("shortcuts/main.json", 2049),
        ]:
            package = copy.deepcopy(FIXTURE)
            package["files"][0].update(path=path, size=size)
            with self.subTest(path=path, size=size):
                self.assertFalse(VALIDATOR.is_valid(package))

    def test_native_dotted_target(self):
        package = copy.deepcopy(FIXTURE)
        package["target"] = "thumbv8m.main-none-eabihf"
        VALIDATOR.validate(package)

    def test_rejects_invalid_or_unexpected_fields(self):
        invalid = copy.deepcopy(FIXTURE)
        for changes in [
            {"format_version": 1},
            {"name": "InvalidName"},
            {"name": "../escape"},
            {"version": "foo bar"},
            {"target": "wasm/invalid"},
            {"target": ".thumbv8m"},
            {"target": "thumbv8m."},
            {"target": "thumbv8m..main-none-eabi"},
            {"xila_version": 1},
            {"xila_version": "0.65536"},
            {"xila_version": "01.2"},
            {"xila_version": "+1.2"},
            {"xila_version": "1.2\n"},
            {"$schema": "https://xila.example/untrusted.schema.json"},
            {"application": []},
            {"files": []},
            {"extra": "field"},
        ]:
            candidate = dict(invalid, **changes)
            with self.subTest(changes=changes):
                self.assertFalse(VALIDATOR.is_valid(candidate))

    def test_rejects_unsafe_file_paths_and_invalid_digests(self):
        for path in ["../escape", "/absolute", "bin//bad", "./tool", ".xila/manifest.json", "bin/../escape"]:
            package = copy.deepcopy(FIXTURE)
            package["files"][0]["path"] = path
            with self.subTest(path=path):
                self.assertFalse(VALIDATOR.is_valid(package))
        package = copy.deepcopy(FIXTURE)
        package["files"][0]["sha256"] = "x" * 64
        self.assertFalse(VALIDATOR.is_valid(package))

    def test_metadata_control_characters_and_byte_limits(self):
        package = copy.deepcopy(FIXTURE)
        package["metadata"] = {
            "summary": "Shows the current weather",
            "license": "Apache-2.0 OR MIT",
            "source": "https://github.com/example/weather",
            "homepage": None,
        }
        VALIDATOR.validate(package)
        with self.subTest(test="U+0085 in summary is rejected"):
            broken = copy.deepcopy(package)
            broken["metadata"]["summary"] = "Shows\u0085weather"
            self.assertFalse(VALIDATOR.is_valid(broken))
        with self.subTest(test="129 é in summary is accepted by schema"):
            accepted = copy.deepcopy(package)
            accepted["metadata"]["summary"] = "é" * 129
            VALIDATOR.validate(accepted)
        with self.subTest(test="U+0085 in source URL is rejected"):
            broken = copy.deepcopy(package)
            broken["metadata"]["source"] = "https://github.com\u0085example/weather"
            self.assertFalse(VALIDATOR.is_valid(broken))
        with self.subTest(test="U+0085 in homepage URL is rejected"):
            broken = copy.deepcopy(package)
            broken["metadata"]["homepage"] = "https://example.com\u0085page"
            self.assertFalse(VALIDATOR.is_valid(broken))


if __name__ == "__main__":
    unittest.main()
