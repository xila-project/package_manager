"""Registry catalog schema regression tests."""

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/registry-catalog.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
CATALOG = json.loads((ROOT / "tests/fixtures/registry-catalog.json").read_text(encoding="utf-8"))


class RegistryCatalogSchemaTests(unittest.TestCase):
    def test_accepts_catalog_and_paged_index(self):
        Draft202012Validator.check_schema(SCHEMA)
        self.assertEqual(SCHEMA["$id"], CATALOG["$schema"])
        VALIDATOR.validate(CATALOG)

        empty = copy.deepcopy(CATALOG)
        empty["packages"] = []
        VALIDATOR.validate(empty)

        minimal = copy.deepcopy(CATALOG)
        minimal["packages"][0]["author"] = None
        minimal["packages"][0]["summary"] = None
        minimal["packages"][0]["license"] = None
        VALIDATOR.validate(minimal)

        presented = copy.deepcopy(CATALOG)
        presented["packages"][0]["presentation_path"] = "presentation/dev/xila/clock/0.1.0.json"
        presented["packages"][0]["icon"] = {"text": "Cl", "color": [1, 2, 3]}
        VALIDATOR.validate(presented)
        presented["packages"][0].update(presentation_path=None, icon=None)
        VALIDATOR.validate(presented)

        withdrawn = copy.deepcopy(CATALOG)
        withdrawn["packages"][0]["withdrawn"] = []
        VALIDATOR.validate(withdrawn)
        withdrawn["packages"][0]["withdrawn"] = [{"version": "0.1.0", "reason": "unsafe parser"}]
        VALIDATOR.validate(withdrawn)

        paged = {
            "$schema": SCHEMA["$id"],
            "format_version": 1,
            "index_version": 1793799993,
            "pages": ["catalog/1.json", "catalog/2.json"],
        }
        VALIDATOR.validate(paged)

    def test_rejects_invalid_catalogs(self):
        invalid_cases = [
            lambda c: c.update(format_version=2),
            lambda c: c.update(index_version=0),
            lambda c: c.update(extra=True),
            lambda c: c["packages"][0].update(targets=[]),
            lambda c: c["packages"][0].update(versions=[]),
            lambda c: c["packages"][0].update(entry_path="packages/../root.json"),
            lambda c: c["packages"][0].update(entry_path="root.json"),
            lambda c: c["packages"][0].update(name="xila.clock"),
            lambda c: c["packages"][0].update(license="MIT; rm"),
            lambda c: c.update(pages=["catalog/1.json", "catalog/2.json"]),
            lambda c: c["packages"][0].update(presentation_path="packages/dev/xila/clock/0.1.0.json"),
            lambda c: c["packages"][0].update(presentation_path="presentation/../root.json"),
            lambda c: c["packages"][0].update(icon={"text": "", "color": [1, 2, 3]}),
            lambda c: c["packages"][0].update(withdrawn=[{"version": "0.1.0"}]),
            lambda c: c["packages"][0].update(withdrawn=[{"version": "0.1.0", "reason": "\u001b[2J"}]),
            lambda c: c["packages"][0].update(icon={"text": "Cl", "color": [1, 2]}),
        ]
        for change in invalid_cases:
            broken = copy.deepcopy(CATALOG)
            change(broken)
            with self.subTest(broken=broken):
                self.assertFalse(VALIDATOR.is_valid(broken))

        self.assertFalse(
            VALIDATOR.is_valid(
                {
                    "$schema": SCHEMA["$id"],
                    "format_version": 1,
                    "index_version": 1,
                    "pages": ["catalog/1.json"],
                }
            )
        )
        self.assertFalse(
            VALIDATOR.is_valid(
                {
                    "$schema": SCHEMA["$id"],
                    "format_version": 1,
                    "index_version": 1,
                    "pages": ["catalog/0.json", "catalog/1.json"],
                }
            )
        )


if __name__ == "__main__":
    unittest.main()
