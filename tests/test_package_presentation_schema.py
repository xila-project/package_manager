"""Package presentation schema regression tests."""

import copy
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schemas/package-presentation.schema.json").read_text(encoding="utf-8"))
VALIDATOR = Draft202012Validator(SCHEMA)
PRESENTATION = json.loads(
    (ROOT / "tests/fixtures/package-presentation.json").read_text(encoding="utf-8")
)
COMMIT = "0123456789abcdef0123456789abcdef01234567"


class PackagePresentationSchemaTests(unittest.TestCase):
    def test_accepts_complete_and_empty_documents(self):
        Draft202012Validator.check_schema(SCHEMA)
        self.assertEqual(SCHEMA["$id"], PRESENTATION["$schema"])
        VALIDATOR.validate(PRESENTATION)

        empty = copy.deepcopy(PRESENTATION)
        empty.update(readme=None, icon=None)
        VALIDATOR.validate(empty)

        sha256_revision = copy.deepcopy(PRESENTATION)
        sha256_revision["readme"]["url"] = f"https://raw.githubusercontent.com/o/r/{'f' * 64}/README.md"
        self.assertFalse(VALIDATOR.is_valid(sha256_revision))

    def test_rejects_documents_outside_the_limits(self):
        invalid_cases = [
            lambda p: p.update(format_version=2),
            lambda p: p.update(extra=True),
            lambda p: p.update(screenshots=[]),
            lambda p: p.update(name="calculator"),
            lambda p: p["readme"].update(size=32769),
            lambda p: p["readme"].update(size=0),
            lambda p: p["readme"].update(sha256="A" * 64),
            lambda p: p["readme"].update(
                url="https://raw.githubusercontent.com/xila-project/applications/main/README.md"
            ),
            lambda p: p["readme"].update(url=f"http://example.com/{COMMIT}/README.md"),
            lambda p: p["readme"].update(url=f"https://example.com/{COMMIT}/README.md?ref=main"),
            lambda p: p["readme"].update(url=f"https://{COMMIT}/README.md"),
            lambda p: p["readme"].update(url=f"https://example.com/{COMMIT[1:]}/README.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}/../main/README.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}/%2e%2e/main/README.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}/./README.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/main/{COMMIT}"),
            lambda p: p["readme"].update(url=f"https://h.example/o/{COMMIT}/README.md"),
            lambda p: p["readme"].update(url=f"https:///o/r/{COMMIT}/README.md"),
            lambda p: p["readme"].update(url=f"https://h.example:8443/o/r/{COMMIT}/README.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}//README.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}/README.md#top"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}/a\\README.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}/READ ME.md"),
            lambda p: p["readme"].update(url=f"https://h.example/o/r/{COMMIT}/{{a,b}}.md"),
            lambda p: p["icon"].update(color=[1, 2]),
            lambda p: p["icon"].update(text=""),
            lambda p: p["icon"].update(text="123456789"),
            lambda p: p["icon"].update(text="a\nb"),
        ]
        for change in invalid_cases:
            broken = copy.deepcopy(PRESENTATION)
            change(broken)
            with self.subTest(broken=broken):
                self.assertFalse(VALIDATOR.is_valid(broken))


if __name__ == "__main__":
    unittest.main()
