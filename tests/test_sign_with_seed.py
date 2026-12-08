"""Check how the signing step passes a disposable secret to the builder."""

import base64
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.sign_with_seed import SEED_VARIABLE, decode_seed, sign


class DevSigningTests(unittest.TestCase):
    def test_seed_file_is_private_and_removed(self):
        seed = b"XILA-SEED-V1\0\x01" + bytes(range(32))
        encoded = base64.b64encode(seed).decode("ascii")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            builder = root / "xila-package"
            manifest = root / "manifest"
            signature = root / "signature"
            public = root / "public"
            manifest.touch()
            calls = []

            def run(arguments, *, check, env):
                private = arguments[-2]
                self.assertEqual(private.read_bytes(), seed)
                self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
                self.assertNotIn(SEED_VARIABLE, env)
                self.assertTrue(check)
                calls.append(arguments)
                arguments[-1].touch(exist_ok=False)

            with patch.dict(os.environ, {SEED_VARIABLE: encoded}), patch(
                "tools.sign_with_seed.subprocess.run", side_effect=run
            ):
                sign(builder, manifest, signature, public, seed_b64=encoded)
                with self.assertRaises(ValueError):
                    sign(builder, manifest, signature, public, seed_b64=encoded)
            self.assertEqual([call[1:3] for call in calls], [
                ["key", "public"], ["manifest", "sign"]
            ])
            self.assertFalse(calls[0][-2].exists())

    def test_failed_signing_removes_public_key(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest"
            manifest.touch()
            public = root / "public"

            def run(arguments, **_):
                if arguments[1] == "key":
                    public.touch(exist_ok=False)
                else:
                    raise subprocess.CalledProcessError(1, arguments)

            with patch("tools.sign_with_seed.subprocess.run", side_effect=run):
                with self.assertRaises(subprocess.CalledProcessError):
                    sign(root / "builder", manifest, root / "signature", public,
                         seed_b64=base64.b64encode(b"fixture").decode("ascii"))
            self.assertFalse(public.exists())

    def test_invalid_or_missing_secret_is_rejected(self):
        for value in ("", "invalid@base64"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                decode_seed(value)
