#!/usr/bin/env python3
"""Pass a Base64-encoded tagged seed to the package builder through a private file."""

from __future__ import annotations

import argparse
import base64
import binascii
import os
from pathlib import Path
import subprocess
import tempfile

SEED_VARIABLE = "XILA_DEV_SIGNING_SEED_B64"


def decode_seed(encoded: str) -> bytes:
    try:
        seed = base64.b64decode(encoded.strip(), validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError(f"{SEED_VARIABLE} must be valid Base64") from error
    if not seed:
        raise ValueError(f"{SEED_VARIABLE} is missing")
    return seed


def sign(builder: Path, manifest: Path, signature: Path, public_key: Path, *, seed_b64: str) -> None:
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("manifest must be an existing regular file")
    if signature == public_key or any(
        path.exists() or path.is_symlink() for path in (signature, public_key)
    ):
        raise ValueError("signature and public key output paths must be distinct and absent")
    seed = decode_seed(seed_b64)
    environment = {name: value for name, value in os.environ.items() if name != SEED_VARIABLE}
    with tempfile.TemporaryDirectory(prefix="xila-package-seed-") as directory:
        private_key = Path(directory) / "signing.seed"
        descriptor = os.open(private_key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(seed)
        subprocess.run(
            [builder, "key", "public", private_key, public_key], check=True, env=environment
        )
        try:
            subprocess.run(
                [builder, "manifest", "sign", manifest, private_key, signature],
                check=True,
                env=environment,
            )
        except Exception:
            public_key.unlink(missing_ok=True)
            raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builder", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("public_key", type=Path)
    args = parser.parse_args()
    sign(args.builder, args.manifest, args.signature, args.public_key,
         seed_b64=os.environ.get(SEED_VARIABLE, ""))


if __name__ == "__main__":
    main()
