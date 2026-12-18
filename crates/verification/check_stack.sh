#!/usr/bin/env bash
# Run with mise run verification:stack. Measure individual frames, not call depth.
set -euo pipefail
cd "$(dirname "$0")/../.."
target=riscv32imc-unknown-none-elf
export PATH="$(dirname "$(rustup which --toolchain "$1" cargo)"):$PATH"
tools="$(rustc --print target-libdir)/../bin"
cargo rustc --release --locked --target "$target" --target-dir target/verification-stack \
  -p xila-package-verification --features slh-dsa-sha2-128s -- \
  -Zemit-stack-sizes -Copt-level=z -Ccodegen-units=1
library="target/verification-stack/$target/release/libxila_package_verification.rlib"
"$tools/llvm-readobj" --stack-sizes "$library" | python3 -c '
import re
import sys

frames = re.findall(r"Functions: \[([^\n]*slh_dsa[^\n]*)\]\s+Size: (\S+)", sys.stdin.read())
if not any("verify_slh_dsa" in name for name, _ in frames):
    sys.exit("Missing SLH-DSA verification frame")
for name, size in frames:
    print(f"{name}: {int(size, 0)} bytes")
    if int(size, 0) > 2048:
        sys.exit("SLH-DSA frame exceeds 2048 bytes")
'
