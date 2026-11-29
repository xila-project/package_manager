# 0001. Share one no_std verification library

- Status: Accepted
- Date: 2026-10-26
- Source: Recorded (https://github.com/xila-project/package_manager/pull/3, https://github.com/xila-project/package_manager/issues/28, https://github.com/xila-project/core/pull/537, https://github.com/xila-project/package_manager/blob/main/documentation/verification-migration.md)
- Crates: verification
- Review trigger: a target measurement shows the verification path over budget (issue #28)

## Context

Package signing and verification first ran inside Xila Core as `libraries/verification`. The package manager needs the same primitives on the host and on devices. Two copies of security-critical code would drift apart.

## Decision

This repository owns the `xila-package-verification` crate. The crate is `no_std`. It offers incremental SHA-256 (`ContentVerifier`, `Sha256Verifier`) and strict Ed25519 verification (`PublicKey::verify`) on top of the maintained `sha2` 0.11 and `ed25519-dalek` 3.0 crates. Xila writes no cryptographic algorithm. Core depends on this crate through a pinned Git commit and no longer keeps a local copy. The crate defines no package format and no trust policy. A valid signature authenticates only a signer whose public key the caller already trusts.

## Impact on the design priorities

- RAM: the verification path makes no heap allocation. The caller owns every buffer. Native tests with a counting allocator report zero allocations.
- Flash memory: the crate enables no `alloc`, `batch`, `pem`, `legacy_compatibility`, `fast` or `zeroize` feature of ed25519-dalek. Unused code therefore stays out of firmware.
- CPU time: not measured on hardware yet.
- Security and stability: verification is strict only (`verify_strict`). Key loading rejects noncanonical encodings, small-order points and mixed-order points. Errors are typed. The path fails closed.
- Maintainability: the host builder and the device reader verify identical bytes with identical code.

## Alternatives that were rejected

- Routing every hash through Core's `/devices/compute/hasher` device was rejected. The device clones a boxed digest on each read and allocates. That breaks the zero-allocation goal. The direct `sha2` dependency is kept instead. The device remains for callers that want a file interface.
- A Xila-specific SHA-256 or Ed25519 implementation was rejected. Maintained crates already exist.

## Consequences

One implementation serves the host builder, the package reader and the device installer. Peak stack and latency on an ESP32-class target are still open measurements (issue #28).

## References

- `crates/verification/README.md`
- https://github.com/xila-project/package_manager/issues/28
- https://github.com/xila-project/core/issues/536
