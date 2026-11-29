# 0006. Share the no_std inventory, hash and signing code between host and device

- Status: Accepted
- Date: 2026-10-28
- Source: Recorded (https://github.com/xila-project/package_manager/pull/26, https://github.com/xila-project/package_manager/pull/31)
- Crates: bundle, reader, writer, builder
- Review trigger: a virtual file system adapter replaces the host-only builder duties

## Context

The host builder and the device reader both hash files, build inventories and verify signatures. Two implementations of the same rules can drift and disagree on edge cases. A device would carry duplicate code.

## Decision

The `xila-package-bundle` crate holds the portable logic. The logic is the streaming `FileHasher` on `xila-package-verification`. It includes the `Inventory` that validates and deterministically sorts entries. It includes the shared SHA-256 hexadecimal decoder. It includes the domain-separated signing message with Ed25519 verification. The crate is `no_std` plus `alloc`. It contains no `std::fs` and no `tar` dependency. The reader and the writer use the same primitives. Only the native builder keeps host duties. These are directory traversal, file copying, signing-key file reads and TAR output. The same portable code later runs inside Xila's virtual file system.

## Impact on the design priorities

- RAM: no change. The shared code allocates only the inventory and the bounded manifest.
- Flash memory: one copy of the inventory and signing logic on the device instead of two.
- CPU time: not measured.
- Security and stability: host and device verify the same bytes with the same checks. A package the host accepts is exactly what the device accepts. Golden fixtures test both sides.
- Maintainability: one implementation. Host-specific adapters can be replaced without touching the format.

## Alternatives that were rejected

- Keeping a host-only implementation and a separate device implementation was rejected. The signed-byte contract must be identical on both sides (issue #28).

## Consequences

New package features land once in `xila-package-bundle`. They work on both sides. Host-only dependencies must never leak into the microcontroller-facing crates.

## References

- `crates/bundle`
- README section "Portable logic reused by Xila"
