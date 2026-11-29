# 0009. Generate and check registry documents only with xila-package

- Status: Accepted
- Date: 2026-11-02
- Source: Recorded (https://github.com/xila-project/package_manager/pull/44, https://github.com/xila-project/package_manager/pull/47, https://github.com/xila-project/registry/pull/7, https://github.com/xila-project/registry/blob/main/documentation/architecture.md)
- Crates: builder, manifest, manager
- Review trigger: a new registry document kind is added, or a released binary replaces the runner build

## Context

The registry repository publishes package metadata. Someone must define the entry and key file formats, validate them and verify the archives they point to. A second validator in the registry repository would drift from the format authority.

## Decision

All registry formats and rules live in this repository. A registry entry (`packages/<identifier, dots as />/<version>.json`) is generated from a signed archive with `xila-package registry entry`. It is never written by hand. It pins the archive by HTTPS URL, SHA-256 and size. It names the publisher. It copies identity, target, version, capabilities and metadata from the archive's signed manifest. `registry verify` and `registry check` reject any copied field that differs. Developer key files (`keys/developers/<id>.json`) hold the identifier, author, Ed25519 public key and namespace grants. `xila-package registry check` validates a whole registry checkout. It checks key files, entry placement, canonical bytes and namespace authorization. With `--archives`, it also checks each archive's size, digest, signature and copied fields. The registry repository runs the pinned `xila-package` binary and keeps no validator of its own. The command line never accesses the network.

## Impact on the design priorities

- RAM: the on-device side reads one entry at a time from the signed index. No global catalog is held in memory.
- Flash memory: one validator binary on the host, none on the device beyond the `no_std` trust module in `xila-package-manager`.
- CPU time: not measured.
- Security and stability: canonical bytes plus archive verification stop hand edits, substitution and tampering. The pinned binary revision makes continuous integration (CI) reproducible.
- Maintainability: the format authority stays in one repository. The registry repository only runs it.

## Alternatives that were rejected

- A Python generator and validator inside the registry repository was rejected. This is the unsigned preview of pull requests #1 and #2. It duplicated the format and had no signatures.
- Trusting HTTPS alone for registry metadata was rejected. Entries and keys are signed. Devices verify signatures, not transport.

## Consequences

Adding a field to a registry document is a format change in this repository. Every published entry must then be regenerated. `registry check` requires canonical bytes.

## References

- `schemas/registry-entry.schema.json`, `schemas/developer-key.schema.json`
- `crates/builder/src/registry.rs`
- https://github.com/xila-project/registry/pull/7
