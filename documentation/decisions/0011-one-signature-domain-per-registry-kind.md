# 0011. Use one signature domain per registry document kind

- Status: Accepted. Record 0021 replaces the content of `index.json` and the reason for the entry signatures
- Date: 2026-11-04
- Source: Recorded (https://github.com/xila-project/package_manager/pull/49, https://github.com/xila-project/package_manager/pull/82, https://github.com/xila-project/package_manager/blob/main/documentation/registry-trust.md)
- Crates: manifest, manager
- Review trigger: a new registry document kind needs a signature domain

## Context

The registry publishes several JSON documents. These are `root.json`, `index.json`, entries, developer key files and namespace files. Each gets a detached `.sig`. Without domain separation, a signature made for one document kind could be replayed as the signature of another kind.

## Decision

Every registry document is signed over `DOMAIN || u32_le(length) || exact file bytes`. Each document kind has one domain constant. The constants are `XILA-REGISTRY-ROOT-V1\0`, `XILA-REGISTRY-INDEX-V1\0`, `XILA-REGISTRY-ENTRY-V1\0`, `XILA-REGISTRY-DEVELOPER-KEY-V1\0` and `XILA-REGISTRY-NAMESPACE-V1\0` (in `xila-package-manifest`). The signature is a raw 64-byte strict Ed25519 signature in `<file>.sig`. The `index.json` carries an increasing `version` (signing time), an `expires` time and the SHA-256 and size of every listed file. A device therefore rejects stale, rolled-back or mixed metadata. Per-file signatures let a small device verify one entry without holding the whole index. The trust chain that decides which keys a device pins (root, repository, developer) is recorded in the workspace repository.

## Impact on the design priorities

- RAM: a device verifies one file at a time. The index is checked against persisted versions. Not measured on hardware.
- Flash memory: 64 bytes per signed file.
- CPU time: one Ed25519 verification per document. Not measured.
- Security and stability: domain separation blocks cross-kind replay. The index blocks rollback and mix-and-match. Expiry blocks freeze attacks.
- Maintainability: one `signed_message` construction for all kinds, owned by the manifest crate (record 0002).

## Alternatives that were rejected

- One shared domain for all registry files was rejected. A signature for one kind would verify as another.
- Signing only the index was rejected. A device too small for the index still needs to verify a single entry's origin.

## Consequences

Adding a document kind means adding a domain constant and a format version. Reusing a domain for a new kind is forbidden.

## References

- `crates/manifest/src/trust.rs`
- `schemas/registry-root.schema.json`, `schemas/registry-index.schema.json`
- https://github.com/xila-project/package_manager/pull/49
