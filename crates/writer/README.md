# xila-package-writer

Deterministic **host-only** USTAR archive builder. It embeds the versioned
Miniserde JSON manifest first, an optional detached Ed25519 signature
second, and the declared regular-file payloads in manifest order.
File sizes and SHA-256 hashes are checked before writing.

## Example

```rust
use xila_package_manifest::{Manifest, ManifestFile, FORMAT_VERSION, XilaVersion};
use xila_package_writer::{SourceFile, write_package};

let manifest = Manifest {
    schema: Some(xila_package_manifest::SCHEMA_URL.into()),
    format_version: FORMAT_VERSION,
    name: "example.xila.example".into(),
    version: "1.0.0".into(),
    target: "wasm32-wasip1".into(),
    xila_version: XilaVersion::new(0, 1),
    capabilities: vec![],
    files: vec![ManifestFile {
        path: "executables/example.wasm".into(),
        size: 3,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
    }],
    application: None,
    metadata: None,
};
let mut archive = Vec::new();
write_package(
    &mut archive,
    &manifest,
    &[SourceFile { path: "executables/example.wasm", bytes: b"abc" }],
    None,
).unwrap();
assert!(!archive.is_empty());
```

The writer deliberately emits no compression, links, directories,
GNU long-name extensions or PAX records. Filenames must be ASCII and fit
within the 99-byte USTAR profile supported by the paired reader.

A `None` signature produces an **unsigned, development-only archive**.
The writer does not handle private keys, publisher authorization or
repository policy. Signed publication requires a separate, reviewed
signing workflow and a production-ready signature protocol.

## Design decisions

- [0002. Use miniserde for JSON, with one owner for the canonical encodings](../../documentation/decisions/0002-miniserde-json-and-canonical-encodings.md)
- [0003. Keep the crates private and release the binary with release-plz in git-only mode](../../documentation/decisions/0003-private-crates-and-git-only-releases.md)
- [0004. Use a restricted uncompressed USTAR container for .xpk packages](../../documentation/decisions/0004-restricted-uncompressed-ustar-container.md)
- [0006. Share the no_std inventory, hash and signing code between host and device](../../documentation/decisions/0006-share-no-std-bundle-code.md)
- [0010. Sign packages in CI with a secret-backed Ed25519 key](../../documentation/decisions/0010-ci-signing-with-secret-backed-key.md)
- [0017. Keep version 1 packages uncompressed and defer per-file LZ4](../../documentation/decisions/0017-uncompressed-v1-and-deferred-lz4.md)
