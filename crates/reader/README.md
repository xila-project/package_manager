# xila-package-reader

The archive reader has two APIs:

- **In-memory legacy API:** `inspect_unsigned(&[u8])` and
  `verify_signed(&[u8], &SuitePublicKey)` use `TarArchiveRef` and require the
  entire archive in RAM. They remain for backwards compatibility.
- **Incremental API:** `inspect_streaming(read_block, trusted_key)` or the
  push-oriented `StreamingVerifier::push(&[u8; 512])` / `finish()` use
  `TarStreamParser` from [tar-no-std](https://crates.io/crates/tar-no-std).
  `extract_streaming(read_block, trusted_key, write)` and
  `StreamingVerifier::extract` also return each file's bytes in the same pass.

## Streaming an authenticated package

```rust,no_run
use core::convert::Infallible;
use xila_package_reader::inspect_streaming;
use xila_package_verification::SuitePublicKey;

// This illustrates the block-source contract. A real source should read from
// flash, Xila VFS, or a network stream and propagate any I/O error.
fn verify_from_blocks(
    mut next: impl FnMut(&mut [u8; 512]) -> Result<bool, Infallible>,
    trusted: &SuitePublicKey,
) {
    let manifest = inspect_streaming(&mut next, Some(trusted)).unwrap();
    assert!(manifest.file_count() > 0);
}
```

The reader verifies the suite-tagged signature over the canonical runtime
manifest and its signed message prefix before hashing the first payload. With
a trusted key, it decodes the JSON of the manifest only after this check, so
the decoder never reads bytes that the key did not sign. `inspect_unsigned`
and a streaming reader without a key decode unauthenticated JSON.
Enable `slh-dsa-sha2-128s` for hybrid or standalone SLH-DSA verification.

Every declared payload is then checked with
`xila-package-verification::ContentVerifier`: a single incremental SHA-256
state and an exact byte counter. Files do not have to fit in RAM, and content
bytes do not enter an aggregate `Vec`.

The streaming reader keeps the manifest as one `IndexedManifest`: its exact
JSON bytes (up to 64 KiB), the fields other than the file inventory and six
bytes for each of at most 128 files. It decodes the inventory entry of a file
when the TAR entry of that file arrives, so it never holds a decoded copy of
the whole inventory next to the JSON. The heap use of the manifest is about
its size. The reader also keeps the caller's 512-byte block and a temporary
buffer for the detached signature, bounded by the expected suite. It releases
the signature before streaming the payload and keeps the manifest bytes until
the caller drops the result of `finish()`. Without a trusted key, the manifest
must be canonical JSON. With a key, the reader ignores unknown members
([decision record 0041](../../documentation/decisions/0041-accept-added-members-in-signed-documents.md)).
`IndexedManifest::to_manifest()` builds the complete `Manifest` when a caller
needs it and has the heap for it. `file`, `files` and `to_manifest` return an
error when the stored bytes do not decode. `file` also returns this error for
an index past the end.

The caller **must** submit all TAR blocks and call `finish()` after EOF:
until then, even verified individual files cannot be considered an accepted
package. This catches missing double-zero terminators, truncated payloads and
extra entries. The package format permits regular-file entries only, in the
order `.xila/manifest.json`, optional `.xila/manifest.sig`, then each
declared executable or resource. Special entries (symlinks, directory headers,
PAX/GNU extensions) are rejected, despite the upstream parser's default of
skipping them. Trailing zero padding is allowed; trailing nonzero blocks are
rejected.

## Extracting while verifying

`StreamingVerifier::extract(&block)` returns `Some(FileChunk)` for blocks that
belong to a declared file: `index` in the manifest inventory, `first` (create
the file; no bytes), the payload `bytes` borrowed from the block, and `last`
(size and SHA-256 now verified). Files and their chunks arrive in manifest
order, and nothing is returned before the header signature is verified.
`StreamingVerifier::declared_file` returns the inventory entry of the file of
the last chunk. `extract_streaming` wraps this with a block source and a
`write(file, chunk)` callback. Write chunks to non-executable staging only,
and discard everything if any call or `finish()` fails.

```rust,no_run
use core::convert::Infallible;
use xila_package_reader::extract_streaming;
use xila_package_verification::SuitePublicKey;

fn install_from_blocks(
    mut next: impl FnMut(&mut [u8; 512]) -> Result<bool, Infallible>,
    trusted: &SuitePublicKey,
) {
    let manifest = extract_streaming(&mut next, Some(trusted), |file, chunk| {
        // Create `file.path` in staging when `chunk.first`, append
        // `chunk.bytes`, close it when `chunk.last`.
        let _ = (file, chunk);
        Ok(())
    })
    .unwrap();
    assert!(manifest.file_count() > 0);
}
```

**Security boundary:** on-device extraction must write to a quarantined
temporary location (not an executable/live path), check every hash and
signature and reach EOF before atomically publishing the bundle. This crate
implements only the reader/verifier and no Xila VFS or installer integration.
The caller must separately enforce publisher trust, deployment policy and
atomic activation. Successful unsigned verification is only an integrity check.

## Design decisions

- [0002. Use miniserde for JSON, with one owner for the canonical encodings](../../documentation/decisions/0002-miniserde-json-and-canonical-encodings.md)
- [0003. Keep the crates private and release the binary with release-plz in git-only mode](../../documentation/decisions/0003-private-crates-and-git-only-releases.md)
- [0004. Use a restricted uncompressed USTAR container for .xpk packages](../../documentation/decisions/0004-restricted-uncompressed-ustar-container.md)
- [0006. Share the no_std inventory, hash and signing code between host and device](../../documentation/decisions/0006-share-no-std-bundle-code.md)
- [0010. Sign packages in CI with a secret-backed Ed25519 key](../../documentation/decisions/0010-ci-signing-with-secret-backed-key.md)
- [0017. Keep version 1 packages uncompressed and defer per-file LZ4](../../documentation/decisions/0017-uncompressed-v1-and-deferred-lz4.md)
- [0021. Verify signatures in parts and expand trusted keys on demand](../../documentation/decisions/0021-verify-signatures-in-parts-and-expand-keys-on-demand.md)
- [0024. Index the manifest over its bytes instead of decoding a copy](../../documentation/decisions/0024-index-the-manifest-over-its-bytes.md)
