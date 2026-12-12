# 0024. Index the manifest over its bytes instead of decoding a copy

- Status: Accepted
- Date: 2026-12-12
- Source: Recorded (https://github.com/xila-project/package_manager/issues/117)
- Crates: manifest, reader
- Review trigger: a board has no heap for the manifest bytes of the largest package, the per-file decoding time is a problem, or the archive puts the signature before the manifest

## Context

`StreamingVerifier` decoded the manifest into a `Manifest` while it still held the raw JSON. The raw JSON had to stay in memory until the detached signature arrived, because the signature follows the manifest in the archive and Ed25519 hashes `R` first (records 0004 and 0021). The decoded `Manifest` holds one `String` for each path and one `String` of 64 characters for each digest. A manifest of 128 files therefore needed about two times its size on the heap. This was the largest heap use of a package installation on a device with 256 KB of RAM.

## Decision

Keep the manifest only as its exact JSON bytes. `xila_package_manifest::IndexedManifest::decode` takes ownership of the bytes and checks them once. It decodes the fields other than the file inventory, then compares the bytes with the canonical encoding of those fields. A reader function consumes the elements of the `files` array in place of the comparison. For each element it decodes the entry, checks it, compares its bytes with the canonical encoding of the entry and records its position (six bytes). It also checks duplicate paths on the bytes of the paths. The accepted bytes are therefore the canonical encoding of the decoded fields.

`StreamingVerifier` verifies the signature over `IndexedManifest::bytes()`, which are the bytes that it decoded. It decodes the inventory entry of a file when the TAR entry of that file arrives (`IndexedManifest::file`). `finish`, `inspect_streaming` and `extract_streaming` return the `IndexedManifest`. `IndexedManifest::to_manifest` builds the complete `Manifest` for a caller that has the heap for it. `decode` has already decoded every entry, so a decoding error in `file`, `files` or `to_manifest` means corrupt bytes. These functions return a `Result` to make that visible, because a silent `None` could give a shorter inventory.

The streaming reader and `inspect_unsigned` require canonical JSON also without a trusted key. Before, only the signed path required it. The host and the device therefore refuse the same unsigned packages. The writer always writes canonical JSON.

The validation rules are the same. `validate` is split into functions that `IndexedManifest` shares: the fields, the path and size of an entry, the path collision rule, the digest text and the total size. The collision rule works on bytes, so it applies to the escaped paths of the JSON.

## Impact on the design priorities

Measured on 2026-12-12 on `i686-unknown-linux-gnu` (32-bit pointers) with a counting global allocator. The package has a signed manifest of the given number of files. The peak is the highest live heap during the whole verification, including `finish`.

| Files | Manifest bytes | Peak heap before | Peak heap after | Held before the end | Held after |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 402 | 1044 | 792 | 362 | 464 |
| 8 | 1319 | 2801 | 1751 | 1162 | 1405 |
| 32 | 4463 | 9017 | 5039 | 4234 | 4693 |
| 128 | 17039 | 33881 | 18191 | 16522 | 17845 |
| 128 (test fixture) | 25312 | 50299 | 26609 | 24667 | 26227 |

- RAM: the peak is about the size of the manifest plus 1.3 KB. It drops by 24 percent for one file and by 47 percent for 128 files. The heap that the verifier holds during the payload phase is 8 percent larger for 128 files (1.3 KB), because the JSON stays and the inventory is decoded again for each file. This cost lasts only while the installer holds the verified manifest.
- Flash memory: a linked probe (`opt-level = "z"`, LTO, `panic = "abort"`, `StreamingVerifier`, `inspect_streaming` and `extract_streaming` with the Ed25519 suite, Rust 1.100.0, 2026-12-12) has `.text` 72108 bytes on `main`, 73944 bytes with the indexed manifest and 73860 bytes with the review fixes (plus 1752 bytes against `main`) on `thumbv7em-none-eabi`. On `riscv32imc-unknown-none-elf` the values are 97244, 99126 and 99054 bytes (plus 1810 bytes). `.rodata` is 64 bytes larger on both.
- CPU time: the reader decodes each inventory entry twice (when it checks the manifest and when the file arrives) and does not build the whole inventory. For 128 files the allocation count rises from 1840 to 2862. The cost of the path collision check is the same as before. It was not measured on hardware.
- Security and stability: the signature covers the same bytes that the decoded fields come from, and `IndexedManifest` has no way to change them. No gap exists between the check and the use. Every rejection test of the reader still passes. New tests cover noncanonical JSON, an inventory repeated after the first one, an oversized entry and every rejection case of `decode`.
- Maintainability: one more type in the manifest crate. The streaming reader is shorter, because it no longer keeps a second buffer.

## Alternatives that were rejected

- Store the digest as `[u8; 32]` in `ManifestFile`. It saves about 4 KB of the 50 KB peak of the test fixture and changes a type that the builder and the registry use. It stays possible later, because it lowers the size of the decoded inventory that `to_manifest` builds.
- Decode in parts and free the raw buffer while decoding. The signature check needs the document in memory (the SLH-DSA verifier takes the whole message), so the raw buffer cannot shrink before the check. After the check, a decoder that frees the buffer needs a streaming parser, which miniserde does not provide.
- Check the signature over a canonical encoding that the verifier builds again from the decoded manifest. The SLH-DSA verifier takes a list of message parts, which must all be in memory. The document would exist again as one buffer.
- Put the signature before the manifest in the archive. It changes the package format (records 0004 and 0021).
- Decode with borrowed strings. miniserde cannot borrow, and a path with an escape needs an unescaped copy.

## Consequences

This decision updates the last sentence of the consequences in record 0021. The peak of `StreamingVerifier` is the manifest bytes plus a small index.

The return type of `StreamingVerifier::finish`, `inspect_streaming` and `extract_streaming` changes, and `StreamingVerifier::manifest` returns an `IndexedManifest`. Before 1.0 no compatibility layer is kept. The installer in Applications reads `name`, `version`, `target`, `xila_version`, `capabilities` and `metadata` through accessors, and builds a `Manifest` with `to_manifest` where it needs one. It compares the registry entry with `RegistryEntry::check_indexed_manifest`, which does not decode the inventory. `RegistryEntry::check_manifest` stays for callers that hold a `Manifest`. Applications can also decode the installed `manifest.json` with `IndexedManifest::decode`, which avoids the same duplicate there.

The in-memory functions `inspect_unsigned` and `verify_signed` still return a complete `Manifest`, because they already hold the whole archive. Unsigned development packages with a noncanonical manifest are now refused by `inspect_unsigned` and by the device.

## References

- `crates/manifest/src/indexed.rs`
- `crates/reader/src/stream.rs`
- `crates/reader/tests/allocation.rs`
- https://github.com/xila-project/package_manager/issues/117
- https://github.com/xila-project/package_manager/issues/28
- https://github.com/xila-project/package_manager/issues/118
