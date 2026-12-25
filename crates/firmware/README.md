# Firmware update manifest

Format and verification of the signed manifest at the start of a Xila firmware
update file. The crate is `no_std`, has no allocator dependency and exposes no
signing operation. A device uses it before it writes a firmware slot. The host
tools use it to create and check update files.

Section 4 of the [firmware update specification](https://github.com/xila-project/workspace/blob/d5af934d399789cf9e294d66c637be5de1b3fd14/documentation/specifications/firmware-update.md)
is the normative definition of the update file, and section 5 of its trust
chain. This crate implements the manifest format of section 4 and the
manifest checks of section 6. The table below repeats the format for
convenience: when it and the specification disagree, the specification wins
and this crate must change. The crate does not read `root.json`, write flash
or select a firmware slot.

## Update file

```text
offset 0     manifest body       128 bytes
offset 128   Ed25519 signature    64 bytes
offset 192   firmware image      image_size bytes
```

Manifest body. All integers are little-endian. Reserved bytes are zero.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | Magic, ASCII `XILAFWUP` |
| 8 | 2 | Format version, 2 |
| 10 | 1 | Image kind, 0 for an application firmware image |
| 11 | 1 | Signature suite, `0x01` for `ed25519` |
| 12 | 4 | Security version |
| 16 | 32 | Board identifier: 1 to 32 bytes of `a`-`z`, `0`-`9` and `-`, then zero bytes |
| 48 | 6 | Xila version: major, minor and patch, 2 bytes each |
| 54 | 1 | Hash algorithm of the two digests, 1 for SHA-256 |
| 55 | 1 | Reserved |
| 56 | 8 | Image size in bytes, not zero |
| 64 | 32 | SHA-256 of the firmware image |
| 96 | 32 | SHA-256 of the generated partition table of the board |

The firmware key signs this 191-byte message with ordinary strict Ed25519:
`XILA-FIRMWARE-MANIFEST-V2\0`, the suite byte and the 32-byte public key of the
signer, the body length 128 as a 32-bit little-endian integer, then the 128
bytes of the body. This is the framing of the registry documents (record 0022)
with another signature domain.

The root must delegate a tagged Ed25519 key to the firmware role. Never extract
a single component from a hybrid key. A reader refuses a suite or a hash
algorithm that it does not know. A suite with another signature length changes
the length of the header, and the suite byte in the body gives this length.
Deploy a verifier that accepts a new suite before keys can migrate.

## Use

```rust
use xila_firmware_manifest::{Error, MANIFEST_LENGTH, Requirements, verify};

fn check(
    update_file_start: &[u8],
    firmware_keys: &[[u8; 32]],
    layout_sha256: [u8; 32],
) -> Result<u64, Error> {
    let requirements = Requirements {
        board: "wt32-sc01-plus",
        layout_sha256,
        minimum_security_version: 1,
        maximum_image_size: 0x60_0000,
    };
    let manifest = verify(
        update_file_start.get(..MANIFEST_LENGTH).ok_or(Error::Length)?,
        firmware_keys,
        &requirements,
    )?;
    Ok(manifest.image_size)
}
```

`verify` checks the structure, then the signature against each firmware key,
then the requirements of the device: board, partition table digest, security version
and slot capacity. The caller gives the firmware keys of a `root.json` that it
already verified against the pinned root key. A manifest from `Manifest::parse`
is not authenticated and must not drive an update.

`partition_table_sha256` gives the layout digest of a board. It accepts only
a complete 3,072-byte ESP-IDF partition table and refuses other bytes, such as
an empty file or a text file.

After the last write, `Manifest::image_verifier` returns a streaming SHA-256
check for the bytes read back from the firmware slot.

A host tool builds a manifest with `Manifest::new`, encodes it with
`Manifest::encode` and signs `signed_message(&public_key, &body)` with its own Ed25519
implementation.

## Verification

Run the parser fuzz target with `FUZZ_TARGET=firmware_manifest mise run fuzz:run`.

On 18 December 2026 a standalone `thumbv7em-none-eabi` probe checked a
manifest of format version 1 with one firmware key and verified a five-byte image. Rust 1.100.0
with size optimization (`z`), one code generation unit and link-time
optimization linked 51,012 bytes of code, 1,780 bytes of read-only data
and 16 bytes of exception index. The probe used no static RAM.
In emulation, the stack watermark was 9,140 bytes for both a valid
signature and a changed signature. The input and key were outside the
stack. These totals include the cryptographic implementations. A board
that already links them has a different incremental cost.

See [package_manager#115](https://github.com/xila-project/package_manager/issues/115).

## Design decisions

- [Workspace record 0023. Firmware updates with two slots, rollback and a signed update manifest](https://github.com/xila-project/workspace/blob/d5af934d399789cf9e294d66c637be5de1b3fd14/documentation/decisions/0023-firmware-updates-with-two-slots-and-rollback.md) (proposed in xila-project/workspace#50)
- [0001. Share one no_std verification library](../../documentation/decisions/0001-share-one-no-std-verification-library.md)
- [0044. Name the algorithms in the firmware manifest](../../documentation/decisions/0044-name-the-algorithms-in-the-firmware-manifest.md)
- [0011. Use one signature domain per registry document kind](../../documentation/decisions/0011-one-signature-domain-per-registry-kind.md)
