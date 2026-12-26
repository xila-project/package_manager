# xila-package-manifest

The shared archive manifest schema, portable to `no_std + alloc`. It contains
package identity, target and Xila version requirements, declared capabilities and the
inventory of files embedded in a Xila archive.

Shortcut descriptors are ordinary payload files under `shortcuts/`.
The Shell reads them for launcher discovery. The inventory authenticates
their bytes with the same rules as for executables and resources.

The developer manifest (format 3), the runtime manifest (format 4) and the
registry entry (format 5) require `xila_version` as a `"major.minor"` string. Both components
are decimal integers from 0 through 65535 without leading zeros. Use
`compatible(declared, running)` to apply the Xila version rule. Before 1.0, the
major and minor versions must match. Starting at 1.0, the major versions must
match and the running minor must be at least the declared minor. Patch versions
are ignored. Regenerate earlier development artifacts and re-sign
any signed manifests after regeneration.

The JSON Schema is maintained in
[schemas/package-manifest.schema.json](../../schemas/package-manifest.schema.json).
For editor completion and validation, authored manifests can include
`"$schema": "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/package-manifest.schema.json"`.
`xila-package manifest generate` emits this hint by default. It is covered
by signed manifest bytes but **never fetched at runtime** and is not a trust
anchor. JSON Schema validation is advisory and cannot replace verifying the
file hashes, manifest/file reference consistency or publisher authorization.

The format is **versioned but still experimental**. It uses Miniserde JSON,
which allocates memory during decoding; it is not a zero-allocation MCU parser.
The input limit is `MAX_MANIFEST_BYTES`, with additional file-count and
content-size bounds. The V2 signature domain separator covers the **exact encoded
manifest bytes**, not an arbitrary reserialization.

`Manifest::file(path)` looks up the exact inventory entry for a bundle-relative
path, and `ManifestFile::digest()` (or `decode_sha256`) strictly decodes its
lowercase hexadecimal SHA-256. Together with
`xila-package-verification::ContentVerifier`, they let a loader check installed
bytes against the manifest while streaming them, without the signing
dependencies. An installed manifest is only as trustworthy as the
installation that verified its signature and the file system permissions
that protect it afterwards.

`decode` builds a complete `Manifest`, which holds a `String` for each path and
each digest beside the JSON it came from. A device that keeps the JSON anyway
uses `IndexedManifest` instead. It keeps the bytes, the fields other than the
inventory and six bytes for each file. `IndexedManifest::decode(Vec<u8>)`
applies the checks of `decode` and requires canonical JSON. For bytes that a
trusted key signed, `decode_signed` ignores the members that it does not know
([decision record 0041](../../documentation/decisions/0041-accept-added-members-in-signed-documents.md)).
`file(index)` decodes one inventory
entry on demand, and `to_manifest()` builds the complete `Manifest`. Both
return a `Result`: an error means that the stored bytes are corrupt.
`RegistryEntry::check_indexed_manifest` compares the registry fields with an
`IndexedManifest` without decoding the inventory.

## Presentation documents

The `presentation` feature adds `Presentation`: the README and the desk icon
that catalogs show for one package version
([decision record 0027](../../documentation/decisions/0027-pin-the-package-readme-outside-the-device-path.md),
[schema](../../schemas/package-presentation.schema.json)). The registry signs
each document with the repository key under `PRESENTATION_DOMAIN`. A device
never reads it to install or update a package, so a device without a package
store leaves the feature off. With the feature off the crate contains no
presentation code. `decode_presentation` adds about 2 KB of flash memory on
`thumbv7em-none-eabihf`.

| Field | Limit |
|---|---|
| Canonical document | 1024 bytes |
| `readme.url` | `https://<host>/<owner>/<repository>/<commit>/<path>`, at most 256 bytes. The commit is the full identifier (40 lowercase hexadecimal digits) and directly follows the repository. A 64-digit segment can be a branch name on GitHub, so it is refused. Lowercase host without a port. No query, fragment, percent-encoding, backslash, whitespace, empty segment or dot segment |
| `readme.size` | 1 to 32768 bytes of CommonMark in UTF-8 |
| `readme.sha256` | lowercase hexadecimal SHA-256 |
| `icon.text` | 1 to 8 characters, not blank, no control characters |
| `icon.color` | 3 bytes: red, green, blue |

Relative links and images in the README resolve against `readme.url`. A
relative path below the README directory names a file of the released
revision. A reference with `..` or a leading `/` can leave the revision, for
example `../main/a.png`. A catalog therefore loads a README image only when
the resolved URL starts with `https://<host>/<owner>/<repository>/<commit>/`.
This also assumes that the host serves files by commit at that path, as
`raw.githubusercontent.com` does. A catalog verifies the README bytes, not the
images.

## Fleet lists

The `fleet` feature adds `FleetList`: the exact packages that a group of devices
must run, and the packages to remove
([decision record 0033](../../documentation/decisions/0033-pin-exact-packages-in-fleet-lists.md)).
The fleet key signs the document under `FLEET_LIST_DOMAIN`. `decode_fleet_list`
does not check this signature: use the `fleet` feature of
`xila-package-manager`. A device that does not follow a list leaves the
feature off. With the feature off the crate contains no code for the lists.

| Field | Limit |
|---|---|
| Canonical document | 4096 bytes. A list usually reaches this limit before the limit of the names |
| `fleet` | the form of a package identifier |
| `group` | 1 to 64 characters `a`-`z`, `0`-`9` and `-`, without `-` at the start or the end |
| `key_generation` | not 0 |
| `version` | one more than the previous list of the group, not 0 |
| `registries` | each address one time, with at least one package |
| `packages` and `remove` | at most 32 names together, each name one time |

## Fleet reports

The `fleet-report` feature adds the report of a device to the owner of its fleet
([decision record 0045](../../documentation/decisions/0045-report-the-result-of-a-fleet-list.md)).
`FleetReportEncoder` writes it on the device, and `decode_fleet_report` reads it on
the computer that receives it. With the feature off the crate contains no code for
the reports.

| Member | Content |
|---|---|
| `format_version` | 1. A new member or a new word keeps it |
| `fleet`, `group` | the names of the fleet list |
| `target` | the Rust target triple of the firmware |
| `version` | the version of Xila |
| `list` | `key_generation`, `version` and `sha256` of the saved list, or `null` |
| `packages` | the packages that differ from the list: `name`, installed `version` (empty if not installed or not known) and `reason` |
| `more_packages` | number of differences without a place in `packages` |
| `result` | one word |

A device writes at most 2048 bytes. A receiver accepts at most 8192 bytes, for a later
device with more members. A word has 1 to 32 characters `a`-`z`, `0`-`9` and `-`. The
words are the values of `FleetReportResult` and `FleetReportReason`. A reader must
accept members and words that it does not know.

`FleetReportDestination` is the file `fleet.report` of a device: the HTTPS address
that receives the report, and the value of the `Authorization` header. The address has
no user name and no password.

## Example

```rust
use xila_package_manifest::{Manifest, ManifestFile, Metadata, FORMAT_VERSION, XilaVersion, encode, decode};

let manifest = Manifest {
    schema: Some(xila_package_manifest::SCHEMA_URL.into()),
    format_version: FORMAT_VERSION,
    name: "example.xila.weather".into(),
    version: "1.0.0".into(),
    target: "wasm32-wasip1".into(),
    xila_version: XilaVersion::new(0, 1),
    capabilities: vec![],
    files: vec![ManifestFile {
        path: "executables/weather.wasm".into(),
        size: 3,
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
    }],
    metadata: Some(Metadata {
        summary: "Shows the current weather".into(),
        license: "MIT".into(),
        source: "https://github.com/example/weather".into(),
        homepage: None,
        author: Some("Example Weather".into()),
    }),
};
let json = encode(&manifest).unwrap();
assert_eq!(decode(json.as_bytes()).unwrap(), manifest);
```

## Capabilities

`capability` defines the names of the directories and devices that a package can
ask for. `CapabilitySet` holds the entries of a manifest as two masks. An installer
stores `IndexedManifest::bytes_without_unknown_capabilities`, so that a later firmware
does not find a name that nobody approved. The
[capability names](../../documentation/capabilities.md) have a page of their own.

## Trust boundary

`decode` and `validate` perform structural validation only. They do **not**
authenticate the publisher, authorize capabilities, or establish any trust in
the manifest. Signed installations must validate an accepted trust key
and signature over the exact stored bytes. The signature protocol and
schema compatibility still require review before production use.

See [the format discussion](https://github.com/xila-project/core/issues/402).

## Design decisions

- [0002. Use miniserde for JSON, with one owner for the canonical encodings](../../documentation/decisions/0002-miniserde-json-and-canonical-encodings.md)
- [0003. Keep the crates private and release the binary with release-plz in git-only mode](../../documentation/decisions/0003-private-crates-and-git-only-releases.md)
- [0004. Use a restricted uncompressed USTAR container for .xpk packages](../../documentation/decisions/0004-restricted-uncompressed-ustar-container.md)
- [0005. Keep two manifests and sign the complete file inventory](../../documentation/decisions/0005-two-manifests-and-signed-inventory.md)
- [0007. Store executables in executables/ inside a bundle](../../documentation/decisions/0007-executables-directory-in-bundles.md)
- [0008. Carry the launcher shortcut as an ordinary signed file](../../documentation/decisions/0008-shortcut-as-signed-file.md)
- [0009. Generate and check registry documents only with xila-package](../../documentation/decisions/0009-registry-documents-owned-by-xila-package.md)
- [0010. Sign packages in CI with a secret-backed Ed25519 key](../../documentation/decisions/0010-ci-signing-with-secret-backed-key.md)
- [0011. Use one signature domain per registry document kind](../../documentation/decisions/0011-one-signature-domain-per-registry-kind.md)
- [0013. Declare the minimum Xila version in packages instead of an ABI number](../../documentation/decisions/0013-xila-version-instead-of-abi-number.md)
- [0014. Use reverse-DNS identifiers with signed namespace files](../../documentation/decisions/0014-reverse-dns-identifiers-and-namespace-files.md)
- [0015. Check native target compatibility by architecture rules](../../documentation/decisions/0015-native-target-compatibility.md)
- [0017. Keep version 1 packages uncompressed and defer per-file LZ4](../../documentation/decisions/0017-uncompressed-v1-and-deferred-lz4.md)
- [0024. Index the manifest over its bytes instead of decoding a copy](../../documentation/decisions/0024-index-the-manifest-over-its-bytes.md)

Registry entries pin a package signing key and generation. Rotation records
bind the next generation and both keys to the package identifier. The
installed origin stores the verified generation for subsequent upgrades.
See the [registry trust model](../../documentation/registry-trust.md).
