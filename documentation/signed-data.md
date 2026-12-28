# Exact signed-data rules

This document is the single reference for the exact bytes that every Xila
signature covers. It restates what the code implements; when this document and
the code disagree, the code wins and this document must be corrected.

Decision records: [0011](decisions/0011-one-signature-domain-per-registry-kind.md)
(one domain per document kind), [0021](decisions/0021-verify-signatures-in-parts-and-expand-keys-on-demand.md)
(verification in parts), [0022](decisions/0022-tagged-signature-suites.md)
(suite tags and the hybrid). The trust chain itself is
[decision 0014](https://github.com/xila-project/workspace/blob/main/documentation/decisions/0014-package-trust-chain-revision.md)
in the workspace and [registry trust](registry-trust.md) in this repository.

## The signed message

The objects below use the same framing, except the TLS trust anchor file. Its
section describes its own framing. The firmware update manifest uses the common
framing, but stores its signature without a suite byte. The common framing is
built by
`SuitePublicKey::document` and `SignedDocument::parts` in
[`crates/verification/src/suite.rs`](../crates/verification/src/suite.rs):

```text
message = domain
       || suite_byte || public_key_payload      (the tagged signer public key)
       || u32_le(document_length)               (4 bytes, little-endian)
       || document_bytes                        (the exact object bytes)
```

The verifier feeds these four parts to the signature check without copying
them. The host signer builds the same parts in
`SigningKey::sign_document`
([`crates/builder/src/key.rs`](../crates/builder/src/key.rs)) and
`manifest::signed_message`
([`crates/manifest/src/trust.rs`](../crates/manifest/src/trust.rs)), which
exists for external signers.

- `domain` is a versioned ASCII string that ends with one zero byte. One
  domain per document kind, so a signature for one kind never verifies as
  another.
- The public key binds the signer to the message: a signature made with a
  different key does not verify even over the same domain and bytes.
- The length prefix prevents ambiguity between differently sized documents.
- `document_bytes` are the exact stored bytes: for registry files, the exact
  file bytes; for a package manifest, the exact `.xila/manifest.json` entry
  bytes. `xila-package` writes and accepts only the canonical Miniserde
  serialization of a document, with the exact `$schema`. A device verifies the
  signature over the exact bytes, then ignores the members that it does not know
  and the text of `$schema` ([Growth of the formats](#growth-of-the-formats)).

## Growth of the formats

An unknown additional member is information only. It comes after the present
members of its object, and `format_version` stays the same. A change that a
device must not ignore increases `format_version`, which is an exact check.

A member that asks for a right or changes a permission is not information. It
increases `format_version`, or it is an entry of `capabilities`. The installer
keeps an unknown member in the installed manifest, so a later firmware would find
a request that nobody approved.

A device refuses additional members where no trusted key signed the bytes. See
[decision 0041](decisions/0041-accept-added-members-in-signed-documents.md).

## Signature and key encodings

| Element | Encoding | Size (Ed25519) |
|---|---|---|
| Detached signature file | `suite_byte || signature bytes` | 65 bytes |
| Tagged public key (binary, `.pub` files) | `suite_byte || key payload` | 33 bytes |
| Public key in JSON metadata | `suite name + ":" + standard padded Base64 of the payload` | `ed25519:` + 44 characters |
| Private seed file (host only) | `XILA-SEED-V1` `\0` `suite_byte` `seed` | 46 bytes for Ed25519 |
| Private seed file of the TLS trust anchor publisher (host only) | `XILA-TLS-ANCHOR-SEED-V1` `\0` `suite_byte` `seed` | 57 bytes for Ed25519 |

Each command that takes a private seed also takes an external signer file. See
[External signer](#external-signer).

The suite byte is the algorithm identifier
(`Suite::from_byte` in `crates/verification/src/suite.rs`):

| Byte | Suite name | Public key | Signature |
|---|---|---:|---:|
| `0x01` | `ed25519` | 33 bytes | 65 bytes |
| `0x02` | `ml-dsa-44` | reserved | reserved |
| `0x03` | `slh-dsa-sha2-128s` | 33 bytes | 7857 bytes |
| `0x04` | `ed25519+ml-dsa-44` | reserved | reserved |
| `0x05` | `ed25519+slh-dsa-sha2-128s` | 65 bytes | 7921 bytes |

Lengths include the suite byte. A hybrid stores the Ed25519 component first
and both components sign the same message above. Ed25519 is pure Ed25519
over the message, not Ed25519ph. Verification is strict: `s` must be
canonical, `R` must decompress and must not have small order, and the key must
not be weak, noncanonical or of mixed order
(`crates/verification/src/signature.rs`). SLH-DSA uses the pure FIPS 205
interface with an empty context. Each root role policy
(`root_policy`, `repository_policy`, `package_policy` in `root.json`,
`SuitePolicy` in `crates/manifest/src/trust.rs`) selects the allowed suites
for that role, and a policy can only be tightened, never relaxed.

A reader refuses a suite that it does not know or cannot use, and never uses
another suite in its place. The error is `UnsupportedSuite`, so that a device can
tell its user that a later firmware is necessary. It applies to the suite byte of
a detached signature and to the suite name of a key in `root.json`, a registry
entry, a rotation record, a repository file or a fleet file. A damaged key or
signature of a known suite has the error of its document, for example
`InvalidRoot` or `InvalidSignature`.

- A reader ignores a firmware key of a suite that it does not know, and the root
  stays usable.
- A new policy name, or a change of the suites that a name permits, increases the
  `format_version` of `root.json`. A new suite of keys under the same policy does
  not. An earlier reader refuses the root of a later format in each case. Its error
  is `UnsupportedVersion` when the domain of the signature is the same. A later
  format can also change this domain, as versions 2 and 3 did. The signature check of
  a saved or a pinned key then gives `InvalidSignature`, and `first_use` gives
  `UnsupportedVersion`. A caller can read the format from the refused text to select
  its message.
- The error is information only. The suite byte comes before the signature check,
  so a server without a trusted key can also cause it.

## External signer

An external signer file names a program that signs, so the private key can stay
in a key server. It replaces the seed file in each command: `build`, `bundle
build`, `manifest sign`, `registry sign`, `registry root`, `registry rotate`,
`fleet sign`, `fleet rotate`, `firmware sign`, `anchors sign` and `key public`.
Decision record [0036](decisions/0036-sign-with-an-external-program.md) gives the
reasons.

```json
{
  "format": "XILA-SIGNER-V1",
  "public_key": "ed25519+slh-dsa-sha2-128s:<Base64 of the public key payload>",
  "command": ["/usr/local/bin/sign-with-key-server", "repository"]
}
```

- `format` is `XILA-SIGNER-V1`, or `XILA-TLS-ANCHOR-SIGNER-V1` for the TLS trust
  anchor publisher. As with the seed files, one role does not accept the format
  of the other role.
- `public_key` has the name of the suite, `:` and the Base64 of the public key. [The
  public key of a key server](#the-public-key-of-a-key-server) tells how to make
  it. It can have each suite that `xila-package` verifies. A role accepts the same
  suites as with a seed file. The firmware manifests and the trust anchors need
  `ed25519`.
- `command` is the program and its arguments. No shell reads them. A program
  without a directory separator comes from `PATH`. The program runs with the
  rights and the environment of `xila-package`, so use only a file that you
  trust. Do not put a secret value in `command`: other users of the computer can
  read the arguments of a process.

For each signature, the program receives:

- the complete message on its standard input. For the objects with the common
  framing, this is the message of [The signed message](#the-signed-message);
- the name of the suite in the environment variable `XILA_SIGNATURE_SUITE`.

The program writes the signature without the suite byte to its standard output,
and exits with status 0. The sizes are 64 bytes for `ed25519`, 7,856 bytes for
`slh-dsa-sha2-128s`, and 7,920 bytes for `ed25519+slh-dsa-sha2-128s`: the Ed25519
part, then the SLH-DSA part. Each part signs the complete message. `xila-package` verifies the signature with
`public_key`. It refuses a signature that does not verify.

`xila-package` has no time limit for the program. Set a limit in the program: a
key server that does not answer stops the publication.

`registry sign` runs the program one time for the index, one time for each entry
and one time for each presentation document. If a signature fails, the command
stops and leaves an output directory without `index.json`. Remove it before the
next attempt.

This example makes a hybrid signature. The transit engine of OpenBao holds the
Ed25519 key (key type `ed25519`, without derivation). OpenBao 2.7.4 has no
SLH-DSA, so OpenSSL 3.5 or later makes the second part with a key file. A person
who copies this file cannot sign without the key server. The script needs the
GNU core utilities. The OpenBao command was not run against a server.

```sh
#!/bin/sh
# usage: sign-with-key-server <name of the key>
set -eu
message="$(mktemp)"
trap 'rm -f "$message"' EXIT
cat > "$message"
signature="$(base64 -w0 "$message" |
  timeout 30 bao write -field=signature "transit/sign/$1" input=-)"
printf '%s' "${signature##*:}" | base64 -d
if [ "$XILA_SIGNATURE_SUITE" = ed25519+slh-dsa-sha2-128s ]; then
  openssl pkeyutl -sign -inkey "/etc/xila-signing/$1.pem" -in "$message"
fi
```

### The public key of a key server

The payload of a hybrid public key is the 32 bytes of the Ed25519 key, then the 32
bytes of the SLH-DSA key. This example makes `public_key` for the keys of the
script above, with `repository` as the name of the key:

```sh
sudo install -d -m 700 -o "$(id -un)" /etc/xila-signing
bao write -f transit/keys/repository type=ed25519
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out /etc/xila-signing/repository.pem
ed25519="$(bao read -format=json transit/keys/repository |
  jq --raw-output '.data.latest_version as $version | .data.keys["\($version)"].public_key')"
payload="$({
  printf '%s' "$ed25519" | base64 -d
  openssl pkey -in /etc/xila-signing/repository.pem -pubout -outform DER | tail -c 32
} | base64 -w0)"
printf 'ed25519+slh-dsa-sha2-128s:%s\n' "$payload"
```

Run the first three commands one time, as the user who signs. They make the
directory, which only this user can read, and the two private keys. Do not rotate
the key on the server without a new `root.json`, because `transit/sign` then uses the
new version and `xila-package` refuses its signatures. For the suite `ed25519`,
`public_key` is `ed25519:` and the text in `$ed25519`. As with the script, the OpenBao
commands were not run against a server.

Write the result in the signer file. Then make the public key file, which the other
commands read:

```sh
xila-package key public repository.json repository.pub
xila-package key print repository.pub
```

`key public` reads a signer file in the release 0.11.0 or later. It does not run the
program. The first signature shows that the program
has the private key: `xila-package` refuses a signature by another key.

## Signed objects

### `root.json` (registry root, format version 3)

- Exact bytes signed: the exact `root.json` file bytes.
- Domain: `XILA-REGISTRY-ROOT-V3\0` (`ROOT_DOMAIN`,
  `crates/manifest/src/trust.rs`).
- Stored signature: `root.json.sig` (`SIGNATURE_SUFFIX`).
- Signed by: a root key. The first root is signed by a root key pinned on the
  device; every later root is signed by a root key listed in the current
  trusted root (`TrustedRoot::bootstrap` and `TrustedRoot::update` in
  `crates/manager/src/trust.rs`). The host writes it with
  `xila-package registry root` (`crates/builder/src/registry.rs`).
- Verified by: the pinned root key, then the root keys of the last accepted
  root (`TrustedRoot::resume`). The signer must also be in the `root_keys` of
  the document (`Error::Unauthorized` otherwise). The version must not be lower
  than the accepted one (`Error::Rollback` otherwise).
- Published copies: `roots/<version>.json` and `.sig` hold the same bytes for
  each version, the current one included ([decision
  0029](decisions/0029-publish-each-root-version.md)).

### `index.json` (registry index, format version 3)

- Exact bytes signed: the exact `index.json` file bytes.
- Domain: `XILA-REGISTRY-INDEX-V3\0` (`INDEX_DOMAIN`).
- Stored signature: `index.json.sig`.
- Signed by: a repository key listed in `root.json` (`repository_keys`).
- Verified by: those same repository keys. `TrustedRoot::read_index` takes the
  file in chunks and keeps only the wanted records. It needs the length of the
  file before the first byte ([decision
  0037](decisions/0037-read-the-index-as-a-stream.md)). `TrustedRoot::verify_index`
  uses the same reader for a file in memory.
  The index version must not decrease. Both functions check the expiry only
  when the caller gives the time. The installer gives the time of the system
  clock, and refuses the index when the clock is not set. The host signs the
  index in `registry sign` (`crates/builder/src/registry.rs`).
- The index lists every entry and rotation file by path, SHA-256 and size,
  sorted by path; the device checks each fetched file against its listing
  (`check_listed` in `crates/manager/src/trust.rs`).
- The record of a withdrawn version has a fourth member, `withdrawn`, with the
  reason. In another record the member is absent, and `null` is not canonical
  ([decision 0035](decisions/0035-withdraw-a-version-in-the-signed-index.md)).

### Registry entry `packages/<identifier>/<version>.json` (format version 5)

- Exact bytes signed: the exact entry file bytes.
- Domain: `XILA-REGISTRY-ENTRY-V5\0` (`ENTRY_DOMAIN`).
- Stored signature: the same path plus `.sig`.
- Signed by: a repository key.
- Verified by: the repository keys (`TrustedRoot::verify_entry`), after
  `check_listed` against the index. The host signs each entry during
  `registry sign`.
- The entry pins the archive (HTTPS URL, SHA-256, size) and the one package
  key and generation that must sign the archive manifest. The entry is
  generated from a verified archive with `RegistryEntry::from_manifest`
  (`crates/manifest/src/registry.rs`), and the installer requires the copied
  identity fields to equal the signed manifest (`check_manifest`).

### Presentation document `presentation/<identifier>/<version>.json` (format version 1)

- Exact bytes signed: the exact document file bytes, at most 1024 bytes.
- Domain: `XILA-REGISTRY-PRESENTATION-V1\0` (`PRESENTATION_DOMAIN`,
  `crates/manifest/src/presentation.rs`).
- Stored signature: the same path plus `.sig`.
- Signed by: a repository key. The host signs each document during
  `registry sign`.
- Verified by: the repository keys (`TrustedRoot::verify_presentation`, manager
  feature `presentation`). It also requires the expected package identifier and
  version. The index does not list the document, so the signature proves the
  origin and not the freshness. The device installer does not read this document
  ([decision 0027](decisions/0027-pin-the-package-readme-outside-the-device-path.md)).

### Rotation record `rotations/<identifier>/<generation>.json` (format version 2)

- Exact bytes signed: the exact rotation file bytes.
- Domain: `XILA-PACKAGE-KEY-ROTATION-V2\0` (`ROTATION_DOMAIN`,
  `crates/manifest/src/rotation.rs`).
- Stored signature: the same path plus `.sig`.
- Signed by: the previous package key of that identifier (generation
  `generation - 1`).
- Verified by: that previous key (`verify_rotation` in
  `crates/manager/src/trust.rs`), reached through
  `TrustedRoot::verify_key_continuity` from the installed origin. The record
  binds the identifier, the next generation and both keys. The host writes it
  with `xila-package registry rotate` (`crates/builder/src/registry.rs`).

### Fleet list `1/<group>.list` (format version 1)

- Exact bytes signed: the bytes of the file after the signature, at most 4096
  bytes. They are one canonical JSON document.
- Domain: `XILA-FLEET-LIST-V1\0` (`FLEET_LIST_DOMAIN`,
  `crates/manifest/src/fleet.rs`).
- Stored signature: at the start of the same file, with its suite byte. The
  suite byte gives the length of the signature.
- Signed by: the fleet key of the owner of the devices. This key is outside the
  package trust chain, and `root.json` does not list it.
- Verified by: the fleet key that root accepted on the device
  (`Fleet::verify_list` in `crates/manager/src/fleet.rs`, manager feature
  `fleet`). The function also requires the fleet, the group and the key
  generation of the device. The version must not be lower than the one of the
  saved list, and an equal version needs the same document (`Error::Rollback`
  otherwise).
- Each package has the SHA-256 of its archive. The list does not replace the
  registry entry: the device verifies the entry and the package key as for each
  other installation ([decision
  0033](decisions/0033-pin-exact-packages-in-fleet-lists.md)).

### Change of the fleet key `rotations/<generation>.json` (format version 2)

- Exact bytes signed: the exact record file bytes. The document is the rotation
  record of a package key, with the name of the fleet in `name`.
- Domain: `XILA-FLEET-KEY-ROTATION-V1\0` (`FLEET_KEY_ROTATION_DOMAIN`,
  `crates/manifest/src/fleet.rs`). A record of a package key is thus never a
  record of a fleet key, and the reverse.
- Stored signature: the same path plus `.sig`, in the fleet source.
- Signed by: the previous fleet key (generation `generation - 1`).
- Verified by: that previous key (`Fleet::next_key` in
  `crates/manager/src/fleet.rs`). The device reads a record only when its key
  did not sign the list, and saves the new key only when it accepts a list of
  this key ([decision
  0034](decisions/0034-change-the-fleet-key-with-a-signed-record.md)).

### Package manifest `.xila/manifest.json` inside the `.xpk` (format version 4)

- Exact bytes signed: the exact manifest JSON bytes of the first TAR entry,
  the canonical Miniserde serialization of the manifest
  (`manifest::encode`, `crates/manifest/src/lib.rs`).
- Domain: `XILA-PACKAGE-MANIFEST-V2\0` (`SIGNED_DOMAIN`,
  `crates/manifest/src/lib.rs`).
- Stored signature: the second TAR entry `.xila/manifest.sig`
  (`SIGNATURE_PATH`), written by `xila-package-writer`
  (`crates/writer/src/lib.rs`).
- Signed by: the package key pinned in the registry entry
  (`trust::package_key`).
- Verified by: that package key. On the device, `StreamingVerifier` verifies
  the signature in parts while buffering at most 64 KiB of manifest
  (`verify_signature` in `crates/bundle/src/lib.rs`, called from
  `crates/reader/src/stream.rs`), then decodes it. The host
  signs with `SigningKey::sign_document(SIGNED_DOMAIN, ...)` in
  `crates/builder/src/bundle.rs` and self-checks with `verify_signature`.

### Firmware update manifest (format version 2)

- Exact bytes signed: `XILA-FIRMWARE-MANIFEST-V2\0`, the tagged public key of
  the signer (33 bytes), the body length 128 as a 32-bit little-endian integer,
  then the 128 bytes of the manifest body (`signed_message` in
  `crates/firmware/src/lib.rs`).
- Algorithms: byte 11 of the body is the suite byte, `0x01` for `ed25519`.
  Byte 54 is the hash algorithm of the image digest and the layout digest, `1`
  for SHA-256. A reader refuses each other value.
- Framing exception: the stored signature has no suite byte, because the signed
  body names the suite. It is a raw 64-byte Ed25519 signature after the body, at
  offset 128 of the update file.
- Signed by: a firmware key that `root.json` delegates (section 5 of the
  specification).
- Verified by: those firmware keys (`xila_firmware_manifest::verify`), then
  the image SHA-256 (`Manifest::image_verifier`). The [firmware update specification](https://github.com/xila-project/workspace/blob/d5af934d399789cf9e294d66c637be5de1b3fd14/documentation/specifications/firmware-update.md)
  defines the format.

### TLS trust anchor file `<SHA-256 of the subject>` (`XILA-TLS-ANCHORS-V1`)

- Exact bytes signed: all the bytes of the file after the signature. They are
  the domain `XILA-TLS-ANCHORS-V1\0`, then one to eight records (`DOMAIN` and
  the module documentation in `crates/verification/src/anchors.rs`).
- Framing exception: the message has no suite byte, no signer key and no
  document length. The domain selects Ed25519, and a new suite needs a new
  domain. The signature does not cover the file name. The reader compares the
  file name with the SHA-256 of the subject of each record.
- Stored signature: a raw 64-byte Ed25519 signature at the start of the file.
- Signed by: the TLS trust anchor publisher key, with `xila-package anchors sign`.
  This key is outside the package trust chain, and `root.json` does not list it.
- Verified by: the publisher public key that the firmware pins at build time.
  Core has its own reader. `xila-package anchors verify` does the same checks on
  the host ([decision 0028](decisions/0028-sign-tls-trust-anchor-files-with-a-publisher-key.md)).

### File inventory (payload files of a package)

The inventory is not signed separately: the manifest's `files` array
(`path`, `size`, lowercase hexadecimal `sha256` per file) is part of the signed
manifest. Each payload file's uncompressed bytes are then verified with
SHA-256 against its signed inventory entry (`ContentVerifier` in
`crates/verification/src/hash.rs`, used by `crates/bundle/src/lib.rs` and
`crates/reader/src/stream.rs`). The whole archive is additionally pinned by
the registry entry's archive URL, SHA-256 and size.

## Golden fixtures

[`tests/fixtures/golden/`](../tests/fixtures/golden/README.md) holds a
checked-in set of signed objects produced by the host signing code from fixed
test keys: `root.json`, `index.json`, a registry entry, a rotation record, a
fleet list, a package manifest with its signature and payload, and the complete `.xpk`.
The tests re-sign every document on the host and compare the bytes exactly,
then verify the same files with the `no_std` verifier and reject one-byte
changes:

- host reproduction: `crates/builder/src/golden.rs`;
- `no_std` verification: `crates/verification/tests/golden.rs`;
- full trust chain: `crates/manager/tests/golden.rs`;
- streaming archive verification: `crates/reader/tests/golden.rs`.

## Consumers (evidence)

Both enforcement paths run this verifier; a standalone `verify` command is not
an enforcement boundary.

- On-device installer, in the
  [applications](https://github.com/xila-project/applications) repository:
  [`executables/package/src/repository.rs`](https://github.com/xila-project/applications/blob/main/executables/package/src/repository.rs)
  runs the trust chain (`TrustedRoot::bootstrap`, `verify_index`,
  `check_listed`, `verify_entry`) and
  [`executables/package/src/install.rs`](https://github.com/xila-project/applications/blob/main/executables/package/src/install.rs)
  streams every archive through `xila_package_reader::StreamingVerifier` with
  the entry's package key. Journaled activation is applications pull request
  [#166](https://github.com/xila-project/applications/pull/166).
- Wasm loader:
  [`executables/wasm/src/host/integrity.rs`](https://github.com/xila-project/applications/blob/main/executables/wasm/src/host/integrity.rs)
  hashes each installed executable with `xila-package-verification`'s
  `ContentVerifier` against the installed (signature-verified) manifest
  before compiling it. Applications issue
  [#30](https://github.com/xila-project/applications/issues/30) is closed by
  pull request [#164](https://github.com/xila-project/applications/pull/164).
