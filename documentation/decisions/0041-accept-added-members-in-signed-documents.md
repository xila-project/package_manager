# 0041. Accept added members in signed documents on a device

- Status: Proposed
- Date: 2026-12-26
- Source: Recorded
- Crates: manifest, manager, reader, builder
- Review trigger: a second JSON parser reads these documents on a device, or a document gets an unsigned part

## Context

A device compared each signed document with the text that its own encoder
writes. Thus one new optional member in a later registry stops the package
updates of each device that does not know it. The paths of the registry files
have no version, so the registry cannot publish an older form beside the new one.

Record 0002 selected this check so that two parsers never read different values
from the same signed bytes. A device has one parser for each document, and it
verifies the signature over the exact bytes before it uses a value.

## Decision

A new member that a device can ignore is information only. It comes after the
present members of its object and keeps `format_version`. A change that a device
must not ignore increases `format_version`, which stays an exact check.

A member that asks for a right or changes a permission is not information. It
increases `format_version`, or it is an entry of `capabilities`. The installer
keeps an unknown member in the installed manifest, so a later firmware would find
a request that nobody approved.

For bytes that a trusted key signed, a device ignores the members that it does
not know and the text of `$schema`. The place of each check is:

| Document | Signature over the exact bytes | Decoding | Added members |
|---|---|---|---|
| `root.json`, with a pinned or a saved key | `signed_root` | after the signature | ignored |
| `root.json`, first use without a pin | `TrustedRoot::first_use` | before, because the key is in the document | refused |
| `index.json` | `IndexReader::finish` | while the bytes arrive; nothing leaves the reader before the signature check | ignored |
| Registry entry, presentation document, rotation record | `verify_entry`, `verify_presentation`, `verify_rotation` | after the signature | ignored |
| Package manifest, with a trusted key | `StreamingVerifier` | after the signature | ignored |
| Package manifest, without a trusted key | none | - | refused |
| Manifest of an installed bundle | at the installation | after the installation | ignored |
| Change record of a fleet key | `Fleet::next_key` | after the signature | ignored |
| Firmware manifest | `xila_firmware_manifest::verify` | binary, before the signature | not possible: its length is fixed |
| Fleet list | `Fleet::verify_list` | after the signature | refused: its path has the format version |

`IndexedManifest::decode` stays strict. Use `decode_signed` only for bytes that
a trusted key signed. One exception: it can read the name and the version that
select the registry entry of a local archive. The entry then authenticates it.

The commands of `xila-package` that build, sign or check a publication, and
`registry repository`, keep both checks: a document must be the exact text that
they write. `fleet sign`, `fleet verify --registries` and `registry download` read
a registry as a device does and ignore added members. The host readers
`verify_signed` and `inspect_unsigned` stay strict, so `registry download` refuses
an archive whose manifest has an added member.

These commands thus refuse a repeated member. On a device:

- the JSON decoder uses the last one of the repeated members;
- the inventory reader refuses a second `files` or `capabilities` member. It
  also refuses an escape sequence in a top-level member name, which can hide a
  second one. An installer thus removes the unknown optional capabilities
  (record 0039) from the list that the reader uses;
- the index reader refuses a known member that is there again. It also refuses
  an escape sequence in the name of an added member, so that no name can hide a
  withdrawal. It does not check the syntax of an ignored value.

This record changes records 0002, 0024, 0027, 0035 and 0037: the canonical text
is a rule for the publisher, and no longer for the device. A new member such as
`withdrawn` must now increase `format_version`.

## Impact on the design priorities

A manifest still uses six bytes of RAM for each file. Flash memory: 968 bytes less
on `thumbv7em-none-eabihf` (103,472 to 102,504, Rust 1.100.0, 2026-12-26). The
signature covers each ignored byte.

## Alternatives

- Registry paths with a version: the registry would publish and sign each
  document one time for each format, also for an added member.
- Relax the first use of a repository: the text and its key come from the same
  source. A device can add a later registry with its root key.
