# 0033. Pin exact packages in signed fleet lists

- Status: Accepted (maintainer, 2026-12-25)
- Date: 2026-12-24
- Source: Recorded (https://github.com/xila-project/package_manager/issues/204)
- Crates: manifest, manager, builder
- Review trigger: a list needs more than 4,096 bytes, a list must contain settings or a firmware version, or a customer needs an expiry date

## Context

The owner of several devices selects the packages that each group of devices runs. A registry can be public, and it must not say which device runs what. The [workspace decision record 0025](https://github.com/xila-project/workspace/blob/main/documentation/decisions/0025-fleet-source-outside-the-registry.md) puts this selection in a fleet source, which is separate from each registry. This record defines the signed document and the rules of the device.

## Decision

A fleet is the devices of one owner that trust the same fleet key. A group is the devices of a fleet that read the same list. The file `1/<group>.list` of the fleet source contains the signature, then one canonical JSON document of at most 4,096 bytes. The signature has its own domain.

- The document names the fleet, the group, the generation of the fleet key and a version. A key that signs for two fleets by mistake thus gives no list that both fleets accept.
- Each package has an identifier, an exact version and the SHA-256 of its archive. There are no version ranges, so each device of a group gets the same bytes.
- The packages are in the order of installation, in groups by registry. An address occurs one time, and a registry without packages is refused. A device reads one index at a time.
- The packages and the names to remove are together at most 32 names. A name occurs one time.
- The device keeps the version of the saved list and the SHA-256 of its document. It refuses a lower version, and another document with the same version. `Fleet::floor` checks the saved list without a decoded list, and releases the file before `Fleet::verify_list` decodes the new one.
- A saved list that is damaged, or that is of another key, fleet or group, gives no floor. It does not block the device.
- A list has no expiry date. The device keeps a version floor.
- One fleet key signs all the lists. The recommended suite is Ed25519, and the format accepts the hybrid suite.
- The Cargo feature `fleet` of `manifest` and `manager` contains this code. It is off by default for a device.

The fleet key selects packages. It authorizes nothing: the registry entry and the package key stay necessary for an installation.

## Impact on the design priorities

- RAM: no static data. One decoded list of at most 32 names is in memory at a time. A list of 28 packages has a file of 4,110 bytes. The check of a new list uses at most 3,908 more bytes of heap, and the check of the saved list uses none. This was measured on 25 December 2026 on the 32-bit target `wasm32-wasip1` with the test `fleet_memory`. The check also uses about 768 bytes of stack, calculated from its arrays.
- Flash memory: 0 bytes with the feature off. With it, 4,748 bytes for `floor`, `verify_list` and a third entry function that is removed now, measured on 25 December 2026 for `thumbv7em-none-eabihf` beside the present trust code, with `opt-level = "z"` and link-time optimization. The present size was not measured again.
- CPU time: one signature verification for the saved list and one for the new list, and at most two SHA-256 of a document. The comparison of the names is quadratic, for at most 32 names.
- Security and stability: a list of another fleet, group or key generation, an older list and a changed list are refused. A person with only the fleet key cannot install a package that a trusted registry does not list.
- Maintainability: one more document that uses the existing functions for the signature and the names. The device has its own parser for this document, of about 280 lines. A change of the format must change this parser and `decode_fleet_list`.

## Alternatives that were rejected

- The list in the registry, with a key role in `root.json`. A public registry would show the names of the groups and their packages, and each registry format would change.
- A detached signature file, as for the registry documents. A device reads a list each hour. One file needs one TLS connection, and a publication cannot give a list that does not agree with its signature.
- Version ranges. Two devices could then run different versions, and the publisher would select the moment of an update.
- A second signing key, or a permanent recovery key on the device. The owner must then protect one more key. After a theft of the key and of the fleet source, a visit to each device is accepted.
- A list without the archive digest. A person with the repository key and a package key could then replace the archive behind a version of the list.
- An expiry date. The device cannot stop its programs and cannot find the newer list, so a date only gives information.
- The complete previous document as an argument of `verify_list`. Two decoded lists would then be in memory.

## Consequences

- [Record 0002](0002-miniserde-json-and-canonical-encodings.md) wants one decoder for signed bytes. The fleet list now has a second one, as the index in [record 0037](0037-read-the-index-as-a-stream.md). The device parser reads only the canonical form, in one pass. The comparison tests and the fuzz target check that the two accept the same documents.
- In `Fleet`, a signed list with an incorrect JSON syntax or another `format_version` gives `NoncanonicalDocument`. `decode_fleet_list` gives `InvalidJson` or `UnsupportedVersion`.
- A device without a saved list accepts each old list that the present key signed. A storage image can contain the present list.
- An unknown field is refused, so a new field needs format 2 and the path `2/<group>.list`. An older device continues to read format 1.
- A person with the fleet key and the fleet source can select each version that the trusted registries list, and can sign a very high version.

## References

- [package_manager#204](https://github.com/xila-project/package_manager/issues/204)
- [0011](0011-one-signature-domain-per-registry-kind.md), one signature domain for each kind of document
- [0022](0022-tagged-signature-suites.md), the signature suites
- [0031](0031-explicit-downgrade-of-one-package.md), the installation of an older version
