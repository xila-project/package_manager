# 0026. Delegate firmware signing to a separate role

- Status: Proposed
- Date: 2026-12-18
- Source: [Issue 115](https://github.com/xila-project/package_manager/issues/115)
- Implementation: merged in [pull request 152](https://github.com/xila-project/package_manager/pull/152). Issue 115 is open. [Record 0044](0044-name-the-algorithms-in-the-firmware-manifest.md) replaces manifest version 1.
- Review trigger: a second firmware signature suite or a new firmware manifest format

## Context

A repository signing key runs online. If this key could also sign firmware,
a compromised registry could replace the operating system. A second pin
for firmware would make key revocation depend on the compromised key.

## Decision

Root format 3 signs the list of firmware keys under the root domain for
version 3. An empty list authorizes no firmware. Each of up to four entries
has a distinct identifier and a tagged public key. Firmware manifest version 1
uses only the Ed25519 keys of the list. An authenticated
root can replace or revoke the keys. Reject a key that shares an algorithm
component with another role. Check the registry history before publication.

The signed firmware manifest identifier and version 1 select Ed25519 and
SHA-256. A hybrid key cannot authorize an Ed25519 firmware signature, even
if the component matches. Root and repository policy continue to apply to
their own signatures. Deploy a verifier for the next firmware suite before
a root delegates that suite. Retire the earlier suite only after the devices
can authorize its replacement.

A reader skips a firmware key and counts it (`FirmwareKeys::skipped`), so
that the device can log it, when the reader:

- does not know the suite name;
- knows the name but has no implementation of the suite (`ml-dsa-44` and
  `ed25519+ml-dsa-44`);
- was built without the Cargo feature of the suite (`slh-dsa-sha2-128s`);
- has the suite, but firmware manifest version 1 cannot use it.

It does not refuse the root, so a root that delegates a new firmware suite
beside Ed25519 does not stop package installation on older devices (workspace
decision 0020). A malformed key value still makes the root invalid: the value
must be `<suite>:<payload>`, with a suite name of `a`-`z`, `0`-`9`, `+` and
`-` and a payload that is not empty. A usable key with a damaged payload also
makes the root invalid. The firmware role has no threshold: one usable key is
enough, and a role without a usable key disables firmware updates.

Role separation cannot be checked for a key that the reader cannot decode,
and such a key authorizes nothing on that reader.

`xila-package registry root --firmware-keys` accepts only Ed25519 keys until
a firmware manifest format can use another suite.

A device takes firmware keys only from the root that it verified against the
root key compiled into the firmware for the official repository. A root
accepted on first use, or the root of a third-party repository, proves only
that it is consistent, and its firmware keys never authorize an image.

## Consequences

The offline root signer must sign a format 3 document. Publish the matching
readers and signed root together. Format 2 signatures cannot authorize the
new role. The registry and private keys stay outside this change.

The optional `firmware-update` feature retains up to four encoded keys for
the device verifier. It can release the decoded root after key selection.
Even with the feature off, package verification checks for key reuse.

## Measurement

On 18 December 2026 a `thumbv7em-none-eabi` probe built with Rust 1.100.0,
size optimization `z`, link-time optimization and one code generation unit
used 43,354 flash bytes for a root version query and an Ed25519 document
check. Selecting the firmware keys and verifying a manifest increased this
to 45,836 bytes. Both probes used zero static RAM. The caller supplies the
authenticated root and input buffers. The measurement excludes root decoding
and image readback.

On 20 December 2026, with the same target and profile, a probe that selects
the firmware keys and verifies a manifest used 44,446 bytes of code. The
verifier (`FirmwareKeys`) occupies 136 bytes on this target: four keys and two
`usize` counters. With `u8` counters it occupies 130 bytes, but the code grows
by 86 bytes, so the counters stay `usize`.
