# 0044. Name the algorithms in the firmware manifest

- Status: Proposed
- Date: 2026-12-26
- Source: [Issue 233](https://github.com/xila-project/package_manager/issues/233)
- Crates: firmware, manager, builder
- Review trigger: a second firmware signature suite or a second hash algorithm

## Context

Version 1 of the firmware manifest selected Ed25519 and SHA-256 through its
format version. The body named no algorithm, and the signed message did not
contain the key of the signer. Each other signed document names its suite and
binds the key (record 0022). Workspace decision 0020 requires an algorithm
identifier in each stored cryptographic value.

## Decision

The format version is 2, and the signature domain is
`XILA-FIRMWARE-MANIFEST-V2\0`. Two of the reserved bytes get a meaning:

- byte 11 is the signature suite, with the suite bytes of record 0022;
- byte 54 is the hash algorithm of the image digest and the layout digest, 1 for
  SHA-256.

A reader accepts only `ed25519` and SHA-256. It refuses other values with
`UnsupportedAlgorithm`, before it checks the signature.

The signed message has the framing of record 0022: the domain, the tagged public
key, the length and the body. A device makes the message for each firmware key
that it tries, so the signature is valid only for the key that it names.

The body stays at 128 bytes and the signature at 64 bytes. The image thus keeps
its offset of 192 bytes, which is a multiple of 64.

This record changes record 0026: the body, and not only the format version,
selects the algorithms.

## Alternatives

- A suite byte before the signature, as for the registry documents. The image
  then starts at an odd offset, and the suite is not in the signed body.
- One byte that names the suite and the hash algorithm together. Each new pair
  then needs a new value.

## Consequences

A reader of version 1 refuses version 2, and the reverse. There is no reader for
both, because Xila has no first release yet. A device with a reader of version 1
gets the next firmware in one of two ways:

- one installation from a computer over the serial port;
- one last update file of version 1, made with the tool from before this change.
  Its image contains the reader of version 2.

Tools and Platforms must take this change in their `Cargo.lock` for the same
release. A tool with the old lock file makes update files that the new firmware
refuses, and the reverse.

The firmware update specification in the workspace repository must describe
version 2. The compressed payload that it plans then needs version 3.
