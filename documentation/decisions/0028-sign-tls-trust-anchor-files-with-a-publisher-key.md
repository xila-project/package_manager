# 0028. Sign TLS trust anchor files with a publisher key outside the package trust chain

- Status: Accepted
- Date: 2026-12-20
- Source: [Issue 130](https://github.com/xila-project/package_manager/issues/130)
- Crates: verification, builder
- Review trigger: Core adds an algorithm identifier to the anchor file format, or the trust store publisher key is moved into the signed root document

## Context

Xila Core reads TLS trust anchors from signed files in `/system/trust/anchors`.
Core checks the signature of the publisher on every read. The firmware pins the
publisher public key at build time through `XILA_TLS_ANCHOR_PUBLIC_KEY`. Before
this decision no tool created or signed these files.

## Decision

Add the command set `xila-package anchors`, with the operations `build`, `sign`,
`verify` and `key generate`. Option 1 of issue 130 is chosen.

- `build` converts DER certificates of trust anchors into unsigned files with
  the webpki conversion that Core uses (`rustls-webpki`, same exact version).
  Anchors with the same subject share one file, at most 8 records and 4,096 bytes.
  The signature is 64 zero bytes.
- `sign` writes new files with the Ed25519 signature of the publisher. It refuses
  files that are already signed and checks every result as a device does.
- `verify` runs the checks of the device reader for every file of a directory.
- `key generate` writes a tagged Ed25519 seed (mode 0600) and a public key file
  of 64 lowercase hexadecimal digits, the form of `XILA_TLS_ANCHOR_PUBLIC_KEY`.
  The seed starts with `XILA-TLS-ANCHOR-SEED-V1` instead of `XILA-SEED-V1`.
  `sign` accepts only this header, and the package, registry and firmware
  commands refuse it, so one key cannot serve the anchor role and another role.
  A device pins the anchor key at build time and cannot check the role later,
  so the seed file carries the role ([issue 161](https://github.com/xila-project/package_manager/issues/161)).

The format, the parser and the signature check are in the `no_std` crate
`xila-package-verification`, behind the Cargo feature `trust-anchors`. The
signature check uses `PublicKey::verify_parts`, the existing Ed25519 operation.
The builder signs through one method of its signing key type that accepts only
an Ed25519 key. No other module names the algorithm.

The anchor file does not use the tagged document framing of decision 0022. Core
fixes the format: the signature has 64 bytes with no suite byte, and it covers
the domain and the records, not the key or the length. This tool follows that
format byte for byte. A change needs a new domain in Core.

## Cryptographic agility

The anchor file has no algorithm identifier. The domain `XILA-TLS-ANCHORS-V1`
selects Ed25519 implicitly. This does not meet workspace decision 0020 for a
stored value. This repository does not change the format. The follow-up issue
[core#1322](https://github.com/xila-project/core/issues/1322) asks Core to add
an algorithm identifier and a policy for it. When Core does, the format module
and the signing method are the only code to change here.

## Key custody

The publisher private key is a separate key. It must not sign packages or
registry documents. It stays offline, like the root key. The tool reads it from
a file that the operator names and never prints it. Choosing who holds the key
and where release builds pin the public key is a decision of the maintainer and
is not part of this change.

## Impact on the design priorities

- RAM and flash memory. The format code is `no_std` and allocation free. The
  Cargo feature `trust-anchors` is off by default in the library, so an
  installer on a device adds no code. Firmware does not use the module: Core has
  its own reader.
- CPU time. None on devices.
- Security and stability. The tool applies the device checks before it writes a
  file, so a published file that the device would reject is not created.
- Maintainability. The format has one definition here and the reference reader of
  Core. The tests keep both equal.

## Alternatives

Option 2 of the issue signs only in registry CI. It leaves tests and private
deployments without a tool. Option 3 compiles anchors into the firmware. It
needs a reflash for each update.

## Consequences

Publishing the signed set as a registry package is not part of this decision.
It is tracked in [issue 158](https://github.com/xila-project/package_manager/issues/158).
