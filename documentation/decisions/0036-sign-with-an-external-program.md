# 0036. Sign with an external program

- Status: Proposed
- Date: 2026-12-25
- Source: Recorded (https://github.com/xila-project/package_manager/issues/205)
- Crates: builder
- Review trigger: the key server can sign with SLH-DSA, the devices can verify ML-DSA, or the number of signatures makes a publication too slow

## Context

The keys for 0.1 will be in OpenBao. Its transit engine signs a message and never gives the private key. Only `bundle` could export a message and attach a signature. The index, the entries, the presentation documents, the rotations, the root, the firmware manifests and the trust anchors needed the seed in a file. A publication job could then copy the key.

The present `root.json` requires hybrid keys (`ed25519+slh-dsa-sha2-128s`) for the repository and the packages. A device refuses a later root with a lower policy.

## Decision

Each command that takes a seed file also takes an external signer file. The file gives the public key and a command. The command receives the exact message on its standard input and the suite name in an environment variable. It returns the complete signature value of the suite. `xila-package` verifies each signature before it writes it.

Each suite that `xila-package` verifies is accepted. The policies of `root.json` do not change. The file has a format name for each group of roles, as the seed files do.

No signed format changes. A device cannot see how a signature was made.

## What the key server supports

Read in the documentation and the source of OpenBao on 25 December 2026:

- The transit engine signs with Ed25519.
- It signs with ML-DSA (`mldsa-44`, `mldsa-65`, `mldsa-87`) since version 2.7.0 of 23 September 2026.
- It does not sign with SLH-DSA. The latest version was 2.7.4.

So OpenBao can make only the Ed25519 part of the present hybrid. A program must make the SLH-DSA part with a key file. A thief of this file cannot sign while Ed25519 is secure, because both parts must verify. If Ed25519 is broken, only this file protects the signature, and the publication job can copy it.

The suite `ed25519+ml-dsa-44` would let OpenBao make both parts. Its identifier is reserved, but no verifier exists. It needs an ML-DSA verifier on each device, a public key of 1,312 bytes and a signature of 2,420 bytes for the second part. The size of a public key is a constant of 65 bytes in all the crates now. This is a separate decision, with a measurement of flash memory and RAM.

## Impact on the design priorities

- RAM, flash memory and CPU time: no change on a device. This is host code.
- Security and stability: a publication job can sign while it runs, but it cannot copy the key in the key server. A wrong key or a wrong answer stops the command. The signer file selects a program, so it needs the same protection as a script.
- Maintainability: one place in `key.rs` serves all the documents.

## Alternatives that were rejected

- Two commands, export and attach, for each document. `registry sign` makes 28 signatures for the present 27 entries. The index depends on its version and time, so both commands must repeat the same work. Seven kinds of documents need 14 commands.
- A client for OpenBao in `xila-package`. It adds HTTP, TLS and a login to the builder, and it serves only one product.
- The seed in the key-value store of OpenBao. The job then reads the key.
- Only the suite `ed25519`. The policies of the root for 0.1 would have to permit keys without a post-quantum part.

## Consequences

A script connects the key server. The tests use a program that returns a known signature. OpenBao itself is not tested. The program has no time limit, so a script must set its own. Decision 0010 stays valid until OpenBao is reachable from continuous integration and the keys of 0.1 exist.
