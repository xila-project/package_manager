# 0036. Sign with an external program

- Status: Proposed
- Date: 2026-12-25
- Source: Recorded (https://github.com/xila-project/package_manager/issues/205)
- Crates: builder
- Review trigger: the key server can sign with SLH-DSA or ML-DSA, or the number of signatures makes a publication too slow

## Context

The keys for 0.1 will be in OpenBao. Its transit engine signs a message and never gives the private key. Only `bundle` could export a message and attach a signature. The index, the entries, the presentation documents, the rotations, the root, the firmware manifests and the trust anchors needed the seed in a file. A publication job could then copy the key.

## Decision

Each command that takes a seed file also takes an external signer file. The file gives the public key and a command. The command receives the exact message on its standard input and returns the raw Ed25519 signature. `xila-package` verifies each signature before it writes it.

The file has a format name for each group of roles, as the seed files do. Only the suite `ed25519` is accepted. A hybrid root key stays in a seed file on a computer without a network connection.

No signed format changes. A device cannot see how a signature was made.

## Impact on the design priorities

- RAM, flash memory and CPU time: no change on a device. This is host code.
- Security and stability: a publication job can sign while it runs, but it cannot copy the key. A wrong key or a wrong answer stops the command. The signer file selects a program, so it needs the same protection as a script.
- Maintainability: one place in `key.rs` serves all the documents.

## Alternatives that were rejected

- Two commands, export and attach, for each document. `registry sign` makes 28 signatures for the present 27 entries. The index depends on its version and time, so both commands must repeat the same work. Seven kinds of documents need 14 commands.
- A client for OpenBao in `xila-package`. It adds HTTP, TLS and a login to the builder, and it serves only one product.
- The seed in the key-value store of OpenBao. The job then reads the key.

## Consequences

A script connects the key server. The tests use a program that returns a known signature. OpenBao itself is not tested. Decision 0010 stays valid until OpenBao is reachable from continuous integration and the keys of 0.1 exist.
