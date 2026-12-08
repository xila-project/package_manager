# 0022. Tag signature suites and introduce the Ed25519 and SLH-DSA hybrid

- Status: Accepted
- Date: 2026-12-08
- Source: Recorded (https://github.com/xila-project/package_manager/issues/123)
- Crates: manifest, verification, manager, bundle, reader, writer, builder
- Review trigger: an audit finds a problem, or installer measurements exceed the board memory budget

## Context

The earlier signature format fixes Ed25519 and carries no suite identifier.
A device root key can remain in use for years. The root needs a migration path
to a post-quantum suite. The RustCrypto SLH-DSA release has no independent audit.

## Decision

Use one suite byte per public key and signature. Keep separate document
domains and sign the domain, tagged signer public key, 32-bit little-endian
document length and canonical document bytes. Both components of a hybrid
must verify this message. The hybrid encodes Ed25519 first. Reserve the
two ML-DSA identifiers for a later implementation.

Keep keys encoded in authenticated metadata. Set separate allowed suite sets
for the root, repository and package roles in the root document. The
firmware pin and authenticated root enforce the root suite. An update can
tighten a role to require the hybrid. It cannot relax that requirement.
A package rotation cannot return from a hybrid key to an Ed25519-only key.
The same component key cannot serve different trust roles.

Bump the signed document formats and the device metadata formats that carry
keys. Keep authoring manifests at format 3 because they contain no signing data.
A tagged signing seed starts with the ASCII bytes `XILA-SEED-V1`, one zero byte
and the suite byte. Its payload contains the 32-byte Ed25519 seed, the three
16-byte SLH-DSA seeds (secret seed, secret pseudorandom function seed and
public seed in that order), or both seed payloads in suite order. Only the
builder parses private seed files.

## Impact on the design priorities

- RAM. Verification uses borrowed message parts. The streaming reader releases the detached signature after authenticating the header.
- Flash memory. Boards enable `slh-dsa-sha2-128s` to verify hybrid signatures.
- CPU time. Hybrid verification checks both components in sequence.
- Security and stability. The signed message binds the full key and each document kind. The earlier untagged formats require migration.
- Maintainability. The verifier and builder share one framing and message definition.

## Alternatives

Independent algorithm lists add parser and policy complexity. A standalone
post-quantum suite would give up the Ed25519 component while the new
implementation lacks an independent audit.

## Consequences

Provision new root pins and migrate consumer state before publishing the new
registry formats. Measure stack usage in the installer before enabling the
hybrid on a board. This decision updates the signature framing and message
in records 0005, 0011 and 0021.
