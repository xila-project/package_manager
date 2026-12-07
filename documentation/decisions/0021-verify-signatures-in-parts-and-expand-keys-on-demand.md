# 0021. Verify signatures in parts and expand trusted keys on demand

- Status: Accepted
- Date: 2026-12-06
- Source: Recorded (https://github.com/xila-project/package_manager/issues/28)
- Crates: verification, bundle, reader, manager
- Review trigger: a target measurement shows that key expansion time is a problem, or Ed25519 is replaced

## Context

Every Xila signature covers `DOMAIN || u32_le(length) || exact file bytes` (records 0005 and 0011). The device code built this message in a new heap buffer before each check, so each check held a second copy of the document. `TrustedRoot` also kept every root and repository key in its expanded form (192 bytes each) in two vectors. `collect` gave each vector a capacity of 4, so a root with one root key and one repository key held 1536 bytes of keys for its lifetime.

## Decision

`PublicKey::verify_stream` returns a `SignatureVerifier` that takes the signed message in chunks. `PublicKey::verify_parts` feeds a list of parts. Both use the incremental verifier of ed25519-dalek (feature `hazmat`, which adds no dependency). Before it starts, `verify_stream` applies the checks that `verify_strict` adds: `R` must decompress and must not have small order. The key is not weak because `PublicKey::from_bytes` rejects weak keys. `PublicKey::verify` uses the same path, so there is one verification path.

The trust chain (`TrustedRoot`, `verify_rotation`) and the package manifest check (`verify_signature`, `StreamingVerifier`) feed the domain, the length and the document as three parts. They never copy the document.

`TrustedRoot` keeps only the decoded `root.json`. It validates every key when it accepts a root. It expands a key again on the stack for each signature check.

## Impact on the design priorities

Measured on 2026-12-06 with a counting global allocator on `i686-unknown-linux-gnu` (32-bit pointers), and with a linked size probe of `bootstrap`, `verify_index`, `check_listed`, `verify_entry`, `package_key` and `StreamingVerifier` (`opt-level = "z"`, LTO, Rust 1.97.0).

| Step | Allocations before | Allocations after | Peak heap before | Peak heap after | Held before | Held after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `TrustedRoot::bootstrap` (334-byte root, 2 keys) | 17 | 13 | 2699 | 575 | 1931 | 395 |
| `verify_entry` (397 bytes) | 12 | 11 | 490 | 490 | 182 | 182 |
| `verify_index` (2000 files, 278188 bytes) | 6015 | 6014 | 278215 | 273866 | 273638 | 273638 |
| `verify_key_continuity` (2 rotations) | 13 | 11 | 300 | 300 | 0 | 0 |
| `verify_signed` in memory (128 files) | 399 | 398 | 33718 | 16842 | 0 | 0 |
| `StreamingVerifier` (128 files) | 399 | 399 | 34038 | 34009 | 0 | 0 |

- RAM: signature checks make no heap allocation. The remaining allocations decode the authenticated JSON documents. A trusted root holds 1536 fewer bytes. The in-memory package check no longer holds a copy of the manifest beside the decoded manifest. A device no longer needs one contiguous block as large as the index (up to 1 MiB) to check its signature. `StreamingVerifier` still buffers the raw manifest, because the detached signature follows the manifest in the archive and Ed25519 hashes `R` first.
- Flash memory: the size probe is smaller: `.text` 75698 to 75250 bytes on `thumbv7em-none-eabi`, and 121716 to 121308 bytes on `riscv32imc-unknown-none-elf`. `.rodata` is unchanged.
- CPU time: each signature check with a root or repository key decompresses the key again (about the cost of one more verification on a native host). Not measured on hardware.
- Security and stability: the accepted signatures are the same as with `verify_strict`. A test compares both on every single-bit change of a signature, and tests check chunk boundaries.
- Maintainability: one verification path. `signed_message` stays for host signing only.

## Alternatives that were rejected

- A caller-provided message buffer was rejected. It still needs RAM for a second copy of each document.
- Keeping the expanded keys in fixed arrays was rejected. Four keys per role need 1536 bytes for each role.
- Moving the signature before the manifest in the archive was rejected. It changes the package format (record 0004) for a saving of one manifest buffer.

## Consequences

The device code gets the reduction when it updates the package_manager crates. It does not need an API change. The peak of `StreamingVerifier` is the raw manifest plus the decoded manifest. A smaller decoded manifest is a separate change of the manifest types.

## References

- `crates/verification/src/signature.rs`
- `crates/manager/src/trust.rs`
- `crates/manager/tests/allocation.rs`
- https://github.com/xila-project/package_manager/issues/28
