# xila-package-manager

Trusted package and registry verification and installation planning for Xila

## Firmware update verification

The optional `firmware-update` Cargo feature adds
`TrustedRoot::firmware_keys`. Use only the root of the official repository
that `TrustedRoot::bootstrap` verified against the root key compiled into the
firmware, never a root accepted on first use or the root of a third-party
repository. An empty firmware role refuses all updates. Keys of a suite that
this build does not know, does not implement or does not enable, or that
manifest version 1 cannot use, are skipped and counted
(`FirmwareKeys::skipped`). Obtain a new verifier when the
trusted root changes. With this feature off, package checks still enforce
key separation but the firmware manifest verifier is absent.

## Presentation documents

The optional `presentation` Cargo feature adds
`TrustedRoot::verify_presentation`. It verifies the repository signature of a
presentation document (README pin and desk icon) and refuses a document of
another package or version. Devices never read these documents to install or
update a package, so firmware that has no package store leaves the feature
off. With the feature off, the crate contains no presentation code. See
[decision record 0027](../../documentation/decisions/0027-pin-the-package-readme-outside-the-device-path.md).

## Fleet lists

The optional `fleet` Cargo feature adds the module `fleet`. It verifies the
signed list of the exact packages that a group of devices must run.

1. Read the saved list file and give it to `Fleet::floor`. On an error, write
   the error to the log and continue without a floor.
2. Download the list, with `MAX_LIST_FILE_BYTES` as the limit.
3. Give the file and the floor to `Fleet::verify_list`.
4. Save the file before the first change of a package.

If step 3 returns `Error::InvalidSignature`, the fleet key can have changed.
Read the record of the next generation at `fleet_rotation_path` and give it to
`Fleet::next_key`, with the generation of the saved key. The function refuses a
record that is more than 32 generations after the saved key. Then verify the same list with the returned key. On the same
error, continue with the next record. Save the new key only when the list is
accepted, before you save the list. See
[decision record 0034](../../documentation/decisions/0034-change-the-fleet-key-with-a-signed-record.md).

The list selects packages and authorizes nothing: verify the registry entry and
the archive as for each other installation. With the feature off, the crate
contains no code for the lists. See
[decision record 0033](../../documentation/decisions/0033-pin-exact-packages-in-fleet-lists.md).

## Design decisions

- [0002. Use miniserde for JSON, with one owner for the canonical encodings](../../documentation/decisions/0002-miniserde-json-and-canonical-encodings.md)
- [0003. Keep the crates private and release the binary with release-plz in git-only mode](../../documentation/decisions/0003-private-crates-and-git-only-releases.md)
- [0009. Generate and check registry documents only with xila-package](../../documentation/decisions/0009-registry-documents-owned-by-xila-package.md)
- [0010. Sign packages in CI with a secret-backed Ed25519 key](../../documentation/decisions/0010-ci-signing-with-secret-backed-key.md)
- [0011. Use one signature domain per registry document kind](../../documentation/decisions/0011-one-signature-domain-per-registry-kind.md)
- [0013. Declare the minimum Xila version in packages instead of an ABI number](../../documentation/decisions/0013-xila-version-instead-of-abi-number.md)
- [0014. Use reverse-DNS identifiers with signed namespace files](../../documentation/decisions/0014-reverse-dns-identifiers-and-namespace-files.md)
- [0015. Check native target compatibility by architecture rules](../../documentation/decisions/0015-native-target-compatibility.md)
- [0016. Use a bounded deterministic planner instead of a SAT solver](../../documentation/decisions/0016-bounded-dependency-planner.md)
- [0018. Install packages as crash-consistent journaled transactions](../../documentation/decisions/0018-journaled-install-transactions.md)
- [0021. Verify signatures in parts and expand trusted keys on demand](../../documentation/decisions/0021-verify-signatures-in-parts-and-expand-keys-on-demand.md)
