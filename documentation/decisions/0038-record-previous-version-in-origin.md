# 0038. Record the previous version in the origin record

- Status: Accepted
- Date: 2026-12-25
- Source: Recorded (https://github.com/xila-project/package_manager/issues/221)
- Crates: manifest, manager
- Review trigger: a device with large storage needs offline rollback without a local archive, or rollback depth greater than one is needed

## Context

Installation transactions protect a device against power cuts and verification
failures during an upgrade ([record 0018](0018-journaled-install-transactions.md)).
An administrator can also install an older version explicitly with
`Mode::UpgradeOrDowngrade` ([record 0031](0031-explicit-downgrade-of-one-package.md)).
However, `Origin` records only the currently installed version and archive
digest. After an upgrade succeeds, the device forgets which version and archive
digest it replaced, so a rollback command cannot look up the previous version
or verify that the registry serves the exact archive that ran before.

Keeping a second extracted bundle on the device costs 84 KiB to 612 KiB per
package on a 4,096-byte LittleFS volume. Small boards such as the WT32-SC01
have 832 KiB of package storage, so a kept copy does not fit. Keeping an
offline copy also prevents the device from noticing that a version was
withdrawn in the signed index ([record 0035](0035-withdraw-a-version-in-the-signed-index.md)).

## Decision

Add two optional text fields to `Origin`:

- `previous_version`: the replaced version;
- `previous_archive_sha256`: the lowercase hexadecimal SHA-256 digest of the
  replaced archive.

`Origin::previous` gives the pair. Two flat fields need no type and no decoder of
their own, so they need less code than one nested object.

Keep `ORIGIN_FORMAT_VERSION` at `3`. A manual `miniserde::Serialize`
implementation of `Origin` omits a field that is `None`. An existing origin file
decodes without the pair, and an origin without the pair encodes to the same
bytes as before.

`Origin::validate` refuses:

- an origin with only one of the two fields;
- the pair without a `package_key`;
- a `previous_version` that `valid_version` refuses or that is equal to
  `version`;
- a `previous_archive_sha256` that is not a 64-digit lowercase hexadecimal
  digest.

`Origin::validate` does not compare the order of the two versions. That needs two
more parsers of semantic versions, and `installation::activate` writes the pair
only after it compared the versions. A rollback command must check that
`previous_version` is older than `version`, because `Mode::UpgradeOrDowngrade`
also accepts a newer version.

`installation::activate` is the only code that sets or clears the pair. It
ignores a pair that the caller supplies:

| Activation | Resulting pair |
| --- | --- |
| `Mode::Install` | None |
| `Mode::Upgrade`, the installed origin has a `package_key`, and the new origin has the same one | `version` and `archive_sha256` of the installed origin |
| `Mode::Upgrade`, another `repository` | Refused by `check_upgrade` (`OtherRepository`); the installed origin does not change |
| `Mode::Upgrade`, another `package_key` after a rotation | None |
| `Mode::Upgrade`, the installed bundle has no origin record | None |
| `Mode::Upgrade`, the installed origin has no `package_key` | None |
| `Mode::UpgradeDiscardingKey` | None |
| `Mode::UpgradeOrDowngrade`, older version | None |
| `Mode::UpgradeOrDowngrade`, newer version | Same rules as `Mode::Upgrade` |

The fields are not behind a Cargo feature: there is one path for the origin
format. A caller can put its rollback command behind an optional feature.

## Impact on the design priorities

- RAM: zero static RAM. One decoded `Origin` with the pair has about 100 bytes
  more on the heap during a package command.
- Storage: zero additional LittleFS blocks. An origin file with a hybrid key has
  about 442 bytes, which is more than the 256-byte inline limit of LittleFS, so
  it occupies one 4,096-byte block. The pair adds 120 bytes with the version
  `0.1.0`.
- Flash memory: +864 bytes on `thumbv7em-none-eabihf` (98,776 to 99,640 bytes),
  measured on 2026-12-25 with Rust 1.100.0, `opt-level = "z"`, LTO, one codegen
  unit and `panic = "abort"`. The probe calls `activate` and `recover` without
  the default features. `activate` moves the installed origin into the journal
  in place of a copy, which saves 456 bytes of this cost.
- CPU time: two string copies on an authenticated upgrade. Zero cost outside
  package operations.
- Security and stability: a key rotation clears the pair, so a version of an
  older key generation is never a rollback target. A downgrade clears it, so a
  rollback cannot go back to the newer version. `Operation::Upgrade` and crash
  recovery do not change: the pair moves with the rest of the origin record
  through the `.new` sibling.
- Maintainability: no new type, no new journal operation and no new format
  version.

## Alternatives that were rejected

- Keeping the previous bundle or `.xpk` archive on disk: costs 52 KiB to 612
  KiB per kept package, cannot fit small boards, adds eviction and journal
  states, and cannot detect post-upgrade withdrawals offline.
- Adding an automatic trial period with automatic rollback on crash: requires
  changes across four repositories, forces boot-time recovery, risks false
  rollbacks on slow network startups and allows denial-of-service downgrades.
- Bumping `ORIGIN_FORMAT_VERSION` to `4`: breaks existing seeded images and
  devices for an optional additive field that old readers can ignore and new
  readers omit when absent.
- One nested `previous` object with its own structure: its serializer and
  deserializer, and the order check in `Origin::validate`, made the cost
  1,776 bytes of flash memory.

## Consequences

A rollback command can read `Origin::previous`, check that the version is older,
verify a fresh signed index (which refuses a withdrawn version), check that the
registry entry has the same digest and package key, and activate the older
version with `Mode::UpgradeOrDowngrade`. `activate` clears the pair on a
downgrade, so a device can go back one version. A package from a repository
needs a network. A local package with a key needs its previous archive.

## References

- [Application rollback via pinned-digest registry reinstall](https://github.com/xila-project/package_manager/issues/221)
- [0018. Install packages as crash-consistent journaled transactions](0018-journaled-install-transactions.md)
- [0031. Install an older version only on an explicit request](0031-explicit-downgrade-of-one-package.md)
- [0035. Withdraw a version with a state in the signed index](0035-withdraw-a-version-in-the-signed-index.md)
