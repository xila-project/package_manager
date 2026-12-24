# 0032. Apply the version rule to a bundle without an origin record

- Status: Accepted
- Date: 2026-12-24
- Source: Recorded (https://github.com/xila-project/package_manager/issues/201)
- Crates: manager
- Review trigger: images without origin records are no longer supported, or the installer can learn the publisher of a bundle without a record

## Context

A bundle without an origin record accepted each verified version through a plain
upgrade. Locally built bundles and old storage images have no record. A plain
`upgrade` could install an older version without a warning.

## Decision

`check_upgrade` applies the version rule to a bundle without a record. It takes
the version from the installed manifest. The upgrade must be newer.
`Mode::UpgradeOrDowngrade` accepts an older version, as in record 0031. A missing
or invalid manifest stops the upgrade. The user can remove the package.

The source and the key rules do not change. A bundle without a record pins no
repository and no key. Each repository and each publisher key can replace it
with a newer version. That upgrade writes the record, so the next upgrade has
key continuity.

This record replaces the rule in the Decision of Platforms issue 625, which
accepts such a bundle only for a package that no repository holds. Released
images have records since Platforms pull request 631. The rule concerns only
locally built bundles and older images.

## Impact on the design priorities

- RAM: no static data. An upgrade of a bundle without a record reads and indexes
  its manifest. The file has at most 64 KiB. The heap use is higher while the
  buffer grows.
- Flash memory: 696 bytes more on thumbv7em, in a program that already links
  the indexed manifest decoder. riscv32imc is not measured.
- CPU time: one manifest decode, only without a record.
- Security and stability: no unintended downgrade. The publisher of a bundle
  without a record stays unknown. The command needs root.

## Alternatives that were rejected

- Refuse an upgrade from a repository until the user removes and installs the
  package. A developer image then cannot use the registry.
- Refuse a publisher key that is not the registry key. The installer does not
  know the publisher of the bundle, and a local archive has no registry entry.
  An administrator can also remove the package and install the other one.
- Check in the command only. Each other caller must then repeat the rule.

## Consequences

`check_upgrade` takes `Installed`, so its callers change. A developer must remove
a local bundle to install the same version again.

## References

- [Seed an origin record for each application of the storage image](https://github.com/xila-project/platforms/issues/625)
- [A bundle without an origin record accepts an older version](https://github.com/xila-project/package_manager/issues/201)
- [Workspace record 0014. Package trust chain revision](https://github.com/xila-project/workspace/blob/main/documentation/decisions/0014-package-trust-chain-revision.md)
- [0031. Install an older version only on an explicit request](0031-explicit-downgrade-of-one-package.md)
