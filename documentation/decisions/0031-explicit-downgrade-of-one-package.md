# 0031. Install an older version only on an explicit request

- Status: Accepted
- Date: 2026-12-23
- Source: Recorded (https://github.com/xila-project/package_manager/issues/172)
- Crates: manager
- Review trigger: a board with large storage must return to a previous version without a network, or a published version can be withdrawn

## Context

`package upgrade` refuses a version that is not newer. A user who wants an older version must remove the package and install it again. A power cut between the two operations leaves no version. The removal also deletes the pinned package key.

## Decision

`Mode::UpgradeOrDowngrade` accepts any version other than the installed one. The caller uses it only when the user names one version of one package and asks for a downgrade. An upgrade of all packages and the recovery never select an older version.

The operation is the journaled upgrade of record 0018. A power cut leaves the old or the new version. The formats do not change.

The other rules of an upgrade stay:

- The archive comes from the same source as the installation: the same repository, or a local archive for a local installation. A repository archive has a registry entry in the signed index.
- The caller checks the target and the Xila release of the archive, as for an upgrade. The installer does not check them.
- The pinned package key authorizes the archive. A version from before a key rotation has a key of a lower generation, so it is refused. A return to that key would trust a replaced key again, which can be a leaked one. The user can remove the package and install the older version.
- The user data stay. An older version can fail to read them, and the command must say this.

## Impact on the design priorities

- RAM: no static data and no new buffer.
- Flash memory: 62 bytes more on riscv32imc and 144 bytes more on thumbv7em, for the crate `manager` only.
- CPU time: no change.
- Security and stability: an administrator can already remove a package and install an older version, so this gives no new power. After a downgrade, a later upgrade can select each version above the older one.
- Maintainability: one more mode, and no new operation in the journal.

## Alternatives that were rejected

- A kept copy of the previous bundle with a `package rollback` command was rejected. It works without a network, but it needs a second bundle for each upgraded package: 84 KiB for the smallest package of the registry, 128 KiB for the median and 612 KiB for the largest (calculated for blocks of 4096 bytes, 23 December 2026). The storage partition of the WT32-SC01 has 832 KiB. It also needs a new journal operation and a second origin record.
- No change was rejected, because a removal followed by an installation is not safe against a power cut and loses the pinned key.

## Consequences

The caller must download the older archive again, so a package from a repository needs a network. `check_upgrade` takes the mode, so its callers change.

## References

- [Return to the previous version of an installed package](https://github.com/xila-project/package_manager/issues/172)
- [Withdraw a published version](https://github.com/xila-project/package_manager/issues/169)
- [0018. Install packages as crash-consistent journaled transactions](0018-journaled-install-transactions.md)
