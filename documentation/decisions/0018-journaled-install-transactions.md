# 0018. Install packages as crash-consistent journaled transactions

- Status: Accepted
- Date: 2026-11-22
- Source: Recorded (https://github.com/xila-project/package_manager/pull/74)
- Crates: manager
- Review trigger: the installer changes the recovery contract, or a power-cut test shows a gap
- Updated: 2026-12-23, the order of the last two upgrade steps

## Context

A package install copies many files. A power cut or a crash in the middle must not leave a half-installed package that the launcher can start. A package database must not disagree with the file system.

## Decision

Package changes run as transactions journaled in `/configuration/system/packages/transaction.json`. The journal records the intended steps. On start, the device finishes or undoes an interrupted transaction (`package recover`) before any other package operation. Only after the journal commits does the installer activate the new files. The previous version stays recoverable until the transaction completes. The transaction logic lives in `xila-package-manager` as `no_std` plus `alloc` code. The device and host tests therefore share it.

An upgrade deletes the previous bundle after the new bundle is in place and before it writes the new origin record. The delete frees space, so the record write and the recovery succeed on a full disk (https://github.com/xila-project/package_manager/issues/183). The journal keeps the new origin until the record is written. The previous version cannot come back after the delete, and the new one is active at that point.

## Impact on the design priorities

- RAM: the journal is a small bounded record, not a copy of the package. Not measured.
- Flash memory: one journal file per interrupted operation.
- CPU time: one extra write and read of the journal per operation. Not measured.
- Security and stability: a crash never activates unverified or half-written content. This is the stability guarantee that pairs with the fail-closed verification of record 0004.
- Maintainability: one recovery path for install, upgrade, remove and interrupted downloads.

## Alternatives that were rejected

- Best-effort install with a cleanup on next boot was rejected. It can leave an activated but unverified executable after a crash.
- A full package database with per-file records was rejected as too large for 256 KB devices. The journal records operations, not file lists.

## Consequences

The installer in the applications repository applies the steps that this library plans. Recovery is idempotent. It is safe to run at every boot.

## References

- `crates/manager/src/` (transaction module)
- https://github.com/xila-project/package_manager/pull/74
