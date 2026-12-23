# 0018. Install packages as crash-consistent journaled transactions

- Status: Accepted
- Date: 2026-11-22
- Source: Recorded (https://github.com/xila-project/package_manager/pull/74)
- Crates: manager
- Review trigger: the installer changes the recovery contract, or a power-cut test shows a gap
- Updated: 2026-12-23, the order of the last two upgrade steps, and the behaviour on a full disk

## Context

A package install copies many files. A power cut or a crash in the middle must not leave a half-installed package that the launcher can start. A package database must not disagree with the file system.

## Decision

Package changes run as transactions journaled in `/configuration/system/packages/transaction.json`. The journal records the intended steps. On start, the device finishes or undoes an interrupted transaction (`package recover`) before any other package operation. Only after the journal commits does the installer activate the new files. The previous version stays recoverable until the transaction completes. The transaction logic lives in `xila-package-manager` as `no_std` plus `alloc` code. The device and host tests therefore share it.

An upgrade deletes the previous bundle after the new bundle is in place and before it writes the new origin record. The delete frees space, so the record write and the recovery succeed on a full disk (https://github.com/xila-project/package_manager/issues/183). The journal keeps the new origin until the record is written. The previous version cannot come back after the delete, and the new one is active at that point.

An operation that stops on a full disk must not block the next ones (https://github.com/xila-project/package_manager/issues/191). When the storage refuses a change, the recovery does this:

- An installation, or an upgrade whose new bundle is not in place, is undone. The undo only renames and deletes. It moves a new bundle back to its staging name, closes the journal, and then deletes the staging directory. The deletion of a directory is not atomic, so it comes last: a power cut before the journal closes leaves a whole bundle, which the next recovery can activate or undo again.
- An upgrade whose new bundle is in place cannot go back, because the previous bundle is deleted. The recovery deletes the previous origin record to make space, and writes the new one. The journal holds both origins until it closes.
- A removal that cannot move its bundle is undone. The package stays installed.
- A removal continues when its journal cannot be written. The name `.removing-<package>` identifies the removal. When the recovery finds this directory and no installed bundle of the same name, it deletes the origin record before the directory.

An installation or an upgrade is complete when its bundle and its origin record are in place. The recovery then only closes the journal, and never undoes the operation. It compares the bytes of the record with the origin in the journal.

A read error never undoes an operation: the recovery returns the error, and the next command tries again. The recovery undoes for each refused change, not only on a full disk, because the `Storage` trait does not report the cause.

One limit stays. An upgrade blocks the next package commands, `package remove` too, when its new bundle is in place, its record is not written, and the disk has no space after the deletion of the previous bundle and of the previous record. This needs another program that takes the space at that time, and it includes a previous bundle without an origin record. The user must then free some space in another way.

## Impact on the design priorities

- RAM: the journal is a small bounded record, not a copy of the package. Not measured.
- Flash memory: one journal file per interrupted operation.
- CPU time: one extra write and read of the journal per operation. Not measured.
- Security and stability: a crash never activates unverified or half-written content. This is the stability guarantee that pairs with the fail-closed verification of record 0004.
- Maintainability: one recovery path for install, upgrade, remove and interrupted downloads.

## Alternatives that were rejected

- Best-effort install with a cleanup on next boot was rejected. It can leave an activated but unverified executable after a crash.
- A new origin record that is written before the bundle moves was rejected. It reserves the space for the record, but an upgrade on a full disk then fails, although the previous bundle would free the space.
- A `Storage` error that names a full disk was rejected. Each implementation must then map its errors, and any other permanent failure of the same write still blocks each package command.
- A full package database with per-file records was rejected as too large for 256 KB devices. The journal records operations, not file lists.

## Consequences

The installer in the applications repository applies the steps that this library plans. Recovery is idempotent. It is safe to run at every boot.

## References

- `crates/manager/src/` (transaction module)
- https://github.com/xila-project/package_manager/pull/74
