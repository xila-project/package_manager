# Installation transactions

`xila_package_manager::installation` (`no_std + alloc`) installs, upgrades and
removes verified bundles on a device so that an interruption, such as a power
loss, at any step leaves a working, consistent state. It only assumes that a
single rename is atomic: file systems such as LittleFS have no multi-file
transactions.

The device keeps archive extraction, verification, networking and privilege
checks. It verifies a package into a sealed staging directory, then hands it to
`installation::activate`, which takes over through a small `Storage` trait
(exists, rename, remove, read, write and list).

Registry origins record the verified package signing key and generation.
Activation checks upgrades against the previous origin before writing the
journal. Pass the ordered rotation records for generations after the
installed key through the offered key. An upgrade that rolls back does not
change the origin record, so the previous key stays.

On an authenticated upgrade to a strictly newer semantic version that keeps
the same repository and package key, `installation::activate` writes the
replaced version and archive SHA-256 into the optional `previous_version`
and `previous_archive_sha256` fields of the new origin record
([decision 0038](decisions/0038-record-previous-version-in-origin.md)).
Fresh installations, downgrades, key rotations, key discards, untrusted local
installations and upgrades of bundles without an origin record clear both
fields and omit them from the JSON file. Any values passed by the caller are
ignored.

## Layout

| Path | Content |
| --- | --- |
| `<bundles>/<name>` | Installed bundle of package `<name>`. |
| `<bundles>/.incoming-*` | Verified, sealed staging directory. |
| `<bundles>/.previous-<name>` | Bundle being replaced by an upgrade. |
| `<bundles>/.removing-<name>` | Bundle being removed. |
| `<bundles>/.download-*` | Downloaded archive waiting to be verified. |
| `<origins>/<name>.json` | Where the package came from ([schema](../schemas/package-origin.schema.json)). |
| `<journal>` | The transaction in flight ([schema](../schemas/package-transaction.schema.json)). |

Xila uses `/applications/bundles`, `/configuration/system/packages/installed`
and `/configuration/system/packages/transaction.json`.

## Operations

Each operation writes its journal first and removes it last. One routine
applies a journal, both the first time and during recovery: it looks at which
directories exist and continues from there, so it may stop and run again at any
step.

- **Install:** staging → bundle, record the origin.
- **Upgrade:** bundle → previous, staging → bundle, delete the previous
  bundle, record the new origin. The upgrade must offer a strictly higher semantic
  version from the repository recorded in the origin. A bundle without an origin
  follows the same version rule with the version in its manifest, but accepts
  each repository and key
  ([decision 0032](decisions/0032-version-rule-without-origin.md)). With `Mode::UpgradeOrDowngrade`, the same
  steps also install an older version, on the explicit request of the user
  ([decision 0031](decisions/0031-explicit-downgrade-of-one-package.md)). If the verified staging directory
  disappears before the swap completes, the previous bundle comes back, so the
  device always keeps a working version. Before the first rename, recovery sees
  this from the version in the installed manifest, and keeps the old origin. If
  that manifest is missing or invalid, recovery completes the upgrade. If the
  storage cannot read it, recovery stops and keeps the journal.
- **Remove:** bundle → removing, delete the origin, delete the bundle. When the
  disk is too full for the journal, the removal continues without it.

Records (journal and origins) are replaced through a `.new` sibling: write it,
remove the record, rename the sibling. A reader takes the record, or else a
complete sibling; an incomplete one is a write that never took effect.

## Recovery

`installation::recover` finishes or undoes the journaled transaction, then
deletes every temporary entry of the bundles directory. A malformed journal is
reported and kept, and blocks new operations: recovery never guesses.

When the storage refuses a change, for example because the disk is full,
`recover` undoes an installation, a removal, or an upgrade whose new bundle is
not in place. It does this with renames and deletions only. After the new bundle
of an upgrade is in place, it deletes the previous bundle and the previous
origin record to make space for the new record. If the disk still has no space,
the journal stays and blocks each package operation, removals too, until the user
frees some space in another way.

When the bundle and its origin record are both in place, `recover` only closes the
journal. A read error never undoes an operation.

A `.removing-<name>` directory without an installed bundle of the same name is a
removal that stopped. Recovery deletes the origin record, then the directory.

Run `recover` before creating a staging directory (for example at the start of
each package command, or at boot), never while an operation is running.

## User data

Operations only touch the bundle directory, the temporary entries above and
the package's origin record. User data lives elsewhere and is kept by upgrades
and removals. Files a new version no longer ships disappear with the old bundle.

## Tests

`crates/manager/tests/installation.rs` runs every operation over an in-memory
storage that loses power after any number of writes, including halfway through
a file write, then recovers, itself interrupted at every step once. After each
case, the bundle and its origin agree, no temporary entry or journal is left,
user data is unchanged, and an upgrade always leaves the old or the new
version installed. Other cases fill the disk before each write, or refuse a
rename: the next recovery must succeed on the full disk, and a removal too.
