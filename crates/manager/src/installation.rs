//! Crash-consistent activation, upgrade and removal of verified bundles.
//!
//! The device verifies a package into a sealed staging directory inside the
//! bundles directory (see [`STAGING_PREFIX`]); this module then makes it the
//! installed bundle, replaces an older version, or removes a bundle, and
//! records where each installed package came from ([`Origin`]).
//!
//! Only single renames are assumed to be atomic, so every operation is a short
//! sequence of renames inside the bundles directory, described beforehand by a
//! [`Transaction`] journal. One routine applies a transaction both the first
//! time and during [`recover`]: it inspects which directories exist and
//! continues from there, so it can be interrupted and run again at any step.
//!
//! - **Install:** staging → bundle, then record the origin.
//! - **Upgrade:** bundle → previous, staging → bundle, delete the previous
//!   bundle, then record the new origin. The delete comes first, so it frees
//!   space for the record on a full disk; the journal holds the origin until
//!   then. If the verified staging directory is gone before the swap completes,
//!   the previous bundle and origin come back.
//! - **Remove:** bundle → removing, delete the origin, then delete it. The name
//!   of the moved bundle identifies the removal, so a full disk that cannot
//!   hold the journal does not prevent it.
//!
//! When the storage refuses a change, for example because the disk is full,
//! [`recover`] undoes the operation without a write. After the new bundle of an
//! upgrade is in place, it instead deletes the previous origin record to make
//! space for the new one. A read error never undoes an operation.
//!
//! Upgrades and removals only touch the bundle directory and its origin
//! record: user data, which lives outside the bundles directory, is kept.
//! Files the new version no longer ships disappear with the old bundle.
//!
//! The caller serializes transactions (one at a time per device), keeps the
//! journal and origins on storage only privileged tasks can write, and runs
//! [`recover`] before creating a staging directory, since recovery removes
//! every temporary entry of the bundles directory. No background task is
//! needed: running recovery before the next package operation is enough.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::fmt;

use crate::trust::{SignedRotation, parse_package_key, verify_key_continuity};

use xila_package_manifest::{
    self as manifest, IndexedManifest, MANIFEST_PATH, MAX_MANIFEST_BYTES, Operation, Origin,
    PREVIOUS_PREFIX, REMOVING_PREFIX, STAGING_PREFIX, SemanticVersion, TRANSACTION_FORMAT_VERSION,
    TRANSACTION_SCHEMA_URL, Transaction, decode_origin, decode_transaction, encode_origin,
    encode_transaction, is_temporary_entry, is_temporary_name,
};

/// Suffix of the sibling written before a record replaces the current one.
pub const RECORD_SUFFIX: &str = ".new";

/// Storage primitives the installer needs; paths are absolute.
///
/// Xila executors poll futures on one thread, so they need not be `Send`.
#[allow(async_fn_in_trait)]
pub trait Storage {
    type Error: fmt::Debug;

    /// Whether a file or directory exists at `path`.
    async fn exists(&mut self, path: &str) -> core::result::Result<bool, Self::Error>;

    /// Atomically rename `from` to `to`, within one directory. `to` must not exist.
    async fn rename(&mut self, from: &str, to: &str) -> core::result::Result<(), Self::Error>;

    /// Remove a file, or a directory and everything in it. A missing path is
    /// not an error.
    async fn remove(&mut self, path: &str) -> core::result::Result<(), Self::Error>;

    /// Read a whole file of at most `limit` bytes; `None` when it does not exist.
    async fn read(
        &mut self,
        path: &str,
        limit: usize,
    ) -> core::result::Result<Option<Vec<u8>>, Self::Error>;

    /// Create or truncate `path`, write `bytes` and make them durable before
    /// returning. A torn write must not affect any other path.
    async fn write(&mut self, path: &str, bytes: &[u8]) -> core::result::Result<(), Self::Error>;

    /// Names of the entries of a directory, without `.` and `..`.
    async fn list(&mut self, path: &str) -> core::result::Result<Vec<String>, Self::Error>;
}

/// Where installed packages and their records live. Every directory exists.
#[derive(Clone, Copy, Debug)]
pub struct Layout<'a> {
    /// Directory of installed bundles, e.g. `/applications/bundles`.
    pub bundles: &'a str,
    /// Directory of origin records (`<name>.json`).
    pub origins: &'a str,
    /// Path of the transaction journal.
    pub journal: &'a str,
}

impl Layout<'_> {
    /// Path of an entry (bundle or temporary directory) of the bundles directory.
    pub fn bundle(&self, name: &str) -> String {
        format!("{}/{name}", self.bundles)
    }

    /// Path of the origin record of `name`.
    pub fn origin(&self, name: &str) -> String {
        format!("{}/{name}.json", self.origins)
    }
}

/// Why a package operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error<E> {
    /// The storage failed; the operation may be resumed by [`recover`].
    Storage(E),
    /// A journal or origin record is malformed.
    Record(manifest::Error),
    /// An interrupted transaction must be recovered first.
    Pending,
    /// The staging directory is missing or not a staging directory name.
    InvalidStaging,
    /// The package is installed; upgrade it instead.
    AlreadyInstalled { version: Option<String> },
    /// The package is not installed.
    NotInstalled,
    /// An upgrade must have a strictly higher semantic version, or another one
    /// with [`Mode::UpgradeOrDowngrade`].
    NotNewer { installed: String, offered: String },
    /// An upgrade must come from the repository the package was installed from.
    OtherRepository {
        installed: Option<String>,
        offered: Option<String>,
    },
    /// The bundle has no origin record, and its manifest is missing or
    /// invalid, so its version is unknown.
    InstalledManifest,
    /// The offered key does not continue the installed package key.
    PackageKey(crate::trust::Error),
}

impl<E> From<manifest::Error> for Error<E> {
    fn from(error: manifest::Error) -> Self {
        Self::Record(error)
    }
}

fn source(repository: &Option<String>) -> &str {
    repository.as_deref().unwrap_or("a local archive")
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "storage failed: {error:?}"),
            Self::Record(error) => write!(f, "invalid installation record: {error:?}"),
            Self::Pending => f.write_str("an interrupted package operation must be recovered"),
            Self::InvalidStaging => f.write_str("invalid staging directory"),
            Self::AlreadyInstalled { version: Some(v) } => {
                write!(f, "version {v} is already installed; upgrade it instead")
            }
            Self::AlreadyInstalled { version: None } => {
                f.write_str("it is already installed; upgrade it instead")
            }
            Self::NotInstalled => f.write_str("it is not installed"),
            Self::InstalledManifest => f.write_str(
                "the installed manifest is missing or invalid; remove the package first",
            ),
            Self::NotNewer { installed, offered } => write!(
                f,
                "version {offered} is not newer than the installed {installed}"
            ),
            Self::PackageKey(error) => write!(f, "package key continuity failed: {error}"),
            Self::OtherRepository { installed, offered } => write!(
                f,
                "it was installed from {}, not from {}",
                source(installed),
                source(offered)
            ),
        }
    }
}

pub type Result<T, E> = core::result::Result<T, Error<E>>;

/// How a transaction ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The operation took effect.
    Completed,
    /// The operation was undone: the previous state is back.
    RolledBack,
}

/// What [`recover`] did.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Recovery {
    /// The interrupted transaction, if any, and how it ended.
    pub transaction: Option<(Transaction, Outcome)>,
    /// Temporary entries deleted from the bundles directory.
    pub removed: Vec<String>,
}

/// Whether [`activate`] may replace an installed bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Fail if the package is installed.
    Install,
    /// Fail unless the package is installed; see [`check_upgrade`].
    Upgrade,
    /// Like [`Mode::Upgrade`], but also replace a local installation that pins
    /// a developer key with a local archive that has none, and drop the pin.
    /// Use it only on the explicit request of the user: nothing then ties the
    /// new archive to the installed one.
    UpgradeDiscardingKey,
    /// Like [`Mode::Upgrade`], but also accept an older version. The pinned key
    /// must still authorize the archive, so a version from before a key rotation
    /// is refused. Use it only on the explicit request of the user for one
    /// version of one package: the older version can lack security corrections,
    /// and can fail to read the user data, which stay.
    UpgradeOrDowngrade,
}

/// What is known of an installed package, for [`check_upgrade`].
#[derive(Clone, Copy, Debug)]
pub enum Installed<'a> {
    /// Its origin record.
    Recorded(&'a Origin),
    /// A bundle without an origin record: the version in its manifest.
    Unrecorded(&'a str),
}

/// What [`activate`] replaced.
#[derive(Clone, Debug, PartialEq)]
pub enum Activated {
    Installed,
    Upgraded {
        /// `None` for a bundle installed without an origin (seeded in the image).
        previous: Option<Box<Origin>>,
    },
}

fn failed<E>(error: E) -> Error<E> {
    Error::Storage(error)
}

fn record_new(path: &str) -> String {
    format!("{path}{RECORD_SUFFIX}")
}

/// Read a record written by [`write_record`]. A complete sibling replaces a
/// missing record; an incomplete one means the write never took effect.
async fn read_record<S: Storage, T>(
    storage: &mut S,
    path: &str,
    decode: fn(&[u8]) -> core::result::Result<T, manifest::Error>,
) -> Result<Option<T>, S::Error> {
    if let Some(bytes) = storage
        .read(path, MAX_MANIFEST_BYTES)
        .await
        .map_err(failed)?
    {
        return Ok(Some(decode(&bytes)?));
    }
    match storage
        .read(&record_new(path), MAX_MANIFEST_BYTES)
        .await
        .map_err(failed)?
    {
        Some(bytes) => Ok(decode(&bytes).ok()),
        None => Ok(None),
    }
}

/// Replace a record: after an interruption, it reads as the old or the new one.
async fn write_record<S: Storage>(
    storage: &mut S,
    path: &str,
    bytes: &[u8],
) -> Result<(), S::Error> {
    let new = record_new(path);
    storage.write(&new, bytes).await.map_err(failed)?;
    storage.remove(path).await.map_err(failed)?;
    storage.rename(&new, path).await.map_err(failed)
}

/// Delete a record. The sibling goes first, so it cannot resurrect it.
async fn remove_record<S: Storage>(storage: &mut S, path: &str) -> Result<(), S::Error> {
    storage.remove(&record_new(path)).await.map_err(failed)?;
    storage.remove(path).await.map_err(failed)
}

async fn set_origin<S: Storage>(
    storage: &mut S,
    layout: &Layout<'_>,
    name: &str,
    origin: Option<&Origin>,
) -> Result<(), S::Error> {
    let path = layout.origin(name);
    match origin {
        Some(origin) => write_record(storage, &path, encode_origin(origin)?.as_bytes()).await,
        None => remove_record(storage, &path).await,
    }
}

/// The recorded origin of an installed package.
pub async fn origin<S: Storage>(
    storage: &mut S,
    layout: &Layout<'_>,
    name: &str,
) -> Result<Option<Origin>, S::Error> {
    read_record(storage, &layout.origin(name), decode_origin).await
}

/// Whether `offered` may replace the `installed` package in `mode`, one of the
/// upgrade modes.
///
/// A bundle without an origin record follows the same version rule. It pins no
/// source and no key, so each repository and each key can replace it.
pub fn check_upgrade<E>(
    installed: Installed<'_>,
    offered: &Origin,
    rotations: &[SignedRotation<'_>],
    mode: Mode,
) -> core::result::Result<(), Error<E>> {
    check_upgrade_order(installed, offered, rotations, mode).map(|_| ())
}

/// Like [`check_upgrade`], returning whether `offered` is strictly newer than
/// `installed`.
fn check_upgrade_order<E>(
    installed: Installed<'_>,
    offered: &Origin,
    rotations: &[SignedRotation<'_>],
    mode: Mode,
) -> core::result::Result<bool, Error<E>> {
    offered.validate()?;
    let (origin, version) = match installed {
        Installed::Recorded(origin) => {
            origin.validate()?;
            if origin.repository != offered.repository {
                return Err(Error::OtherRepository {
                    installed: origin.repository.clone(),
                    offered: offered.repository.clone(),
                });
            }
            (Some(origin), origin.version.as_str())
        }
        Installed::Unrecorded(version) => (None, version),
    };
    let (accepted, newer) = match (
        SemanticVersion::parse(version),
        SemanticVersion::parse(&offered.version),
    ) {
        (Some(installed), Some(offered)) => {
            let newer = offered > installed;
            (
                newer || (mode == Mode::UpgradeOrDowngrade && offered != installed),
                newer,
            )
        }
        _ => (false, false),
    };
    if !accepted {
        return Err(Error::NotNewer {
            installed: version.into(),
            offered: offered.version.clone(),
        });
    }
    let Some(installed) = origin else {
        return Ok(newer);
    };
    if installed.name != offered.name {
        return Err(Error::Record(manifest::Error::InvalidIdentifier));
    }
    // The repositories are equal here, so both origins are local ones. An
    // offered key must still continue the pinned one.
    let discarded = mode == Mode::UpgradeDiscardingKey
        && installed.repository.is_none()
        && offered.package_key.is_none();
    if let Some(installed_key) = &installed.package_key
        && !discarded
    {
        let offered_key = offered
            .package_key
            .as_ref()
            .ok_or(Error::PackageKey(crate::trust::Error::Unauthorized))?;
        verify_key_continuity(&offered.name, installed_key, offered_key, rotations)
            .map_err(Error::PackageKey)?;
    }
    Ok(newer)
}

async fn pending<S: Storage>(storage: &mut S, layout: &Layout<'_>) -> Result<(), S::Error> {
    // A malformed journal is pending too: it must not be silently overwritten.
    match read_record(storage, layout.journal, decode_transaction).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) | Err(Error::Record(_)) => Err(Error::Pending),
        Err(error) => Err(error),
    }
}

/// The version in the manifest of the installed bundle at `bundle`.
async fn manifest_version<S: Storage>(
    storage: &mut S,
    bundle: &str,
) -> Result<Option<String>, S::Error> {
    let bytes = storage
        .read(&format!("{bundle}/{MANIFEST_PATH}"), MAX_MANIFEST_BYTES)
        .await
        .map_err(failed)?;
    Ok(bytes
        // The installation verified these bytes.
        .and_then(|bytes| IndexedManifest::decode_signed(bytes).ok())
        .map(|manifest| manifest.version().into()))
}

async fn exists<S: Storage>(storage: &mut S, path: Option<&str>) -> Result<bool, S::Error> {
    match path {
        Some(path) => storage.exists(path).await.map_err(failed),
        None => Ok(false),
    }
}

/// Apply `transaction` from whatever step it reached, or undo it. Idempotent.
///
/// An undo is for a change that the storage refused, for example on a full
/// disk. `inspected` becomes true before the first change, so that the caller
/// does not undo because of a read error.
///
/// An undo leaves a whole staged bundle: a recovery that still finds the journal
/// may activate it, so its deletion, which is not atomic, comes after the
/// journal closes. An upgrade whose new bundle is active cannot go back. Its
/// undo deletes the previous origin record to make space for the new one.
async fn run<S: Storage>(
    storage: &mut S,
    layout: &Layout<'_>,
    transaction: &Transaction,
    undo: bool,
    inspected: &mut bool,
) -> Result<Outcome, S::Error> {
    let name = transaction.name.as_str();
    let bundle = layout.bundle(name);
    let staging = transaction.staging.as_deref().map(|s| layout.bundle(s));
    let previous = transaction.previous.as_deref().map(|p| layout.bundle(p));
    let has_staging = exists(storage, staging.as_deref()).await?;
    let mut has_bundle = exists(storage, Some(&bundle)).await?;
    let has_previous = exists(storage, previous.as_deref()).await?;

    if has_bundle
        && !has_staging
        && let Some(origin) = &transaction.origin
    {
        // Only the journal is left to close if the record is already written.
        // A rewrite could fail and undo a complete operation, so a read error
        // stops here. The write below replaces a missing, old or damaged record.
        let record = storage
            .read(&layout.origin(name), MAX_MANIFEST_BYTES)
            .await
            .map_err(failed)?;
        if record.is_some_and(|bytes| {
            encode_origin(origin).is_ok_and(|record| record.as_bytes() == bytes)
        }) {
            return Ok(Outcome::Completed);
        }
        // The staging directory of an upgrade can disappear before the swap.
        // The old bundle then looks like the new one without its record, so
        // its manifest tells them apart.
        if transaction.operation == Operation::Upgrade
            && !has_previous
            && manifest_version(storage, &bundle)
                .await?
                .is_some_and(|version| version != origin.version)
        {
            return Ok(Outcome::RolledBack);
        }
    }
    *inspected = true;

    match transaction.operation {
        Operation::Install => {
            let staging = staging.as_deref().ok_or(Error::InvalidStaging)?;
            if has_staging && has_bundle {
                // Unreachable while transactions are serialized: keep the bundle.
                storage.remove(staging).await.map_err(failed)?;
                return Ok(Outcome::RolledBack);
            }
            // Move the bundle, unless it already is where it belongs.
            if (has_staging || has_bundle) && has_staging != undo {
                let (from, to) = if undo {
                    (bundle.as_str(), staging)
                } else {
                    (staging, bundle.as_str())
                };
                storage.rename(from, to).await.map_err(failed)?;
                has_bundle = !undo;
            }
            if !has_bundle {
                set_origin(storage, layout, name, None).await?;
                return Ok(Outcome::RolledBack);
            }
            set_origin(storage, layout, name, transaction.origin.as_ref()).await?;
            Ok(Outcome::Completed)
        }
        Operation::Upgrade => {
            let staging = staging.as_deref().ok_or(Error::InvalidStaging)?;
            let previous = previous.as_deref().ok_or(Error::InvalidStaging)?;
            if has_staging && !undo {
                if has_bundle {
                    if has_previous {
                        // Unreachable: it is cleared before the journal.
                        storage.remove(previous).await.map_err(failed)?;
                    }
                    storage.rename(&bundle, previous).await.map_err(failed)?;
                }
                storage.rename(staging, &bundle).await.map_err(failed)?;
                has_bundle = true;
            }
            if has_bundle && !(has_staging && undo) {
                storage.remove(previous).await.map_err(failed)?;
                if undo {
                    // The journal holds both origins until it closes.
                    remove_record(storage, &layout.origin(name)).await?;
                }
                set_origin(storage, layout, name, transaction.origin.as_ref()).await?;
                return Ok(Outcome::Completed);
            }
            // An undo, or the verified staging directory is gone before the swap
            // finished. The origin record is still the one of this bundle.
            if has_previous && !has_bundle {
                storage.rename(previous, &bundle).await.map_err(failed)?;
            }
            Ok(Outcome::RolledBack)
        }
        Operation::Remove => {
            let removing = previous.as_deref().ok_or(Error::InvalidStaging)?;
            if has_bundle && undo {
                return Ok(Outcome::RolledBack);
            }
            if has_bundle {
                if has_previous {
                    storage.remove(removing).await.map_err(failed)?;
                }
                storage.rename(&bundle, removing).await.map_err(failed)?;
            }
            set_origin(storage, layout, name, None).await?;
            storage.remove(removing).await.map_err(failed)?;
            Ok(Outcome::Completed)
        }
    }
}

/// Journal `transaction`, apply it and close the journal.
async fn execute<S: Storage>(
    storage: &mut S,
    layout: &Layout<'_>,
    transaction: &Transaction,
) -> Result<Outcome, S::Error> {
    let encoded = encode_transaction(transaction)?;
    if let Some(previous) = &transaction.previous {
        // Left over by an operation that failed before its journal existed.
        storage
            .remove(&layout.bundle(previous))
            .await
            .map_err(failed)?;
    }
    let journaled = write_record(storage, layout.journal, encoded.as_bytes()).await;
    if transaction.operation != Operation::Remove {
        // [`recover`] finishes a removal without a journal.
        journaled?;
    }
    let outcome = run(storage, layout, transaction, false, &mut false).await?;
    remove_record(storage, layout.journal).await?;
    Ok(outcome)
}

fn transaction(operation: Operation, name: &str) -> Transaction {
    Transaction {
        schema: Some(TRANSACTION_SCHEMA_URL.into()),
        format_version: TRANSACTION_FORMAT_VERSION,
        operation,
        name: name.into(),
        staging: None,
        previous: None,
        origin: None,
        previous_origin: None,
    }
}

/// Set the rollback fields on `offered` after an upgrade check succeeded.
///
/// Only an authenticated upgrade to a strictly newer version that keeps the
/// same repository and package key records the replaced version and digest.
/// Fresh installations, downgrades, key rotations, key discards, untrusted
/// local installations and bundles without a previous origin leave them `None`.
fn set_previous(mode: Mode, newer: bool, previous_origin: Option<&Origin>, offered: &mut Origin) {
    if !newer || mode == Mode::UpgradeDiscardingKey {
        return;
    }
    let Some(old) = previous_origin else {
        return;
    };
    // `check_upgrade` accepted the same repository.
    if old.package_key.is_none() || old.package_key != offered.package_key {
        return;
    }
    offered.previous_version = Some(old.version.clone());
    offered.previous_archive_sha256 = Some(old.archive_sha256.clone());
}

/// Make the verified, sealed bundle in `staging` (a name inside the bundles
/// directory) the installed version of `origin.name`. The origin must record
/// the key that verified the staged archive. For an upgrade that changes the
/// key, pass the signed rotation records since the installed generation. The
/// origin version must be the version in the staged manifest: [`recover`]
/// compares them.
///
/// Any `previous_version` and `previous_archive_sha256` passed in `origin` are
/// ignored: `activate` records the replaced version and archive digest on an
/// authenticated same-key upgrade to a strictly newer version, and clears them
/// otherwise.
pub async fn activate<S: Storage>(
    storage: &mut S,
    layout: &Layout<'_>,
    staging: &str,
    mut origin: Origin,
    mode: Mode,
    rotations: &[SignedRotation<'_>],
) -> Result<Activated, S::Error> {
    origin.previous_version = None;
    origin.previous_archive_sha256 = None;
    origin.validate()?;
    if let Some(key) = &origin.package_key {
        parse_package_key(key).map_err(Error::PackageKey)?;
    }
    if !is_temporary_name(staging, STAGING_PREFIX)
        || !storage
            .exists(&layout.bundle(staging))
            .await
            .map_err(failed)?
    {
        return Err(Error::InvalidStaging);
    }
    pending(storage, layout).await?;
    let name = origin.name.clone();
    let installed = storage
        .exists(&layout.bundle(&name))
        .await
        .map_err(failed)?;
    let previous_origin = if installed {
        self::origin(storage, layout, &name).await?
    } else {
        None
    };
    let mut journal = match (mode, installed) {
        (Mode::Install, false) => transaction(Operation::Install, &name),
        (Mode::Install, true) => {
            return Err(Error::AlreadyInstalled {
                version: previous_origin.map(|origin| origin.version),
            });
        }
        (_, false) => return Err(Error::NotInstalled),
        (_, true) => {
            let version;
            let current = match &previous_origin {
                Some(previous) => Installed::Recorded(previous),
                None => {
                    version = manifest_version(storage, &layout.bundle(&name))
                        .await?
                        .ok_or(Error::InstalledManifest)?;
                    Installed::Unrecorded(&version)
                }
            };
            let newer = check_upgrade_order(current, &origin, rotations, mode)?;
            set_previous(mode, newer, previous_origin.as_ref(), &mut origin);
            let mut journal = transaction(Operation::Upgrade, &name);
            journal.previous = Some(format!("{PREVIOUS_PREFIX}{name}"));
            journal.previous_origin = previous_origin;
            journal
        }
    };
    journal.staging = Some(staging.into());
    journal.origin = Some(origin);
    match execute(storage, layout, &journal).await? {
        Outcome::RolledBack => Err(Error::InvalidStaging),
        Outcome::Completed if mode == Mode::Install => Ok(Activated::Installed),
        Outcome::Completed => Ok(Activated::Upgraded {
            previous: journal.previous_origin.map(Box::new),
        }),
    }
}

/// Remove an installed bundle and its origin record; returns that origin.
pub async fn remove<S: Storage>(
    storage: &mut S,
    layout: &Layout<'_>,
    name: &str,
) -> Result<Option<Origin>, S::Error> {
    let mut journal = transaction(Operation::Remove, name);
    journal.previous = Some(format!("{REMOVING_PREFIX}{name}"));
    journal.validate()?;
    pending(storage, layout).await?;
    if !storage.exists(&layout.bundle(name)).await.map_err(failed)? {
        return Err(Error::NotInstalled);
    }
    journal.previous_origin = origin(storage, layout, name).await?;
    execute(storage, layout, &journal).await?;
    Ok(journal.previous_origin)
}

/// Finish or undo an interrupted transaction, then delete every temporary
/// entry (staging, previous, removing and download) of the bundles directory.
/// A transaction is undone if the storage refuses a change that it needs.
///
/// Run it before creating a staging directory, never during an operation.
pub async fn recover<S: Storage>(
    storage: &mut S,
    layout: &Layout<'_>,
) -> Result<Recovery, S::Error> {
    let mut recovery = Recovery::default();
    if let Some(transaction) = read_record(storage, layout.journal, decode_transaction).await? {
        // One call of `run` in a loop needs less code than two calls.
        let mut inspected = false;
        let mut cause = None;
        let outcome = loop {
            let undo = cause.is_some();
            match run(storage, layout, &transaction, undo, &mut inspected).await {
                Ok(outcome) => break outcome,
                Err(error) if inspected && !undo => cause = Some(error),
                Err(error) => return Err(cause.unwrap_or(error)),
            }
        };
        remove_record(storage, layout.journal).await?;
        recovery.transaction = Some((transaction, outcome));
    } else {
        // An incomplete journal sibling is a write that never took effect.
        remove_record(storage, layout.journal).await?;
    }
    let mut entries = storage.list(layout.bundles).await.map_err(failed)?;
    entries.sort();
    for entry in entries {
        if is_temporary_entry(&entry) {
            if let Some(name) = entry.strip_prefix(REMOVING_PREFIX)
                && !exists(storage, Some(&layout.bundle(name))).await?
            {
                // A removal without a journal stopped before its last step.
                remove_record(storage, &layout.origin(name)).await?;
            }
            storage
                .remove(&layout.bundle(&entry))
                .await
                .map_err(failed)?;
            recovery.removed.push(entry);
        }
    }
    Ok(recovery)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xila_package_manifest::PackageKey;

    fn origin(name: &str, version: &str) -> Origin {
        Origin {
            schema: None,
            format_version: manifest::ORIGIN_FORMAT_VERSION,
            repository: Some("xila".into()),
            name: name.into(),
            version: version.into(),
            archive_sha256: "a".repeat(64),
            package_key: Some(
                PackageKey::new(
                    1,
                    &xila_package_manifest::SuitePublicKey::from_ed25519(&[42; 32]),
                )
                .unwrap(),
            ),
            previous_version: None,
            previous_archive_sha256: None,
        }
    }

    #[test]
    fn upgrades_require_the_same_identifier_and_report_key_failures() {
        let installed = origin("dev.xila.clock", "0.1.0");
        let offered = origin("dev.xila.other", "0.2.0");
        assert_eq!(
            check_upgrade::<core::convert::Infallible>(
                Installed::Recorded(&installed),
                &offered,
                &[],
                Mode::Upgrade
            ),
            Err(Error::Record(manifest::Error::InvalidIdentifier))
        );
        assert_eq!(
            format!(
                "{}",
                Error::<core::convert::Infallible>::PackageKey(crate::trust::Error::Unauthorized)
            ),
            "package key continuity failed: package key is invalid or is not authorized by the installed key"
        );
    }
}
