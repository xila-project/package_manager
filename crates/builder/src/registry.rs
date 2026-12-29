//! Generate and check registry entries for released, signed archives.
//!
//! Entries are derived from the archive itself so the registry never restates
//! (and can never contradict) the developer-signed manifest by hand.

use crate::key::read_public_key;
use miniserde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use xila_package_manager::trust::{self, PolicyFloor, TrustedRoot};
use xila_package_manifest::SuitePolicy;
use xila_package_manifest::{
    Archive, ENTRY_DOMAIN, INDEX_DOMAIN, INDEX_FORMAT_VERSION, INDEX_PATH, INDEX_SCHEMA_URL, Index,
    IndexFile, MAX_MANIFEST_BYTES, MAX_ROTATION_BYTES, MAX_WITHDRAWAL_REASON_BYTES, NamedKey,
    PackageKey, ROOT_DOMAIN, ROOT_PATH, ROOT_SCHEMA_URL, ROOTS_DIRECTORY, ROTATION_DOMAIN,
    ROTATION_FORMAT_VERSION, ROTATION_SCHEMA_URL, RegistryEntry, Repository, Root, Rotation,
    SIGNATURE_SUFFIX, TRUST_FORMAT_VERSION, decode_namespace, decode_registry_entry, decode_root,
    decode_rotation, encode_index, encode_public_key, encode_registry_entry, encode_repository,
    encode_root, encode_rotation, root_version_path, valid_withdrawal_reason,
};
use xila_package_manifest::{
    PRESENTATION_DOMAIN, Presentation, decode_index, decode_presentation, encode_presentation,
    presentation::{MAX_PRESENTATION_BYTES, presentation_path},
    trust::valid_listed_path,
    valid_identifier,
};
use xila_package_verification::{MAX_SIGNATURE_BYTES, Suite, SuitePublicKey};

use crate::{Result, invalid, manifest_error, package_verification_error, require_exact};

mod download;
pub use download::download;

/// Checkout directory of the withdrawals. `withdrawals/<path>` withdraws the
/// version of the entry `packages/<path>`.
const WITHDRAWALS_DIRECTORY: &str = "withdrawals";
/// A withdrawal is an object with one short text.
const MAX_WITHDRAWAL_BYTES: usize = 256;

/// One file of `withdrawals/`. `registry sign` copies the reason to the signed
/// index (decision record 0035). The file itself is not published.
#[derive(Serialize, Deserialize)]
struct Withdrawal {
    reason: String,
}

pub(crate) fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(invalid(&format!(
            "{}: file exceeds its size limit",
            path.display()
        )));
    }
    Ok(bytes)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}

/// Write the registry entry for `archive`, at `url`, and pin its signing key.
pub fn entry(
    archive: &Path,
    public_key: &Path,
    generation: u32,
    url: &str,
    output: &Path,
) -> Result<()> {
    let bytes = fs::read(archive)?;
    let key = read_public_key(public_key)?;
    let manifest =
        xila_package_reader::verify_signed(&bytes, &key).map_err(package_verification_error)?;
    let location = Archive {
        url: url.into(),
        sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
    };
    let pin = PackageKey::new(generation, &key)
        .map_err(|error| manifest_error("invalid package key", error))?;
    let entry = RegistryEntry::from_manifest(&manifest, pin, location)
        .map_err(|error| manifest_error("invalid registry entry", error))?;
    let text = encode_registry_entry(&entry).map_err(|_| invalid("invalid registry entry"))?;
    write_new_file(output, text.as_bytes())
}

fn verify_archive(entry: &RegistryEntry, bytes: &[u8]) -> Result<()> {
    let key = trust::package_key(entry).map_err(|error| invalid(&error.to_string()))?;
    if bytes.len() as u64 != entry.archive.size || sha256_hex(bytes) != entry.archive.sha256 {
        return Err(invalid("archive size or SHA-256 differs from the registry entry").into());
    }
    let manifest =
        xila_package_reader::verify_signed(bytes, &key).map_err(package_verification_error)?;
    entry
        .check_manifest(&manifest)
        .map_err(|_| invalid("registry entry differs from the signed package manifest"))?;
    Ok(())
}

fn read_entry(path: &Path) -> Result<RegistryEntry> {
    let bytes = read_bounded(path, MAX_MANIFEST_BYTES)?;
    let entry = decode_registry_entry(&bytes).map_err(|error| {
        failure(
            path,
            &manifest_error("invalid registry entry", error).to_string(),
        )
    })?;
    require_exact(path.display(), encode_registry_entry(&entry), &bytes)?;
    Ok(entry)
}

/// Check that `entry` describes exactly `archive`, signed by the pinned key.
pub fn verify(entry: &Path, archive: &Path) -> Result<()> {
    verify_archive(&read_entry(entry)?, &fs::read(archive)?)
}

/// Check the shape of the ownership claim for a first publication. Registry
/// submission must verify control of the domain or account independently.
pub fn check_owner(entry: &Path, claim: &Path) -> Result<()> {
    let entry = read_entry(entry)?;
    let claim = decode_namespace(&read_bounded(claim, MAX_MANIFEST_BYTES)?)
        .map_err(|error| manifest_error("invalid namespace ownership claim", error))?;
    if entry.package_key.generation != 1 || !claim.matches_identifier(&entry.name) {
        return Err(invalid(
            "first publication needs generation 1 and a claim for its exact namespace",
        )
        .into());
    }
    Ok(())
}

pub(crate) fn sorted_entries(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

fn collect_json(directory: &Path, output: &mut Vec<PathBuf>, signed: bool) -> Result<()> {
    for path in sorted_entries(directory)? {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            collect_json(&path, output, signed)?;
        } else if metadata.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension == "json")
        {
            output.push(path);
        } else if signed
            && metadata.is_file()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".json.sig"))
        {
            match fs::symlink_metadata(path.with_extension("")) {
                Ok(record) if record.is_file() => {}
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into());
                }
                _ => return Err(failure(&path, "signature has no signed document")),
            }
        } else if !(metadata.is_file() && path.file_name().is_some_and(|name| name == ".gitkeep")) {
            return Err(invalid(&format!("unexpected registry file: {}", path.display())).into());
        }
    }
    Ok(())
}

pub(crate) fn failure(path: &Path, message: &str) -> Box<dyn std::error::Error> {
    invalid(&format!("{}: {message}", path.display())).into()
}

pub(crate) struct RotationFile {
    pub(crate) record: Rotation,
    bytes: Vec<u8>,
    signature: Vec<u8>,
}

impl RotationFile {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let bytes = read_bounded(path, MAX_ROTATION_BYTES)?;
        Self::from_bytes(path, bytes)
    }

    fn from_bytes(path: &Path, bytes: Vec<u8>) -> Result<Self> {
        let signature_file = signature_path(path);
        let signature = match read_bounded(&signature_file, MAX_SIGNATURE_BYTES) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(failure(&signature_file, "rotation signature is missing"));
            }
            result => result?,
        };
        if Suite::from_signature(&signature).is_err() {
            return Err(failure(
                &signature_file,
                "invalid rotation signature encoding",
            ));
        }
        let record = decode_rotation(&bytes).map_err(|error| {
            failure(path, &manifest_error("invalid rotation", error).to_string())
        })?;
        if encode_rotation(&record).as_deref() != Ok(core::str::from_utf8(&bytes)?) {
            return Err(failure(
                path,
                "rotation is not canonical; regenerate it with the `rotate` command",
            ));
        }
        Ok(Self {
            record,
            bytes,
            signature,
        })
    }

    pub(crate) fn signed(&self) -> trust::SignedRotation<'_> {
        trust::SignedRotation {
            bytes: &self.bytes,
            signature: &self.signature,
        }
    }
}

#[derive(Default)]
struct PackageHistory {
    entries: Vec<RegistryEntry>,
    rotations: BTreeMap<u32, RotationFile>,
}

#[derive(Default)]
struct RegistryHistory {
    packages: BTreeMap<String, PackageHistory>,
}

impl RegistryHistory {
    fn add_entry(&mut self, relative: &str, entry: RegistryEntry) -> Result<()> {
        if relative != trust::entry_path(&entry.name, &entry.version) {
            return Err(invalid(&format!("{relative}: entry is not at its own path")).into());
        }
        self.packages
            .entry(entry.name.clone())
            .or_default()
            .entries
            .push(entry);
        Ok(())
    }

    fn add_rotation(&mut self, relative: &str, rotation: RotationFile) -> Result<()> {
        let record = &rotation.record;
        if relative != trust::rotation_path(&record.name, record.generation) {
            return Err(invalid(&format!("{relative}: rotation is not at its own path")).into());
        }
        self.packages
            .entry(record.name.clone())
            .or_default()
            .rotations
            .insert(record.generation, rotation);
        Ok(())
    }

    fn verify(&self, trusted: Option<&TrustedRoot>) -> Result<()> {
        let mut key_owners = BTreeMap::new();
        for (name, history) in &self.packages {
            let fail = |message: &str| invalid(&format!("{name}: {message}"));
            let first = history
                .entries
                .iter()
                .find(|entry| entry.package_key.generation == 1)
                .ok_or_else(|| fail("package history must include a generation 1 entry"))?;
            trust::package_key(first).map_err(|error| fail(&error.to_string()))?;
            let mut keys = vec![first.package_key.clone()];
            for rotation in history.rotations.values() {
                let next = trust::verify_rotation(
                    name,
                    keys.last().expect("initial key"),
                    rotation.signed(),
                )
                .map_err(|error| {
                    fail(&format!(
                        "rotation to generation {}: {error}",
                        rotation.record.generation
                    ))
                })?;
                keys.push(next);
            }
            for key in &keys {
                let public_key = key
                    .public_key_bytes()
                    .map_err(|error| manifest_error("invalid package key", error))?;
                if let Some(trusted) = trusted {
                    trusted
                        .check_package_role(&public_key)
                        .map_err(|error| fail(&error.to_string()))?;
                }
                if let Some(owner) = key_owners.insert(public_key, name) {
                    return Err(fail(&format!("package key already used by {owner}")).into());
                }
            }
            for entry in &history.entries {
                let public_key = entry
                    .package_key
                    .public_key_bytes()
                    .map_err(|error| manifest_error("invalid package key", error))?;
                if keys
                    .get(entry.package_key.generation as usize - 1)
                    .is_none_or(|key| key.public_key_bytes() != Ok(public_key))
                {
                    return Err(fail(&format!(
                        "version {} does not use the pinned package key",
                        entry.version
                    ))
                    .into());
                }
            }
        }
        Ok(())
    }
}

fn relative_path<'a>(root: &Path, path: &'a Path) -> Result<&'a str> {
    path.strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| failure(path, "invalid registry path"))
}

/// Whether the documents of a checkout directory have detached signatures.
fn is_signed(directory: &str) -> bool {
    directory == "rotations" || directory == ROOTS_DIRECTORY
}

pub(crate) fn registry_files(root: &Path, directory: &str) -> Result<Vec<PathBuf>> {
    let signed = is_signed(directory);
    let directory = root.join(directory);
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(failure(&directory, "expected a directory")),
        Err(error) => return Err(error.into()),
    }
    let mut files = Vec::new();
    collect_json(&directory, &mut files, signed)?;
    Ok(files)
}

/// One version of `root.json` and its detached signature.
#[derive(PartialEq)]
struct RootFile {
    version: u64,
    bytes: Vec<u8>,
    signature: Vec<u8>,
}

impl RootFile {
    /// Read a root of this publisher, which must have its exact text.
    fn read(path: &Path) -> Result<Self> {
        let bytes = read_bounded(path, MAX_MANIFEST_BYTES)
            .map_err(|error| failure(path, &error.to_string()))?;
        let signature_file = signature_path(path);
        let signature = read_bounded(&signature_file, MAX_SIGNATURE_BYTES)
            .map_err(|error| failure(&signature_file, &error.to_string()))?;
        let root = Self::new(path, bytes, signature)?;
        let encoded = decode_root(&root.bytes).and_then(|root| encode_root(&root));
        require_exact(path.display(), encoded, &root.bytes)?;
        Ok(root)
    }

    fn new(path: &Path, bytes: Vec<u8>, signature: Vec<u8>) -> Result<Self> {
        let root = decode_root(&bytes)
            .map_err(|error| failure(path, &manifest_error("invalid root", error).to_string()))?;
        Ok(Self {
            version: root.version,
            bytes,
            signature,
        })
    }

    fn write(&self, path: &Path) -> Result<()> {
        write_new_file(path, &self.bytes)?;
        write_new_file(&signature_path(path), &self.signature)
    }
}

/// Read each file of `roots/`, in version order.
fn read_root_versions(directory: &Path) -> Result<Vec<RootFile>> {
    let mut versions = Vec::new();
    for path in registry_files(directory, ROOTS_DIRECTORY)? {
        let root = RootFile::read(&path)?;
        if relative_path(directory, &path)? != root_version_path(root.version) {
            return Err(failure(&path, "root version is not at its own path"));
        }
        versions.push(root);
    }
    versions.sort_by_key(|root| root.version);
    Ok(versions)
}

/// Read the retired root versions of a checkout and then its `root.json`.
/// Without a `root.json`, the result is empty.
fn read_checkout_roots(registry: &Path) -> Result<Vec<RootFile>> {
    let mut versions = read_root_versions(registry)?;
    let current = registry.join(ROOT_PATH);
    if current.try_exists()? {
        versions.push(RootFile::read(&current)?);
    } else if !versions.is_empty() {
        return Err(failure(&current, "roots/ needs the current root"));
    }
    check_root_chain(&versions)?;
    Ok(versions)
}

/// Check that a device can go from each root version to the next one: no
/// version is missing, and a root key of the version before signed each one.
fn check_root_chain(versions: &[RootFile]) -> Result<()> {
    let mut trusted: Option<TrustedRoot> = None;
    for root in versions {
        let next = match &trusted {
            None => TrustedRoot::first_use(&root.bytes, &root.signature).map(|(root, _)| root),
            Some(previous) if previous.version().checked_add(1) != Some(root.version) => {
                return Err(invalid(&format!(
                    "root version {} must follow version {}",
                    root.version,
                    previous.version()
                ))
                .into());
            }
            Some(previous) => previous.update(&root.bytes, &root.signature),
        };
        trusted = Some(
            next.map_err(|error| invalid(&format!("root version {}: {error}", root.version)))?,
        );
    }
    Ok(())
}

/// A canonical presentation document at its own registry path
/// (decision record 0027).
struct PresentationFile {
    relative: String,
    bytes: Vec<u8>,
    presentation: Presentation,
}

fn read_presentations(root: &Path) -> Result<Vec<PresentationFile>> {
    let mut documents = Vec::new();
    for path in registry_files(root, "presentation")? {
        let bytes = read_bounded(&path, MAX_PRESENTATION_BYTES)?;
        let presentation = decode_presentation(&bytes).map_err(|error| {
            failure(
                &path,
                &manifest_error("invalid presentation document", error).to_string(),
            )
        })?;
        require_exact(path.display(), encode_presentation(&presentation), &bytes)?;
        let relative = relative_path(root, &path)?;
        if relative != presentation_path(&presentation.name, &presentation.version) {
            return Err(failure(
                &path,
                "presentation document is not at its own path",
            ));
        }
        documents.push(PresentationFile {
            relative: relative.into(),
            bytes,
            presentation,
        });
    }
    Ok(documents)
}

/// Read the reason of each withdrawn version, by the path of its entry.
fn read_withdrawals(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut withdrawals = BTreeMap::new();
    for path in registry_files(root, WITHDRAWALS_DIRECTORY)? {
        let reason = read_withdrawal(&path)?;
        let entry = relative_path(&root.join(WITHDRAWALS_DIRECTORY), &path)?;
        let entry = format!("packages/{entry}");
        if !root.join(&entry).try_exists()? {
            return Err(failure(&path, "withdrawal has no registry entry"));
        }
        withdrawals.insert(entry, reason);
    }
    Ok(withdrawals)
}

fn read_withdrawal(path: &Path) -> Result<String> {
    let bytes = read_bounded(path, MAX_WITHDRAWAL_BYTES)?;
    let withdrawal = core::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| miniserde::json::from_str::<Withdrawal>(text).ok())
        .filter(|withdrawal| miniserde::json::to_string(withdrawal).as_bytes() == bytes)
        .ok_or_else(|| failure(path, "invalid; delete it, then use `registry withdraw`"))?;
    check_reason(&withdrawal.reason).map_err(|error| failure(path, &error.to_string()))?;
    Ok(withdrawal.reason)
}

fn check_reason(reason: &str) -> Result<()> {
    if valid_withdrawal_reason(reason) {
        return Ok(());
    }
    Err(invalid(&format!(
        "the reason must have 1 to {MAX_WITHDRAWAL_REASON_BYTES} printable ASCII characters, without \" and \\, and without a space at its start or end"
    ))
    .into())
}

/// Path of the withdrawal of an existing entry of a registry checkout.
fn withdrawal_path(registry: &Path, name: &str, version: &str) -> Result<PathBuf> {
    let entry_path = trust::entry_path(name, version);
    if !valid_identifier(name) || !valid_listed_path(&entry_path) {
        return Err(invalid("invalid package identifier or version").into());
    }
    let entry = read_entry(&registry.join(&entry_path))
        .map_err(|error| invalid(&format!("{name} {version}: {error}")))?;
    if entry.name != name || entry.version != version {
        return Err(invalid(&format!("{entry_path}: entry is not at its own path")).into());
    }
    Ok(registry.join(entry_path.replacen("packages", WITHDRAWALS_DIRECTORY, 1)))
}

/// Withdraw `version` of `name` in a registry checkout for a reason, or take the
/// withdrawal back without one. The next `registry sign` publishes the change. No
/// key is necessary here. With `dry_run`, only check and print.
pub fn withdraw(
    registry: &Path,
    name: &str,
    version: &str,
    reason: Option<&str>,
    dry_run: bool,
) -> Result<()> {
    let path = withdrawal_path(registry, name, version)?;
    let present = path.try_exists()?;
    let mode = if dry_run { "dry run" } else { "done" };
    if let Some(reason) = reason {
        check_reason(reason)?;
        if present {
            return Err(invalid(&format!("{name} {version} is already withdrawn")).into());
        }
        if !dry_run {
            fs::create_dir_all(path.parent().expect("a withdrawal has a parent"))?;
            let reason = reason.into();
            let text = miniserde::json::to_string(&Withdrawal { reason });
            write_new_file(&path, text.as_bytes())?;
        }
        println!("Withdraw {name} {version} ({mode}): {reason}");
    } else {
        if !present {
            return Err(invalid(&format!("{name} {version} is not withdrawn")).into());
        }
        let reason = read_withdrawal(&path)?;
        if !dry_run {
            fs::remove_file(&path)?;
        }
        println!("Reinstate {name} {version} ({mode}), withdrawn for: {reason}");
    }
    println!("Devices see the change only after `registry sign` and a publication");
    Ok(())
}

fn reject_legacy_layout(root: &Path) -> Result<()> {
    for name in ["keys", "namespaces"] {
        let path = root.join(name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(failure(&path, "obsolete registry directory")),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Check the canonical entries and the package key history in a registry
/// checkout. With `archives`, verify the archives named by the entry URLs.
pub fn check(root: &Path, archives: Option<&Path>, previous: Option<&Path>) -> Result<()> {
    if !fs::metadata(root)?.is_dir() {
        return Err(failure(root, "expected a registry directory"));
    }
    reject_legacy_layout(root)?;
    let mut history = RegistryHistory::default();
    let entries = registry_files(root, "packages")?;
    let rotations = registry_files(root, "rotations")?;
    for path in &entries {
        let bytes = read_bounded(path, MAX_MANIFEST_BYTES)?;
        let entry = decode_registry_entry(&bytes).map_err(|error| {
            failure(
                path,
                &manifest_error("invalid registry entry", error).to_string(),
            )
        })?;
        if encode_registry_entry(&entry).as_deref() != Ok(core::str::from_utf8(&bytes)?) {
            return Err(failure(
                path,
                "entry is not canonical; regenerate it with `xila-package registry entry`",
            ));
        }
        if let Some(archives) = archives {
            let name = entry
                .archive
                .url
                .rsplit('/')
                .next()
                .filter(|name| !name.is_empty() && *name != "." && *name != "..")
                .ok_or_else(|| failure(path, "archive URL has no file name"))?;
            verify_archive(&entry, &fs::read(archives.join(name))?)
                .map_err(|error| failure(path, &error.to_string()))?;
        }
        history.add_entry(relative_path(root, path)?, entry)?;
    }
    for path in &rotations {
        history.add_rotation(relative_path(root, path)?, RotationFile::read(path)?)?;
    }
    history.verify(None)?;
    read_checkout_roots(root)?;
    let presentations = read_presentations(root)?;
    for document in &presentations {
        let presentation = &document.presentation;
        if !history
            .packages
            .get(&presentation.name)
            .is_some_and(|package| {
                package
                    .entries
                    .iter()
                    .any(|entry| entry.version == presentation.version)
            })
        {
            return Err(failure(
                &root.join(&document.relative),
                "presentation document has no registry entry",
            ));
        }
    }
    let withdrawals = read_withdrawals(root)?;
    if let Some(previous) = previous {
        check_publication(root, previous, &history)?;
    }
    println!(
        "Checked {} package entries, {} key rotations, {} presentation documents and {} withdrawn versions",
        entries.len(),
        rotations.len(),
        presentations.len(),
        withdrawals.len()
    );
    Ok(())
}

/// Compare with an approved checkout. A new version must use the current key,
/// and existing entries, rotations and root versions must remain byte-for-byte
/// identical. A new root needs the approved one in `roots/`. A withdrawal can
/// be added and taken back, so it is not compared.
fn check_publication(root: &Path, previous: &Path, history: &RegistryHistory) -> Result<()> {
    if !fs::metadata(previous)?.is_dir() {
        return Err(failure(
            previous,
            "expected the approved registry directory",
        ));
    }
    reject_legacy_layout(previous)?;
    for (directory, limit) in [
        ("packages", MAX_MANIFEST_BYTES),
        ("rotations", MAX_ROTATION_BYTES),
        ("presentation", MAX_PRESENTATION_BYTES),
        (ROOTS_DIRECTORY, MAX_MANIFEST_BYTES),
    ] {
        for old in registry_files(previous, directory)? {
            let relative = relative_path(previous, &old)?;
            let new = root.join(relative);
            let changed = |limit, old: &Path, new: &Path| -> Result<bool> {
                Ok(read_bounded(old, limit)? != read_bounded(new, limit)?)
            };
            if changed(limit, &old, &new)?
                || (is_signed(directory)
                    && changed(
                        MAX_SIGNATURE_BYTES,
                        &signature_path(&old),
                        &signature_path(&new),
                    )?)
            {
                return Err(failure(&new, "published registry file changed"));
            }
        }
    }
    let approved = previous.join(ROOT_PATH);
    if approved.try_exists()? {
        let approved = RootFile::read(&approved)?;
        if !read_checkout_roots(root)?.contains(&approved) {
            return Err(invalid(&format!(
                "published root version {0} changed or is missing; keep it as {1}",
                approved.version,
                root_version_path(approved.version)
            ))
            .into());
        }
    }
    for (name, package) in &history.packages {
        let latest_generation = package
            .rotations
            .last_key_value()
            .map_or(1, |(generation, _)| *generation);
        for entry in &package.entries {
            let relative = trust::entry_path(name, &entry.version);
            if entry.package_key.generation != latest_generation
                && !previous.join(&relative).try_exists()?
            {
                return Err(failure(
                    &root.join(relative),
                    "new version must use the current package key",
                ));
            }
        }
    }
    Ok(())
}

/// Write a rotation signed by the previous key and its detached signature.
pub fn rotate(
    name: &str,
    generation: u32,
    previous_seed: &Path,
    new_public_key: &Path,
    output: &Path,
) -> Result<()> {
    let (text, signature) = signed_rotation(
        ROTATION_DOMAIN,
        name,
        generation,
        &crate::key::read_signing_key(previous_seed)?,
        new_public_key,
    )?;
    write_signed(output, text.as_bytes(), &signature)
}

/// A rotation record of the kind that `domain` names, and its signature by the
/// previous key.
pub(crate) fn signed_rotation(
    domain: &[u8],
    name: &str,
    generation: u32,
    previous: &crate::key::SigningKey,
    new_public_key: &Path,
) -> Result<(String, Vec<u8>)> {
    let raw_key = read_public_key(new_public_key)?;
    let rotation = Rotation {
        schema: Some(ROTATION_SCHEMA_URL.into()),
        format_version: ROTATION_FORMAT_VERSION,
        name: name.into(),
        generation,
        previous_key: encode_public_key(&previous.public_key()),
        new_key: encode_public_key(&raw_key),
    };
    let text =
        encode_rotation(&rotation).map_err(|error| manifest_error("invalid rotation", error))?;
    let signature = previous.sign_document(domain, text.as_bytes())?;
    Ok((text, signature))
}

/// Write a document and its detached signature. Refuse existing files.
pub(crate) fn write_signed(output: &Path, bytes: &[u8], signature: &[u8]) -> Result<()> {
    write_new_file(output, bytes)?;
    if let Err(error) = write_new_file(&signature_path(output), signature) {
        fs::remove_file(output)?;
        return Err(error);
    }
    Ok(())
}

/// Check the chain of rotations between two entries of the same package.
/// The previous entry must be the trusted pin.
pub fn check_rotation(root: &Path, previous: &Path, offered: &Path) -> Result<()> {
    let previous = read_entry(previous)?;
    let offered = read_entry(offered)?;
    if previous.name != offered.name {
        return Err(invalid("entries refer to different package identifiers").into());
    }
    let (installed, newest) = (&previous.package_key, &offered.package_key);
    let records = trust::rotation_generations(installed.generation, newest.generation)
        .map_err(|error| invalid(&error.to_string()))?
        .map(|generation| {
            let path = trust::rotation_path(&previous.name, generation);
            RotationFile::read(&root.join(path))
        })
        .collect::<Result<Vec<_>>>()?;
    let rotations: Vec<_> = records.iter().map(RotationFile::signed).collect();
    trust::verify_key_continuity(&previous.name, installed, newest, &rotations)
        .map_err(|error| invalid(&error.to_string()))?;
    Ok(())
}

pub(crate) fn signature_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(SIGNATURE_SUFFIX);
    PathBuf::from(name)
}

pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    if let Err(error) = file.write_all(bytes) {
        drop(file);
        fs::remove_file(path)?;
        return Err(error.into());
    }
    Ok(())
}

pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("system clock is before 1970"))?
        .as_secs())
}

/// Write `output` (`root.json`) and its signature: version `version`, signed by
/// `root_key`. With `next_root_key`, list this public key too, so that it can
/// sign the version after this one. Delegate registry signing to the supplied repository
/// key and optionally authorize firmware keys. Run offline. Refuse existing files.
pub fn root(
    root_key: (&Path, &str),
    next_root_key: Option<(&Path, &str)>,
    repository: (&Path, &str),
    firmware_keys: Option<&Path>,
    version: u64,
    output: &Path,
    package_policy: SuitePolicy,
) -> Result<()> {
    let (root_seed, root_id) = root_key;
    let root_key = crate::key::read_signing_key(root_seed)?;
    let (repository_public_key, repository_id) = repository;
    let repository_key = read_public_key(repository_public_key)?;
    let mut delegated = Vec::new();
    if let Some(directory) = firmware_keys {
        let files = sorted_entries(directory)?;
        if files.is_empty() || files.len() > xila_package_manifest::trust::MAX_ROLE_KEYS {
            return Err(invalid("expected one to four firmware public keys").into());
        }
        for file in files {
            let id = file
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".pub"))
                .ok_or_else(|| invalid("expected <identifier>.pub for each firmware key"))?;
            if !fs::symlink_metadata(&file)?.is_file() {
                return Err(invalid("expected a regular firmware public key file").into());
            }
            // The firmware manifest uses only Ed25519 keys, and the
            // root schema allows only them in `firmware_keys`.
            let public_key = read_public_key(&file)?;
            if public_key.suite() != Suite::Ed25519 {
                return Err(invalid("expected an Ed25519 firmware public key").into());
            }
            delegated.push(NamedKey {
                id: id.into(),
                public_key: encode_public_key(&public_key),
            });
        }
    }
    let policy = |key: &SuitePublicKey| match key.suite() {
        Suite::Ed25519 => Ok(SuitePolicy::Ed25519),
        Suite::Ed25519SlhDsaSha2_128s => Ok(SuitePolicy::HybridRequired),
        _ => Err(invalid("unsupported suite for a registry role")),
    };
    let mut root_policy = policy(&root_key.public_key())?;
    let mut root_keys = vec![NamedKey {
        id: root_id.into(),
        public_key: encode_public_key(&root_key.public_key()),
    }];
    if let Some((public_key, id)) = next_root_key {
        let public_key = read_public_key(public_key)?;
        if policy(&public_key)? != root_policy {
            root_policy = SuitePolicy::Ed25519OrHybrid;
        }
        root_keys.push(NamedKey {
            id: id.into(),
            public_key: encode_public_key(&public_key),
        });
    }
    let root = Root {
        schema: Some(ROOT_SCHEMA_URL.into()),
        format_version: TRUST_FORMAT_VERSION,
        version,
        root_keys,
        root_policy,
        repository_keys: vec![NamedKey {
            id: repository_id.into(),
            public_key: encode_public_key(&repository_key),
        }],
        repository_policy: policy(&repository_key)?,
        package_policy,
        firmware_keys: delegated,
    };
    let text = encode_root(&root)
        .map_err(|_| invalid("invalid root version, key identifier, suite or role separation"))?;
    let signature = root_key.sign_document(ROOT_DOMAIN, text.as_bytes())?;
    let signature_file = signature_path(output);
    if signature_file.exists() {
        return Err(invalid("root signature output already exists").into());
    }
    write_new_file(output, text.as_bytes())?;
    if let Err(error) = write_new_file(&signature_file, &signature) {
        fs::remove_file(output)?;
        return Err(error);
    }
    Ok(())
}

/// Sign a checked registry into the new directory `output`: copy `root.json`
/// (already root-signed), publish each root version in `roots/`, sign every entry, copy the signed rotations and
/// write a signed `index.json` valid for `expires_in_days` with the reason of
/// each withdrawn version. `version` defaults to the
/// current Unix time, so successive publications increase.
pub fn sign(
    registry: &Path,
    root_public_key: &Path,
    repository_seed: &Path,
    output: &Path,
    version: Option<u64>,
    expires_in_days: u64,
) -> Result<()> {
    check(registry, None, None)?;
    write_signed_site(
        registry,
        root_public_key,
        repository_seed,
        output,
        version,
        expires_in_days,
    )
}

/// Publish an already checked registry and verify the resulting files.
fn write_signed_site(
    registry: &Path,
    root_public_key: &Path,
    repository_seed: &Path,
    output: &Path,
    version: Option<u64>,
    expires_in_days: u64,
) -> Result<()> {
    let pinned = [read_public_key(root_public_key)?];
    let root_bytes = read_bounded(&registry.join(ROOT_PATH), MAX_MANIFEST_BYTES)?;
    let root_signature = read_bounded(
        &signature_path(&registry.join(ROOT_PATH)),
        trust::signature_limit(pinned),
    )?;
    let trusted = TrustedRoot::bootstrap(
        &root_bytes,
        &root_signature,
        &pinned,
        0,
        PolicyFloor::default(),
    )
    .map_err(|error| invalid(&format!("{ROOT_PATH}: {error}")))?;
    let key = crate::key::read_signing_key(repository_seed)?;
    let public = key.public_key();
    if !trusted
        .root()
        .repository_keys
        .iter()
        .any(|listed| listed.public_key_bytes() == Ok(public))
    {
        return Err(invalid("the signing key is not a repository key of root.json").into());
    }

    let version = match version {
        Some(version) => version,
        None => now()?,
    };
    let expires = expires_in_days
        .checked_mul(86_400)
        .and_then(|seconds| version.checked_add(seconds))
        .filter(|_| expires_in_days > 0)
        .ok_or_else(|| invalid("expiry must be at least one day"))?;

    fs::create_dir(output)?;
    write_new_file(&output.join(ROOT_PATH), &root_bytes)?;
    write_new_file(&signature_path(&output.join(ROOT_PATH)), &root_signature)?;
    // A device with older root keys reads every version, the current one too.
    fs::create_dir(output.join(ROOTS_DIRECTORY))?;
    for root in read_checkout_roots(registry)? {
        root.write(&output.join(root_version_path(root.version)))?;
    }

    let withdrawals = read_withdrawals(registry)?;
    let mut files = Vec::new();
    let mut catalog_entries = Vec::new();
    for (directory, is_rotation) in [("packages", false), ("rotations", true)] {
        for path in registry_files(registry, directory)? {
            let relative = relative_path(registry, &path)?;
            let (bytes, signature) = if is_rotation {
                let rotation = RotationFile::read(&path)?;
                (rotation.bytes, rotation.signature)
            } else {
                let bytes = read_bounded(&path, MAX_MANIFEST_BYTES)?;
                let entry = decode_registry_entry(&bytes).map_err(|error| {
                    failure(
                        &path,
                        &manifest_error("invalid registry entry", error).to_string(),
                    )
                })?;
                require_exact(path.display(), encode_registry_entry(&entry), &bytes)?;
                let signature = key.sign_document(ENTRY_DOMAIN, &bytes)?;
                catalog_entries.push((relative.to_owned(), entry));
                (bytes, signature)
            };
            let destination = output.join(relative);
            fs::create_dir_all(destination.parent().expect("listed files have a parent"))?;
            write_new_file(&destination, &bytes)?;
            write_new_file(&signature_path(&destination), &signature)?;
            files.push(IndexFile {
                path: relative.into(),
                sha256: sha256_hex(&bytes),
                size: bytes.len() as u64,
                withdrawn: withdrawals.get(relative).cloned(),
            });
        }
    }
    files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    // Presentation documents get a signature but no index line: devices read
    // the index and never need them.
    let mut catalog_presentations = Vec::new();
    for document in read_presentations(registry)? {
        let destination = output.join(&document.relative);
        let signature = key.sign_document(PRESENTATION_DOMAIN, &document.bytes)?;
        fs::create_dir_all(destination.parent().expect("listed files have a parent"))?;
        write_new_file(&destination, &document.bytes)?;
        write_new_file(&signature_path(&destination), &signature)?;
        catalog_presentations.push((document.relative, document.presentation));
    }
    let index = encode_index(&Index {
        schema: Some(INDEX_SCHEMA_URL.into()),
        format_version: INDEX_FORMAT_VERSION,
        version,
        expires,
        files,
    })
    .map_err(|_| invalid("invalid index"))?;
    // An external signer can fail here. The directory must not look complete.
    let signature = key.sign_document(INDEX_DOMAIN, index.as_bytes())?;
    write_new_file(&output.join(INDEX_PATH), index.as_bytes())?;
    write_new_file(&signature_path(&output.join(INDEX_PATH)), &signature)?;
    crate::catalog::write(
        output,
        version,
        &catalog_entries,
        &catalog_presentations,
        &withdrawals,
    )?;
    verify_signed(output, root_public_key, Some(version))
}

/// Canonicalize `path` without requiring it to exist yet: every component that
/// exists is resolved (symlinks included) as the path is rebuilt, and missing
/// trailing components are appended as they are. `..` pops the previous
/// component, so `a/missing/../b` resolves to `a/b`, exactly as the operating
/// system would once `a/missing` exists; `/..` resolves to `/`. A symbolic
/// link whose target does not exist is dangling and refused, because the
/// operating system would refuse any path through it.
fn canonicalize(path: &Path) -> Result<PathBuf> {
    use std::path::Component;
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                // The root has no parent: the operating system resolves /..
                // to /, so a failed pop leaves the root in place.
                resolved.pop();
            }
            Component::Normal(name) => {
                resolved.push(name);
                match resolved.canonicalize() {
                    Ok(canonical) => resolved = canonical,
                    Err(_) if fs::symlink_metadata(&resolved).is_ok() => {
                        return Err(invalid("a symbolic link in the path is dangling").into());
                    }
                    Err(_) => {}
                }
            }
            _ => resolved.push(component.as_os_str()),
        }
    }
    Ok(resolved)
}

/// Create `directory` and its missing parents; on Unix the leaf directory gets
/// `leaf_mode`. Every directory created is recorded in `created`, so a later
/// failure can remove exactly what this run made.
fn create_directories(
    directory: &Path,
    leaf_mode: Option<u32>,
    created: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut missing = Vec::new();
    let mut ancestor = directory;
    while fs::symlink_metadata(ancestor).is_err() {
        missing.push(ancestor.to_path_buf());
        ancestor = ancestor.parent().unwrap_or(Path::new("/"));
    }
    for path in missing.iter().rev() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            if path.as_path() == directory
                && let Some(mode) = leaf_mode
            {
                builder.mode(mode);
            }
            builder.create(path)?;
        }
        #[cfg(not(unix))]
        {
            let _ = leaf_mode;
            fs::create_dir(path)?;
        }
        created.push(path.clone());
    }
    Ok(())
}

/// Create a new registry in `directory` with the layout of
/// `xila-project/registry`: a root-signed `root.json`, `root.pub`, an empty
/// `rotations` and an empty `packages`. A root key and a repository key
/// are generated; their private seeds go to `key_directory`, which must be
/// outside the registry (it is never published). Every validation runs before
/// anything is created, so a rejected run leaves no trace and can simply be
/// retried. An existing key directory is used as it is: it must already be
/// empty and owner-only (0700), and its permissions are never changed. If a
/// later step fails, only what this run created is removed again. The
/// repository key is the one `root.json` lists for signing. `suite` is the suite
/// of the two keys, and `package_policy` names the suites of the package keys.
pub fn init(
    directory: &Path,
    key_directory: &Path,
    root_id: &str,
    repository_id: &str,
    suite: Suite,
    package_policy: SuitePolicy,
) -> Result<()> {
    // A dangling symbolic link anywhere in either path is refused by
    // canonicalize below, before anything is created.
    if let Ok(metadata) = fs::metadata(directory) {
        if !metadata.is_dir() {
            return Err(invalid("registry directory exists and is not a directory").into());
        }
        if fs::read_dir(directory)?.next().is_some() {
            return Err(invalid("registry directory exists and is not empty").into());
        }
    }
    if let Ok(metadata) = fs::metadata(key_directory) {
        if !metadata.is_dir() {
            return Err(invalid("key directory exists and is not a directory").into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode() & 0o777;
            if mode != 0o700 {
                let message = format!("key directory exists with mode {mode:04o}; expected 0700");
                return Err(invalid(&message).into());
            }
        }
        if fs::read_dir(key_directory)?.next().is_some() {
            return Err(invalid("key directory exists and is not empty").into());
        }
    }
    let registry = canonicalize(directory)?;
    let keys = canonicalize(key_directory)?;
    if keys.starts_with(&registry) || registry.starts_with(&keys) {
        return Err(invalid("the key directory must be outside the registry").into());
    }

    let mut created: Vec<PathBuf> = Vec::new();
    let result = create_registry(
        &registry,
        &keys,
        root_id,
        repository_id,
        suite,
        package_policy,
        &mut created,
    );
    if result.is_err() {
        remove_created(&created);
    }
    result?;

    let root_seed = keys.join("root.seed");
    let root_public = registry.join("root.pub");
    println!("Created registry {}", registry.display());
    println!(
        "Root key {}",
        trust::fingerprint(&read_public_key(&root_public)?)
    );
    println!(
        "Private keys written to {} (keep them outside the registry):",
        keys.display()
    );
    println!("  {} (root key: keep offline)", root_seed.display());
    println!(
        "  {} (repository key: signs publications)",
        keys.join("repository.seed").display()
    );
    Ok(())
}

/// Remove the paths a failed run created, deepest first. A path that cannot
/// be removed is reported on stderr (it can hold a private key); the failure
/// of the run itself is what the caller returns.
fn remove_created(created: &[PathBuf]) {
    for path in created.iter().rev() {
        let Ok(metadata) = fs::symlink_metadata(path) else {
            continue;
        };
        let removed = if metadata.is_dir() {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
        if let Err(error) = removed {
            eprintln!("warning: could not remove {}: {error}", path.display());
        }
    }
}

/// The creating half of [`init`]: every file and directory it makes is
/// recorded in `created`, in creation order.
fn create_registry(
    registry: &Path,
    keys: &Path,
    root_id: &str,
    repository_id: &str,
    suite: Suite,
    package_policy: SuitePolicy,
    created: &mut Vec<PathBuf>,
) -> Result<()> {
    if fs::symlink_metadata(keys).is_err() {
        create_directories(keys, Some(0o700), created)?;
    }
    if fs::symlink_metadata(registry).is_err() {
        create_directories(registry, None, created)?;
    }
    let root_seed = keys.join("root.seed");
    let repository_seed = keys.join("repository.seed");
    let repository_public = keys.join("repository.pub");
    let root_public = registry.join("root.pub");
    // Record a key pair only once it exists: a failed generate may leave a
    // pre-existing file untouched, and that file must not be removed.
    crate::key::generate(&root_seed, &root_public, suite)?;
    created.push(root_seed.clone());
    created.push(root_public.clone());
    crate::key::generate(&repository_seed, &repository_public, suite)?;
    created.push(repository_seed.clone());
    created.push(repository_public.clone());
    create_directories(&registry.join("rotations"), None, created)?;
    create_directories(&registry.join("packages"), None, created)?;
    // root() writes these two files itself; record them beforehand so a
    // partial write is removed again (create_new guarantees this run made
    // them, so removing them is safe).
    let root_json = registry.join(ROOT_PATH);
    created.push(root_json.clone());
    created.push(signature_path(&root_json));
    root(
        (&root_seed, root_id),
        None,
        (&repository_public, repository_id),
        None,
        1,
        &root_json,
        package_policy,
    )
}

fn collect_site(root: &Path, directory: &Path, output: &mut Vec<String>) -> Result<()> {
    for path in sorted_entries(directory)? {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            collect_site(root, &path, output)?;
        } else if metadata.is_file() {
            let relative = path
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .ok_or_else(|| invalid("registry path is not UTF-8"))?;
            output.push(relative.to_owned());
        } else {
            return Err(failure(&path, "unexpected file type"));
        }
    }
    Ok(())
}

/// Print `trust::fingerprint` of a raw public key file.
pub fn fingerprint(public_key: &Path) -> Result<()> {
    println!("{}", trust::fingerprint(&read_public_key(public_key)?));
    Ok(())
}

/// Write `<directory>/<name>.json`, which configures the registry at `url` on a
/// device and pins its root key. The device requires this file name.
///
/// The file also holds the version of `root`, which `root_public_key` must have
/// signed. From this version, a device follows `roots/` when another key signed
/// the current root. With version 0, it accepts only a root of the pinned key.
pub fn repository(
    name: &str,
    url: &str,
    root: &Path,
    root_public_key: &Path,
    directory: &Path,
) -> Result<()> {
    let key = read_public_key(root_public_key)?;
    let file = RootFile::read(root)?;
    let trusted = TrustedRoot::bootstrap(
        &file.bytes,
        &file.signature,
        std::slice::from_ref(&key),
        0,
        PolicyFloor::default(),
    )
    .map_err(|error| failure(root, &error.to_string()))?;
    // `package repository add` also accepts a URL with a slash at its end.
    let text = Repository::new(name, url.trim_end_matches('/'), &encode_public_key(&key))
        .and_then(|mut repository| {
            repository.root_version = trusted.version();
            encode_repository(&repository)
        })
        .map_err(|_| invalid("invalid repository name, HTTPS URL or root key"))?;
    fs::create_dir_all(directory)?;
    let output = directory.join(format!("{name}.json"));
    write_new_file(&output, text.as_bytes())?;
    println!("{}", output.display());
    Ok(())
}

/// Where a [`RegistryCopy`] reads the files of a signed registry.
pub(crate) trait RegistryFiles {
    /// The place of the registry file `relative`, for the messages.
    fn location(&self, relative: &str) -> PathBuf;

    /// Read `relative`, which must not have more than `limit` bytes.
    fn read(&self, relative: &str, limit: usize) -> Result<Vec<u8>>;

    /// Read `relative` and its detached signature.
    fn read_signed(
        &self,
        relative: &str,
        limit: usize,
        signature_limit: usize,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let signature = format!("{relative}{SIGNATURE_SUFFIX}");
        Ok((
            self.read(relative, limit)?,
            self.read(&signature, signature_limit)?,
        ))
    }
}

/// The directory of a signed registry.
impl RegistryFiles for PathBuf {
    fn location(&self, relative: &str) -> PathBuf {
        self.join(relative)
    }

    fn read(&self, relative: &str, limit: usize) -> Result<Vec<u8>> {
        let path = self.join(relative);
        read_bounded(&path, limit).map_err(|error| failure(&path, &error.to_string()))
    }
}

/// A signed registry, verified from the root key of a repository file as a
/// device does. It reads only the files that this verification needs.
pub(crate) struct RegistryCopy<F = PathBuf> {
    files: F,
    trusted: TrustedRoot,
    index: Index,
}

impl<F: RegistryFiles> RegistryCopy<F> {
    /// Authenticate the root and the index of `files`. An index that expired at
    /// the Unix time `now` is refused.
    pub(crate) fn open(files: F, repository: &Repository, now: u64) -> Result<Self> {
        let trusted = Self::root(&files, repository)?;
        let (index, signature) = files.read_signed(
            INDEX_PATH,
            xila_package_manifest::MAX_DEVICE_INDEX_BYTES,
            trusted.repository_signature_limit(),
        )?;
        let index = trusted
            .verify_index(&index, &signature, repository.index_version, Some(now))
            .map_err(|error| failure(&files.location(INDEX_PATH), &error.to_string()))?;
        Ok(Self {
            files,
            trusted,
            index,
        })
    }

    /// When the pinned key did not sign the current root, follow the published
    /// versions from the one that the repository file names.
    fn root(files: &F, repository: &Repository) -> Result<TrustedRoot> {
        let pinned = [repository
            .root_key_bytes()
            .map_err(|error| manifest_error("invalid root key", error))?];
        let bootstrap = |root: &RootFile| {
            TrustedRoot::bootstrap(
                &root.bytes,
                &root.signature,
                &pinned,
                repository.root_version,
                PolicyFloor::default(),
            )
        };
        let read = |relative: &str| {
            let (bytes, signature) =
                files.read_signed(relative, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES)?;
            RootFile::new(&files.location(relative), bytes, signature)
        };
        let refused = |relative: &str, error: trust::Error| {
            failure(&files.location(relative), &error.to_string())
        };
        let current = read(ROOT_PATH)?;
        let result = bootstrap(&current);
        if !matches!(result, Err(trust::Error::InvalidSignature))
            || !(1..current.version).contains(&repository.root_version)
        {
            return result.map_err(|error| refused(ROOT_PATH, error));
        }
        // A root with a refused signature gives `current.version`, so it must not
        // set the number of files. Stop at the first step without a trusted
        // signature, as a device does.
        let mut trusted: Option<TrustedRoot> = None;
        for version in repository.root_version..current.version {
            let path = root_version_path(version);
            let file = read(&path)?;
            let step = match &trusted {
                None => bootstrap(&file),
                Some(previous) => previous.update(&file.bytes, &file.signature),
            }
            .map_err(|error| refused(&path, error))?;
            if step.version() != version {
                return Err(failure(
                    &files.location(&path),
                    &format!("the file holds version {}", step.version()),
                ));
            }
            trusted = Some(step);
        }
        trusted
            .expect("the range of versions is not empty")
            .update(&current.bytes, &current.signature)
            .map_err(|error| refused(ROOT_PATH, error))
    }

    /// The path of the entry of `name` at `version`, if the signed index lists it.
    fn listed(&self, name: &str, version: &str) -> Result<String> {
        let relative = trust::entry_path(name, version);
        if self.index.file(&relative).is_none() {
            return Err(failure(
                &self.files.location(INDEX_PATH),
                // The names can come from a file of another person.
                &format!("the registry does not list {name:?} {version:?}"),
            ));
        }
        Ok(relative)
    }

    /// Why the registry withdrew `name` at `version`, or `None` when it did not.
    /// The index is sufficient, so this reads no entry.
    #[cfg(feature = "fleet")]
    pub(crate) fn withdrawal(&self, name: &str, version: &str) -> Result<Option<&str>> {
        self.listed(name, version)?;
        Ok(trust::withdrawal(&self.index, name, version))
    }

    /// The verified entry of `name` at `version`.
    pub(crate) fn entry(&self, name: &str, version: &str) -> Result<RegistryEntry> {
        // Read only a path of the signed index.
        let relative = self.listed(name, version)?;
        let path = self.files.location(&relative);
        let (bytes, signature) = self.files.read_signed(
            &relative,
            MAX_MANIFEST_BYTES,
            self.trusted.repository_signature_limit(),
        )?;
        let entry = trust::check_listed(&self.index, &relative, &bytes)
            .and_then(|()| self.trusted.verify_entry(&bytes, &signature))
            .map_err(|error| failure(&path, &error.to_string()))?;
        if entry.name != name || entry.version != version {
            return Err(failure(&path, "entry of another package or version"));
        }
        Ok(entry)
    }

    /// Verify the rotation records from the first key of the package to the key
    /// of `entry`. A device reads those after the key that it installed. Their
    /// number has no limit here, because a key has no last generation.
    fn verify_rotations(&self, entry: &RegistryEntry) -> Result<()> {
        let fail = |error: trust::Error| invalid(&format!("{}: rotations: {error}", entry.name));
        let mut keys: Vec<PackageKey> = Vec::new();
        for generation in 2..=entry.package_key.generation {
            let relative = trust::rotation_path(&entry.name, generation);
            let path = self.files.location(&relative);
            if self.index.file(&relative).is_none() {
                return Err(failure(&path, "the registry does not list this rotation"));
            }
            let (bytes, signature) =
                self.files
                    .read_signed(&relative, MAX_ROTATION_BYTES, MAX_SIGNATURE_BYTES)?;
            trust::check_listed(&self.index, &relative, &bytes)
                .map_err(|error| failure(&path, &error.to_string()))?;
            if keys.is_empty() {
                let first = decode_rotation(&bytes)
                    .map_err(|error| manifest_error("invalid rotation", error))?;
                keys.push(PackageKey {
                    generation: 1,
                    public_key: first.previous_key,
                });
            }
            let signed = trust::SignedRotation {
                bytes: &bytes,
                signature: &signature,
            };
            let current = keys.last().expect("first key");
            let next = trust::verify_rotation(&entry.name, current, signed).map_err(fail)?;
            if keys.iter().any(|key| key.public_key == next.public_key) {
                return Err(failure(&path, "a previous package key becomes the new key"));
            }
            keys.push(next);
        }
        for key in &keys {
            let public_key = key
                .public_key_bytes()
                .map_err(|error| manifest_error("invalid package key", error))?;
            self.trusted.check_package_role(&public_key).map_err(fail)?;
        }
        if keys.last().is_some_and(|key| *key != entry.package_key) {
            return Err(fail(trust::Error::Unauthorized).into());
        }
        Ok(())
    }
}

/// Verify a signed registry from the pinned root, including each entry and
/// rotation, package key continuity and the exact index file listing.
pub fn verify_signed(site: &Path, root_public_key: &Path, now: Option<u64>) -> Result<()> {
    reject_legacy_layout(site)?;
    let pinned = [read_public_key(root_public_key)?];
    let read_signed = |relative: &str, limit, signature_limit| -> Result<(Vec<u8>, Vec<u8>)> {
        let path = site.join(relative);
        Ok((
            read_bounded(&path, limit)?,
            read_bounded(&signature_path(&path), signature_limit)?,
        ))
    };
    let (root, root_signature) = read_signed(
        ROOT_PATH,
        MAX_MANIFEST_BYTES,
        trust::signature_limit(pinned),
    )?;
    let trusted =
        TrustedRoot::bootstrap(&root, &root_signature, &pinned, 0, PolicyFloor::default())
            .map_err(|error| invalid(&format!("{ROOT_PATH}: {error}")))?;
    let versions = read_root_versions(site)?;
    check_root_chain(&versions)?;
    if versions.last() != Some(&RootFile::read(&site.join(ROOT_PATH))?) {
        return Err(invalid(&format!(
            "{} must be the same as {ROOT_PATH}",
            root_version_path(trusted.version())
        ))
        .into());
    }
    let (index_bytes, index_signature) = read_signed(
        INDEX_PATH,
        xila_package_manifest::MAX_INDEX_BYTES,
        trusted.repository_signature_limit(),
    )?;
    let index = trusted
        .verify_index(&index_bytes, &index_signature, 0, now)
        .map_err(|error| invalid(&format!("{INDEX_PATH}: {error}")))?;
    let encoded = decode_index(&index_bytes).and_then(|index| encode_index(&index));
    require_exact(INDEX_PATH, encoded, &index_bytes)?;

    let mut present = Vec::new();
    for directory in ["packages", "rotations"] {
        let path = site.join(directory);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(metadata) if metadata.is_dir() => collect_site(site, &path, &mut present)?,
            Ok(_) => return Err(failure(&path, "expected a directory")),
            Err(error) => return Err(error.into()),
        }
    }
    for path in &present {
        let listed = path.strip_suffix(SIGNATURE_SUFFIX).unwrap_or(path);
        if index.file(listed).is_none() {
            return Err(invalid(&format!("{path}: not listed in {INDEX_PATH}")).into());
        }
    }

    let mut history = RegistryHistory::default();
    for file in &index.files {
        let fail = |error: trust::Error| invalid(&format!("{}: {error}", file.path));
        if file.path.starts_with("rotations/") {
            let path = site.join(&file.path);
            let bytes = read_bounded(&path, MAX_ROTATION_BYTES)?;
            trust::check_file(file, &bytes).map_err(fail)?;
            let rotation = RotationFile::from_bytes(&path, bytes)?;
            history.add_rotation(&file.path, rotation)?;
        } else {
            let (bytes, signature) = read_signed(
                &file.path,
                MAX_MANIFEST_BYTES,
                trusted.repository_signature_limit(),
            )?;
            // A withdrawn version stays published, so check its entry too.
            trust::check_file(file, &bytes).map_err(fail)?;
            let entry = trusted.verify_entry(&bytes, &signature).map_err(fail)?;
            require_exact(&file.path, encode_registry_entry(&entry), &bytes)?;
            history.add_entry(&file.path, entry)?;
        }
    }
    history.verify(Some(&trusted))?;
    let mut presentations = Vec::new();
    let directory = site.join("presentation");
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(metadata) if metadata.is_dir() => collect_site(site, &directory, &mut presentations)?,
        Ok(_) => return Err(failure(&directory, "expected a directory")),
        Err(error) => return Err(error.into()),
    }
    // A signature file needs its document, as in packages/ and rotations/.
    let (signatures, presentations): (Vec<_>, Vec<_>) = presentations
        .into_iter()
        .partition(|path| path.ends_with(SIGNATURE_SUFFIX));
    for path in &signatures {
        let document = path.strip_suffix(SIGNATURE_SUFFIX).unwrap_or(path);
        if !presentations.iter().any(|relative| relative == document) {
            return Err(invalid(&format!(
                "{path}: signature without a presentation document"
            ))
            .into());
        }
    }
    for relative in &presentations {
        // The path names the package and version that the document must have.
        let (name, version) = relative
            .strip_prefix("presentation/")
            .and_then(|path| path.strip_suffix(".json"))
            .and_then(|path| path.rsplit_once('/'))
            .map(|(name, version)| (name.replace('/', "."), version))
            .ok_or_else(|| invalid(&format!("{relative}: not a presentation document path")))?;
        let (bytes, signature) = read_signed(
            relative,
            MAX_PRESENTATION_BYTES,
            trusted.repository_signature_limit(),
        )?;
        let presentation = trusted
            .verify_presentation(&bytes, &signature, &name, version)
            .map_err(|error| invalid(&format!("{relative}: {error}")))?;
        require_exact(relative, encode_presentation(&presentation), &bytes)?;
        let listed = trust::entry_path(&presentation.name, &presentation.version);
        if *relative != presentation_path(&presentation.name, &presentation.version)
            || index.file(&listed).is_none()
        {
            return Err(invalid(&format!(
                "{relative}: presentation document has no listed entry at its path"
            ))
            .into());
        }
    }
    println!(
        "Verified signed registry: root v{} (root key {}), index v{} (expires {}), {} package entries and key rotations",
        trusted.version(),
        trust::fingerprint(&pinned[0]),
        index.version,
        index.expires,
        index.files.len(),
    );
    println!("Verified {} presentation documents", presentations.len());
    for file in &index.files {
        if let Some(reason) = &file.withdrawn {
            println!("Withdrawn: {}: {reason}", file.path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_registry(directory: &Path) {
        fs::create_dir_all(directory.join("packages/dev/xila/clock")).unwrap();
        let entry = RegistryEntry {
            schema: Some(xila_package_manifest::REGISTRY_ENTRY_SCHEMA_URL.into()),
            format_version: xila_package_manifest::REGISTRY_FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            version: "0.1.0".into(),
            target: "wasm32-wasip1".into(),
            xila_version: xila_package_manifest::XilaVersion::new(0, 1),
            capabilities: vec![],
            metadata: None,
            package_key: PackageKey::new(
                1,
                &xila_package_manifest::SuitePublicKey::from_ed25519(
                    &ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
            )
            .unwrap(),
            archive: Archive {
                url: "https://xila.example/clock.xpk".into(),
                sha256: "c".repeat(64),
                size: 10,
            },
        };
        fs::write(
            directory.join("packages/dev/xila/clock/0.1.0.json"),
            encode_registry_entry(&entry).unwrap(),
        )
        .unwrap();
    }

    struct Keys {
        _directory: tempfile::TempDir,
        root_seed: PathBuf,
        root_public: PathBuf,
        repository_seed: PathBuf,
        repository_public: PathBuf,
    }

    fn new_keys() -> Keys {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        crate::key::generate(&path("root.seed"), &path("root.pub"), Suite::Ed25519).unwrap();
        crate::key::generate(
            &path("repository.seed"),
            &path("repository.pub"),
            Suite::Ed25519,
        )
        .unwrap();
        Keys {
            root_seed: path("root.seed"),
            root_public: path("root.pub"),
            repository_seed: path("repository.seed"),
            repository_public: path("repository.pub"),
            _directory: directory,
        }
    }

    #[test]
    fn root_delegates_only_regular_firmware_public_key_files() {
        let keys = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("root.json");
        let directory = temp.path().join("firmware");
        fs::create_dir(&directory).unwrap();
        let delegate = || {
            root(
                (&keys.root_seed, "root"),
                None,
                (&keys.repository_public, "online"),
                Some(&directory),
                2,
                &output,
                SuitePolicy::Ed25519OrHybrid,
            )
        };
        assert!(delegate().is_err());
        let release = directory.join("release.pub");
        fs::copy(&keys.repository_public, &release).unwrap();
        assert!(delegate().is_err());
        fs::remove_file(&release).unwrap();
        fs::create_dir(&release).unwrap();
        assert!(delegate().is_err());
        fs::remove_dir(&release).unwrap();
        let other = new_keys();
        let invalid = directory.join("release.bin");
        fs::copy(&other.repository_public, &invalid).unwrap();
        assert!(delegate().is_err());
        fs::rename(invalid, release).unwrap();
        delegate().unwrap();
        let trusted = TrustedRoot::bootstrap(
            &fs::read(&output).unwrap(),
            &fs::read(signature_path(&output)).unwrap(),
            &[read_public_key(&keys.root_public).unwrap()],
            2,
            PolicyFloor::default(),
        )
        .unwrap();
        assert_eq!(trusted.root().firmware_keys.len(), 1);
        assert_eq!(trusted.root().firmware_keys[0].id, "release");
        assert_eq!(
            trusted.root().firmware_keys[0].public_key_bytes().unwrap(),
            read_public_key(&other.repository_public).unwrap()
        );
    }

    #[test]
    fn root_refuses_a_firmware_key_that_is_not_ed25519() {
        let keys = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("root.json");
        let directory = temp.path().join("firmware");
        fs::create_dir(&directory).unwrap();
        let release = directory.join("release.pub");
        for suite in [Suite::SlhDsaSha2_128s, Suite::Ed25519SlhDsaSha2_128s] {
            crate::key::generate(&temp.path().join("release.seed"), &release, suite).unwrap();
            let result = root(
                (&keys.root_seed, "root"),
                None,
                (&keys.repository_public, "online"),
                Some(&directory),
                2,
                &output,
                SuitePolicy::Ed25519OrHybrid,
            );
            assert!(result.is_err(), "{suite:?}");
            assert!(!output.exists());
            fs::remove_file(temp.path().join("release.seed")).unwrap();
            fs::remove_file(&release).unwrap();
        }
    }

    #[test]
    fn withdraws_and_reinstates_a_version() {
        let keys = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        write_registry(&registry);
        root(
            (&keys.root_seed, "root-test"),
            None,
            (&keys.repository_public, "repository-test"),
            None,
            1,
            &registry.join(ROOT_PATH),
            SuitePolicy::Ed25519OrHybrid,
        )
        .unwrap();
        let (name, version) = ("dev.xila.clock", "0.1.0");
        let file = registry.join("withdrawals/dev/xila/clock/0.1.0.json");
        let site = |directory: &str, version| {
            let site = temp.path().join(directory);
            sign(
                &registry,
                &keys.root_public,
                &keys.repository_seed,
                &site,
                Some(version),
                30,
            )
            .unwrap();
            let read = |path: &str| fs::read_to_string(site.join(path)).unwrap();
            (read(INDEX_PATH), read(crate::catalog::CATALOG_PATH))
        };
        let available = site("available", 1_000);
        assert!(!available.0.contains("withdrawn"));

        // Only a valid reason for a published version is accepted.
        let long = "a".repeat(MAX_WITHDRAWAL_REASON_BYTES + 1);
        for reason in ["", " space", "two\nlines", "\u{1b}[2J", long.as_str()] {
            assert!(withdraw(&registry, name, version, Some(reason), false).is_err());
        }
        for (name, version) in [(name, "0.2.0"), (name, "../clock/0.1.0"), ("..", version)] {
            assert!(withdraw(&registry, name, version, Some("unsafe parser"), false).is_err());
        }
        assert!(withdraw(&registry, name, version, None, false).is_err());

        // A dry run writes nothing.
        withdraw(&registry, name, version, Some("unsafe parser"), true).unwrap();
        assert!(!registry.join(WITHDRAWALS_DIRECTORY).exists());

        withdraw(&registry, name, version, Some("unsafe parser"), false).unwrap();
        assert_eq!(fs::read(&file).unwrap(), br#"{"reason":"unsafe parser"}"#);
        assert!(withdraw(&registry, name, version, Some("other"), false).is_err());
        // The state changes no immutable file.
        let approved = temp.path().join("approved");
        write_registry(&approved);
        check(&registry, None, Some(&approved)).unwrap();

        // The entry stays published, and the signed index has the state.
        let (index, catalog) = site("withdrawn", 1_001);
        assert!(index.contains(r#","withdrawn":"unsafe parser"}"#));
        assert!(catalog.contains(r#""withdrawn":[{"version":"0.1.0","reason":"unsafe parser"}]"#));
        let published = temp.path().join("withdrawn");
        assert!(
            published
                .join("packages/dev/xila/clock/0.1.0.json")
                .is_file()
        );
        assert!(!published.join(WITHDRAWALS_DIRECTORY).exists());

        withdraw(&registry, name, version, None, true).unwrap();
        assert!(file.is_file());
        withdraw(&registry, name, version, None, false).unwrap();
        assert!(!file.exists());
        assert_eq!(site("reinstated", 1_000), available);

        // A damaged file and a file without an entry stop the publication.
        for content in ["{}", r#"{"reason":""}"#, "{\"reason\":\"text\"}\n"] {
            fs::write(&file, content).unwrap();
            assert!(check(&registry, None, None).is_err(), "{content}");
        }
        fs::write(&file, r#"{"reason":"text"}"#).unwrap();
        check(&registry, None, None).unwrap();
        fs::rename(&file, file.with_file_name("0.2.0.json")).unwrap();
        assert!(check(&registry, None, None).is_err());
    }

    #[test]
    fn signs_and_verifies_a_registry_and_rejects_tampering() {
        let keys = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        write_registry(&registry);
        root(
            (&keys.root_seed, "root-test"),
            None,
            (&keys.repository_public, "repository-test"),
            None,
            1,
            &registry.join(ROOT_PATH),
            SuitePolicy::Ed25519OrHybrid,
        )
        .unwrap();
        // Never overwrites.
        assert!(
            root(
                (&keys.root_seed, "root-test"),
                None,
                (&keys.repository_public, "repository-test"),
                None,
                2,
                &registry.join(ROOT_PATH),
                SuitePolicy::Ed25519OrHybrid,
            )
            .is_err()
        );

        let presentation = registry.join("presentation/dev/xila/clock/0.1.0.json");
        fs::create_dir_all(presentation.parent().unwrap()).unwrap();
        let document = xila_package_manifest::encode_presentation(&Presentation {
            schema: None,
            format_version: xila_package_manifest::PRESENTATION_FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            version: "0.2.0".into(),
            readme: None,
            icon: Some(xila_package_manifest::presentation::Icon {
                text: "Cl".into(),
                color: vec![1, 2, 3],
            }),
        })
        .unwrap();
        // A document for another version, at the wrong path, or without an
        // entry is refused.
        fs::write(&presentation, &document).unwrap();
        assert!(check(&registry, None, None).is_err());
        let other = registry.join("presentation/dev/xila/clock/0.2.0.json");
        fs::rename(&presentation, &other).unwrap();
        assert!(check(&registry, None, None).is_err());
        fs::remove_file(&other).unwrap();
        fs::write(&presentation, document.replace("0.2.0", "0.1.0")).unwrap();
        check(&registry, None, None).unwrap();

        let site = temp.path().join("site");
        sign(
            &registry,
            &keys.root_public,
            &keys.repository_seed,
            &site,
            Some(1_000),
            30,
        )
        .unwrap();
        let signed = site.join("presentation/dev/xila/clock/0.1.0.json");
        assert!(signature_path(&signed).is_file());
        assert!(
            !fs::read_to_string(site.join(INDEX_PATH))
                .unwrap()
                .contains("presentation/"),
            "devices read the index, so it does not list presentation documents"
        );
        assert!(
            site.join("packages/dev/xila/clock/0.1.0.json.sig")
                .is_file()
        );
        assert!(site.join(crate::catalog::CATALOG_PATH).is_file());
        assert!(!site.join("catalog.json.sig").exists());
        let catalog: crate::catalog::Catalog = miniserde::json::from_str(
            &fs::read_to_string(site.join(crate::catalog::CATALOG_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            catalog.format_version,
            crate::catalog::CATALOG_FORMAT_VERSION
        );
        assert_eq!(catalog.index_version, 1_000);
        assert_eq!(catalog.packages.len(), 1);
        assert_eq!(catalog.packages[0].name, "dev.xila.clock");
        assert_eq!(catalog.packages[0].namespace, "dev.xila");
        assert_eq!(catalog.packages[0].latest_version, "0.1.0");
        assert_eq!(
            catalog.packages[0].entry_path,
            "packages/dev/xila/clock/0.1.0.json"
        );
        assert_eq!(
            catalog.packages[0].presentation_path.as_deref(),
            Some("presentation/dev/xila/clock/0.1.0.json")
        );
        assert_eq!(catalog.packages[0].icon.as_ref().unwrap().text, "Cl");
        assert!(!site.join("keys").exists());
        verify_signed(&site, &keys.root_public, Some(1_000)).unwrap();
        assert!(verify_signed(&site, &keys.root_public, Some(1_000 + 30 * 86_400)).is_err());
        // The repository key is not the root of trust.
        assert!(verify_signed(&site, &keys.repository_public, None).is_err());

        let entry = site.join("packages/dev/xila/clock/0.1.0.json");
        let original = fs::read(&entry).unwrap();
        fs::write(
            &entry,
            String::from_utf8(original.clone())
                .unwrap()
                .replace("xila.clock", "xila.clocx"),
        )
        .unwrap();
        assert!(verify_signed(&site, &keys.root_public, None).is_err());
        fs::write(&entry, &original).unwrap();
        fs::write(site.join("packages/dev/xila/clock/0.2.0.json"), &original).unwrap();
        assert!(verify_signed(&site, &keys.root_public, None).is_err());
        fs::remove_file(site.join("packages/dev/xila/clock/0.2.0.json")).unwrap();
        verify_signed(&site, &keys.root_public, None).unwrap();
        let signature = fs::read(signature_path(&signed)).unwrap();
        fs::write(signature_path(&signed), [0; 64]).unwrap();
        assert!(verify_signed(&site, &keys.root_public, None).is_err());
        fs::write(signature_path(&signed), &signature).unwrap();
        let moved = site.join("presentation/dev/xila/clock/0.3.0.json");
        fs::rename(&signed, &moved).unwrap();
        fs::rename(signature_path(&signed), signature_path(&moved)).unwrap();
        assert!(verify_signed(&site, &keys.root_public, None).is_err());
        fs::rename(&moved, &signed).unwrap();
        fs::rename(signature_path(&moved), signature_path(&signed)).unwrap();
        verify_signed(&site, &keys.root_public, None).unwrap();
        let refuses_added_member = |path: &Path, domain, seed: &Path| {
            let files = [path.to_path_buf(), signature_path(path)];
            let saved = files.each_ref().map(|file| fs::read(file).unwrap());
            let text = String::from_utf8(saved[0].clone()).unwrap();
            let text = format!("{},\"added\":1}}", text.strip_suffix('}').unwrap());
            let key = crate::key::read_signing_key(seed).unwrap();
            let signature = key.sign_document(domain, text.as_bytes()).unwrap();
            fs::write(&files[0], text).unwrap();
            fs::write(&files[1], signature).unwrap();
            let error = verify_signed(&site, &keys.root_public, None).unwrap_err();
            assert!(error.to_string().contains("canonical"), "{error}");
            for (file, bytes) in files.iter().zip(saved) {
                fs::write(file, bytes).unwrap();
            }
        };
        let root = site.join(ROOT_PATH);
        refuses_added_member(&root, ROOT_DOMAIN, &keys.root_seed);
        let index = site.join(INDEX_PATH);
        refuses_added_member(&index, INDEX_DOMAIN, &keys.repository_seed);
        refuses_added_member(&signed, PRESENTATION_DOMAIN, &keys.repository_seed);
        verify_signed(&site, &keys.root_public, None).unwrap();
        // The other commands of a publisher refuse another text too. Return the
        // error for a text with a line break at its end.
        let refusal = |path: &Path, read: &dyn Fn(&Path) -> Result<()>| {
            let bytes = fs::read(path).unwrap();
            read(path).unwrap();
            fs::write(path, "{}").unwrap();
            assert!(read(path).is_err());
            fs::write(path, [&bytes[..], b"\n"].concat()).unwrap();
            let error = read(path).unwrap_err().to_string();
            fs::write(path, bytes).unwrap();
            error
        };
        let error = refusal(&root, &|path| RootFile::read(path).map(drop));
        assert!(error.contains("not canonical"), "{error}");
        let error = refusal(&entry, &|path| read_entry(path).map(drop));
        assert!(error.contains("not canonical"), "{error}");
        // `decode_presentation` can refuse this text itself, with its own error.
        refusal(&signed, &|path| {
            crate::presentation::read_document(path).map(drop)
        });
        // A signature file without its document is refused.
        fs::write(signature_path(&moved), &signature).unwrap();
        assert!(verify_signed(&site, &keys.root_public, None).is_err());
    }

    #[test]
    fn published_presentation_documents_are_immutable() {
        fn copy(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for item in fs::read_dir(from).unwrap() {
                let item = item.unwrap();
                let target = to.join(item.file_name());
                if item.file_type().unwrap().is_dir() {
                    copy(&item.path(), &target);
                } else {
                    fs::copy(item.path(), target).unwrap();
                }
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        write_registry(&registry);
        let presentation = registry.join("presentation/dev/xila/clock/0.1.0.json");
        fs::create_dir_all(presentation.parent().unwrap()).unwrap();
        let icon = |text: &str| {
            xila_package_manifest::encode_presentation(&Presentation {
                schema: None,
                format_version: xila_package_manifest::PRESENTATION_FORMAT_VERSION,
                name: "dev.xila.clock".into(),
                version: "0.1.0".into(),
                readme: None,
                icon: Some(xila_package_manifest::presentation::Icon {
                    text: text.into(),
                    color: vec![1, 2, 3],
                }),
            })
            .unwrap()
        };
        fs::write(&presentation, icon("Cl")).unwrap();
        let previous = temp.path().join("previous");
        copy(&registry, &previous);
        check(&registry, None, Some(&previous)).unwrap();
        fs::write(&presentation, icon("Ck")).unwrap();
        assert!(check(&registry, None, Some(&previous)).is_err());
        fs::remove_file(&presentation).unwrap();
        assert!(check(&registry, None, Some(&previous)).is_err());
    }

    #[test]
    fn publication_keeps_every_root_version() {
        let old = new_keys();
        let new = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        write_registry(&registry);
        let current = registry.join(ROOT_PATH);
        let write_root = |key: (&Path, &str), next, version| {
            let repository = (old.repository_public.as_path(), "online");
            let policy = SuitePolicy::Ed25519OrHybrid;
            root(key, next, repository, None, version, &current, policy).unwrap();
        };
        let retire = |from: &Path, version| {
            let retired = registry.join(root_version_path(version));
            fs::create_dir_all(retired.parent().unwrap()).unwrap();
            fs::rename(from, &retired).unwrap();
            fs::rename(signature_path(from), signature_path(&retired)).unwrap();
        };
        let publish = |public_key: &Path, name: &str| {
            let site = temp.path().join(name);
            let seed = &old.repository_seed;
            sign(&registry, public_key, seed, &site, Some(1_000), 30).map(|()| site)
        };
        // The approved checkout of the previous publication.
        let approve = |name: &str| {
            let previous = temp.path().join(name);
            fs::create_dir(&previous).unwrap();
            RootFile::read(&current)
                .unwrap()
                .write(&previous.join(ROOT_PATH))
                .unwrap();
            previous
        };

        let old_key = (old.root_seed.as_path(), "old");
        write_root(old_key, None, 1);
        let site = publish(&old.root_public, "first").unwrap();
        assert_eq!(
            fs::read(site.join("roots/1.json")).unwrap(),
            fs::read(site.join(ROOT_PATH)).unwrap()
        );
        assert!(site.join("roots/1.json.sig").is_file());

        // The old key announces the new one. The approved root must stay.
        let previous = approve("approved-1");
        let kept = temp.path().join("kept.json");
        fs::rename(&current, &kept).unwrap();
        fs::rename(signature_path(&current), signature_path(&kept)).unwrap();
        write_root(old_key, Some((&new.root_public, "new")), 2);
        check(&registry, None, None).unwrap();
        assert!(check(&registry, None, Some(&previous)).is_err());
        retire(&kept, 1);
        check(&registry, None, Some(&previous)).unwrap();

        // The new key signs alone. Without version 2, no device gets there.
        let previous = approve("approved-2");
        fs::rename(&current, &kept).unwrap();
        fs::rename(signature_path(&current), signature_path(&kept)).unwrap();
        write_root((&new.root_seed, "new"), None, 3);
        assert!(check(&registry, None, None).is_err());
        assert!(publish(&new.root_public, "gap").is_err());
        retire(&kept, 2);
        check(&registry, None, Some(&previous)).unwrap();
        let site = publish(&new.root_public, "third").unwrap();

        // A device with the old key follows the published files.
        let mut keys = vec![read_public_key(&old.root_public).unwrap()];
        for version in 1..=3 {
            let file = RootFile::read(&site.join(root_version_path(version))).unwrap();
            let floor = PolicyFloor::default();
            let trusted =
                TrustedRoot::resume(&file.bytes, &file.signature, &keys, version, floor).unwrap();
            keys = trusted
                .root()
                .root_keys
                .iter()
                .map(|key| key.public_key_bytes().unwrap())
                .collect();
        }
        assert_eq!(keys, [read_public_key(&new.root_public).unwrap()]);

        // The site needs the whole chain, and its end is root.json.
        let verify = || verify_signed(&site, &new.root_public, None);
        verify().unwrap();
        for version in [2, 3] {
            let path = site.join(root_version_path(version));
            let aside = temp.path().join("aside.json");
            fs::rename(&path, &aside).unwrap();
            assert!(verify().is_err(), "without version {version}");
            fs::rename(&aside, &path).unwrap();
        }
        verify().unwrap();
        // A published version never changes.
        let previous = approve("approved-3");
        let retired = previous.join("roots/1.json");
        fs::create_dir(retired.parent().unwrap()).unwrap();
        let mut file = RootFile::read(&registry.join("roots/1.json")).unwrap();
        file.bytes.push(b'\n');
        file.write(&retired).unwrap();
        assert!(check(&registry, None, Some(&previous)).is_err());
    }

    #[test]
    fn sign_requires_a_listed_repository_key() {
        let keys = new_keys();
        let other = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        write_registry(&registry);
        root(
            (&keys.root_seed, "root-test"),
            None,
            (&keys.repository_public, "repository-test"),
            None,
            1,
            &registry.join(ROOT_PATH),
            SuitePolicy::Ed25519OrHybrid,
        )
        .unwrap();
        for (root_public, seed) in [
            (&keys.root_public, &other.repository_seed),
            (&keys.root_public, &keys.root_seed),
            (&other.root_public, &keys.repository_seed),
        ] {
            assert!(
                sign(
                    &registry,
                    root_public,
                    seed,
                    &temp.path().join("site"),
                    Some(1),
                    30
                )
                .is_err()
            );
            let _ = fs::remove_dir_all(temp.path().join("site"));
        }
        // One key may not hold both roles.
        assert!(
            root(
                (&keys.root_seed, "root-test"),
                None,
                (&keys.root_public, "repository-test"),
                None,
                1,
                &temp.path().join("other-root.json"),
                SuitePolicy::Ed25519OrHybrid,
            )
            .is_err()
        );
    }

    #[test]
    fn sign_writes_empty_catalog_for_empty_registry() {
        let keys = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        fs::create_dir(&registry).unwrap();
        root(
            (&keys.root_seed, "root-test"),
            None,
            (&keys.repository_public, "repository-test"),
            None,
            1,
            &registry.join(ROOT_PATH),
            SuitePolicy::Ed25519OrHybrid,
        )
        .unwrap();

        let site = temp.path().join("site");
        sign(
            &registry,
            &keys.root_public,
            &keys.repository_seed,
            &site,
            Some(2_000),
            30,
        )
        .unwrap();
        assert!(!site.join("catalog").exists());
        assert!(!site.join("catalog.json.sig").exists());
        let catalog: crate::catalog::Catalog = miniserde::json::from_str(
            &fs::read_to_string(site.join(crate::catalog::CATALOG_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(catalog.index_version, 2_000);
        assert!(catalog.packages.is_empty());
    }

    /// The site has no entry, so the program signs only the index.
    #[cfg(unix)]
    #[test]
    fn a_failed_index_signature_leaves_no_index() {
        let keys = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        fs::create_dir(&registry).unwrap();
        root(
            (&keys.root_seed, "root-test"),
            None,
            (&keys.repository_public, "repository-test"),
            None,
            1,
            &registry.join(ROOT_PATH),
            SuitePolicy::Ed25519OrHybrid,
        )
        .unwrap();
        let signer = temp.path().join("signer.json");
        let key = encode_public_key(&read_public_key(&keys.repository_public).unwrap());
        fs::write(
            &signer,
            format!(r#"{{"format":"XILA-SIGNER-V1","public_key":"{key}","command":["false"]}}"#),
        )
        .unwrap();
        let site = temp.path().join("site");
        let error = sign(&registry, &keys.root_public, &signer, &site, None, 30).unwrap_err();
        assert!(
            error.to_string().contains("external signer false"),
            "{error}"
        );
        assert!(site.join(ROOT_PATH).exists());
        assert!(!site.join(INDEX_PATH).exists());
    }

    #[test]
    fn sign_splits_large_catalog_into_pages() {
        let keys = new_keys();
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        fs::create_dir(&registry).unwrap();
        root(
            (&keys.root_seed, "root-test"),
            None,
            (&keys.repository_public, "repository-test"),
            None,
            1,
            &registry.join(ROOT_PATH),
            SuitePolicy::Ed25519OrHybrid,
        )
        .unwrap();

        let total = crate::catalog::CATALOG_PAGE_SIZE + 1;
        for i in 0..total {
            let mut seed = [0u8; 32];
            seed[0] = (i & 0xff) as u8;
            seed[1] = ((i >> 8) & 0xff) as u8;
            seed[2] = 1;
            let name = format!("dev.xila.pkg{i:04}");
            let directory = registry.join(format!("packages/dev/xila/pkg{i:04}"));
            fs::create_dir_all(&directory).unwrap();
            let entry = RegistryEntry {
                schema: Some(xila_package_manifest::REGISTRY_ENTRY_SCHEMA_URL.into()),
                format_version: xila_package_manifest::REGISTRY_FORMAT_VERSION,
                name: name.clone(),
                version: "0.1.0".into(),
                target: "wasm32-wasip1".into(),
                xila_version: xila_package_manifest::XilaVersion::new(0, 1),
                capabilities: vec![],
                metadata: None,
                package_key: PackageKey::new(
                    1,
                    &xila_package_manifest::SuitePublicKey::from_ed25519(
                        &ed25519_dalek::SigningKey::from_bytes(&seed)
                            .verifying_key()
                            .to_bytes(),
                    ),
                )
                .unwrap(),
                archive: Archive {
                    url: format!("https://xila.example/{name}.xpk"),
                    sha256: "c".repeat(64),
                    size: 10,
                },
            };
            fs::write(
                directory.join("0.1.0.json"),
                encode_registry_entry(&entry).unwrap(),
            )
            .unwrap();
        }

        let site = temp.path().join("site");
        sign(
            &registry,
            &keys.root_public,
            &keys.repository_seed,
            &site,
            Some(3_000),
            30,
        )
        .unwrap();

        let top: crate::catalog::CatalogPages = miniserde::json::from_str(
            &fs::read_to_string(site.join(crate::catalog::CATALOG_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(top.index_version, 3_000);
        assert_eq!(top.pages, vec!["catalog/1.json", "catalog/2.json"]);
        assert!(!site.join("catalog/1.json.sig").exists());

        let page1: crate::catalog::Catalog =
            miniserde::json::from_str(&fs::read_to_string(site.join("catalog/1.json")).unwrap())
                .unwrap();
        let page2: crate::catalog::Catalog =
            miniserde::json::from_str(&fs::read_to_string(site.join("catalog/2.json")).unwrap())
                .unwrap();
        assert_eq!(page1.packages.len(), crate::catalog::CATALOG_PAGE_SIZE);
        assert_eq!(page2.packages.len(), 1);
        assert_eq!(page1.packages[0].name, "dev.xila.pkg0000");
        assert_eq!(
            page2.packages[0].name,
            format!("dev.xila.pkg{:04}", total - 1)
        );
    }

    #[test]
    fn hashes_as_lowercase_hex() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn canonicalize_resolves_dot_and_dotdot_components() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        assert_eq!(
            canonicalize(&temp.path().join("a/./b/../c")).unwrap(),
            base.join("a").join("c")
        );
        assert_eq!(
            canonicalize(&temp.path().join("missing/../x")).unwrap(),
            base.join("x")
        );
        // The root has no parent: the operating system resolves /.. to /.
        assert_eq!(canonicalize(Path::new("/..")).unwrap(), PathBuf::from("/"));
        assert_eq!(
            canonicalize(Path::new("/../..")).unwrap(),
            PathBuf::from("/")
        );
    }

    fn init(
        directory: &Path,
        key_directory: &Path,
        root_id: &str,
        repository_id: &str,
    ) -> Result<()> {
        let policy = SuitePolicy::Ed25519OrHybrid;
        super::init(
            directory,
            key_directory,
            root_id,
            repository_id,
            Suite::Ed25519,
            policy,
        )
    }

    #[test]
    fn init_validates_before_creating_and_cleans_up_on_failure() {
        let temp = tempfile::tempdir().unwrap();
        let registry = temp.path().join("registry");
        let keys = temp.path().join("keys");

        // A path that exists but is not a directory is refused.
        let file = temp.path().join("file");
        fs::write(&file, b"").unwrap();
        let error = init(&file, &keys, "root", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a directory"), "{error}");
        let error = init(&registry, &file, "root", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a directory"), "{error}");
        assert!(!registry.exists());

        // A dangling symbolic link is refused with a clear message, as the
        // last component of either path or anywhere inside it.
        #[cfg(unix)]
        {
            let dangling = temp.path().join("dangling");
            std::os::unix::fs::symlink(temp.path().join("absent"), &dangling).unwrap();
            let error = init(&dangling, &keys, "root", "repository")
                .unwrap_err()
                .to_string();
            assert!(error.contains("dangling"), "{error}");
            let error = init(&registry, &dangling, "root", "repository")
                .unwrap_err()
                .to_string();
            assert!(error.contains("dangling"), "{error}");
            assert!(!registry.exists());

            // a/dl/../keys with dl -> nowhere: the operating system refuses
            // that path (ENOENT), so it must not be silently read as a/keys.
            let linked = temp.path().join("linked");
            fs::create_dir(&linked).unwrap();
            std::os::unix::fs::symlink(linked.join("nowhere"), linked.join("dl")).unwrap();
            let error = init(
                &linked.join("reg"),
                &linked.join("dl/../keys"),
                "root",
                "repository",
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("dangling"), "{error}");
            assert!(!linked.join("reg").exists());
            assert!(!linked.join("keys").exists());

            // a/link/reg with link -> keys (not yet existing): the link is
            // dangling now, and creating the key directory would make it
            // live, putting the registry inside the key directory.
            let linked2 = temp.path().join("linked2");
            fs::create_dir(&linked2).unwrap();
            std::os::unix::fs::symlink(linked2.join("keys"), linked2.join("link")).unwrap();
            let error = init(
                &linked2.join("link/reg"),
                &linked2.join("keys"),
                "root",
                "repository",
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("dangling"), "{error}");
            assert!(!linked2.join("keys").exists());
            assert!(!linked2.join("reg").exists());
        }

        // A `..` after a missing component is resolved, not dropped:
        // existing/missing/../registry/keys is existing/registry/keys, inside
        // the registry, so the run is refused and nothing is created.
        fs::create_dir(temp.path().join("existing")).unwrap();
        let dotted_registry = temp.path().join("existing/registry");
        let dotted_keys = temp.path().join("existing/missing/../registry/keys");
        let error = init(&dotted_registry, &dotted_keys, "root", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("outside the registry"), "{error}");
        assert!(!temp.path().join("existing/missing").exists());
        assert!(!dotted_registry.exists());

        // A key directory inside the registry is refused before anything is
        // created, so a retry with a valid key directory succeeds.
        let error = init(&registry, &registry.join("keys"), "root", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("outside the registry"), "{error}");
        assert!(!registry.exists());
        init(&registry, &keys, "root", "repository").unwrap();
        assert!(registry.join(ROOT_PATH).is_file());
        assert!(keys.join("root.seed").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&keys).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // An already existing empty registry directory is used as it is.
        let preexisting = temp.path().join("preexisting");
        fs::create_dir(&preexisting).unwrap();
        let preexisting_keys = temp.path().join("preexisting-keys");
        init(&preexisting, &preexisting_keys, "root", "repository").unwrap();
        assert!(preexisting.join(ROOT_PATH).is_file());
        assert!(preexisting_keys.join("repository.seed").is_file());

        // An existing key directory keeps its permissions: not 0700 is refused
        // untouched (Unix), and a non-empty one is refused as well.
        let other = temp.path().join("other");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
            let error = init(&other, &keys, "root", "repository")
                .unwrap_err()
                .to_string();
            assert!(error.contains("0700"), "{error}");
            let mode = fs::metadata(&keys).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
            assert!(!other.exists());
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let error = init(&other, &keys, "root", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("not empty"), "{error}");
        assert!(!other.exists());

        // A failure after the keys were generated (an invalid root id fails
        // when root.json is written) removes only what the run created: the
        // directories it made are gone, a pre-existing key directory stays.
        let fourth = temp.path().join("fourth");
        let fresh = temp.path().join("fresh");
        let error = init(&fourth, &fresh, "Not A Valid Id", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid root"), "{error}");
        assert!(!fourth.exists());
        assert!(!fresh.exists());

        let kept = temp.path().join("kept");
        fs::create_dir(&kept).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&kept, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let fifth = temp.path().join("fifth");
        let error = init(&fifth, &kept, "Not A Valid Id", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid root"), "{error}");
        assert!(!fifth.exists());
        assert!(kept.is_dir());
        assert!(fs::read_dir(&kept).unwrap().next().is_none());

        // A pre-existing empty registry directory survives a failed run,
        // still empty; only the key directory this run made is removed.
        let kept_registry = temp.path().join("kept-registry");
        fs::create_dir(&kept_registry).unwrap();
        let kept_keys = temp.path().join("kept-keys");
        let error = init(&kept_registry, &kept_keys, "Not A Valid Id", "repository")
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid root"), "{error}");
        assert!(kept_registry.is_dir());
        assert!(fs::read_dir(&kept_registry).unwrap().next().is_none());
        assert!(!kept_keys.exists());
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_warns_when_a_created_path_cannot_be_removed() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("locked");
        fs::create_dir(&directory).unwrap();
        let file = directory.join("root.seed");
        fs::write(&file, b"seed").unwrap();
        // Without write permission on the parent, neither removal succeeds.
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o500)).unwrap();
        remove_created(&[file.clone(), directory.clone()]);
        assert!(file.exists());
        assert!(directory.exists());
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
