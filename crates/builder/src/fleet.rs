//! Sign and verify the files of a fleet source: the lists of the exact packages
//! that each group of devices must run. All operations work offline.
//!
//! The formats and the checks of the device live in
//! [`xila_package_manifest::fleet`] and [`xila_package_manager::fleet`].

use crate::{
    Result, invalid,
    key::{read_public_key, read_signing_key},
    manifest_error,
    registry::{self, RegistryCopy, RotationFile, read_bounded},
};
use getargs_derive::{GetArgs, Subcommand};
use miniserde::{Deserialize, Serialize, json};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use xila_package_manager::{
    fleet::Fleet,
    trust::{self, SignedRotation},
};
use xila_package_manifest::{
    Error, FLEET_FORMAT_VERSION, FLEET_KEY_ROTATION_DOMAIN, FLEET_LIST_DOMAIN,
    FLEET_LIST_FORMAT_VERSION, FleetConfiguration, FleetList, FleetPackage, FleetRegistry,
    MAX_FLEET_LIST_BYTES, MAX_MANIFEST_BYTES, PackageKey, SemanticVersion, Suite, SuitePublicKey,
    decode_fleet_list, decode_repository, encode_fleet_configuration, encode_fleet_list,
    fleet_list_path, fleet_rotation_path,
};
use xila_package_verification::MAX_SIGNATURE_BYTES;

/// The command verifies each suite, so its limit is the largest one.
const MAX_FILE_BYTES: usize = MAX_FLEET_LIST_BYTES + MAX_SIGNATURE_BYTES;

/// Arguments of the fleet command.
#[derive(Debug, GetArgs)]
pub struct FleetCommand<'a> {
    #[command(subcommand)]
    operation: Operation<'a>,
}

/// Subcommands of [`FleetCommand`].
#[derive(Debug, Subcommand)]
pub enum Operation<'a> {
    /// Sign the list of one group and write it to `<site>/1/<group>.list`. Show
    /// the difference from the previous list first.
    Sign {
        /// JSON file with the fleet, the group, the names and the versions.
        source: &'a str,
        /// Private seed or external signer file of the fleet key.
        seed: &'a str,
        /// Local directory of the fleet source.
        site: &'a str,
        /// Directory with the repository file `<name>.json` of each registry
        /// and a copy of its signed site in `<name>/`.
        #[arg(long)]
        registries: &'a str,
        /// Accept a lower version of a package than in the previous list.
        #[arg(long)]
        allow_older: bool,
        /// Show the difference and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Verify the changes of the fleet key and all the lists of a site, as a
    /// device would.
    Verify {
        /// Local directory of the fleet source.
        site: &'a str,
        /// Tagged public key that the devices accepted.
        public_key: &'a str,
        /// Also look for versions that a registry withdrew, and end with an error
        /// if there is one. Directory with the repository file `<name>.json` of
        /// each registry and a new copy of its signed site in `<name>/`.
        #[arg(long)]
        registries: Option<&'a str>,
    },
    /// Create the record of a change of the fleet key and sign it with the
    /// previous key. Publish it as `<site>/rotations/<generation>.json`.
    /// Before a change to a hybrid key, make sure that the firmware of each
    /// device has the Cargo feature `slh-dsa-sha2-128s`. Another device refuses
    /// the change, and continues to trust the previous key.
    Rotate {
        /// Name of the fleet.
        fleet: &'a str,
        /// Generation of the new key. The first key has generation 1.
        generation: u32,
        /// Private seed or external signer file of the previous fleet key.
        previous_seed: &'a str,
        /// Tagged public key of the new fleet key.
        new_public_key: &'a str,
        /// New record JSON file. The signature goes next to it.
        output: &'a str,
    },
    /// Verify the site, write `fleet.json` and `fleet.list` for a device, and
    /// show what the device will follow. Put the files in its storage image, or
    /// copy them to a device that runs. Never overwrites.
    Device {
        /// Local directory of the fleet source.
        site: &'a str,
        /// Group of the device.
        group: &'a str,
        /// HTTPS address of the fleet source.
        address: &'a str,
        /// Tagged public key of the fleet key.
        public_key: &'a str,
        /// Directory of the new files (created if absent).
        directory: &'a str,
        /// Approve the services of the listed packages. They start at each
        /// boot without a login.
        #[arg(long)]
        allow_services: bool,
        /// Restart the device after a change of a package with services.
        #[arg(long)]
        restart: bool,
    },
}

/// Run a fleet command.
pub fn execute(command: FleetCommand<'_>) -> Result<()> {
    match command.operation {
        Operation::Sign {
            source,
            seed,
            site,
            registries,
            allow_older,
            dry_run,
        } => {
            let options = Options {
                allow_older,
                dry_run,
            };
            sign(
                Path::new(source),
                Path::new(seed),
                Path::new(site),
                Path::new(registries),
                &options,
                |lines| lines.iter().for_each(|line| println!("{line}")),
            )
        }
        Operation::Verify {
            site,
            public_key,
            registries,
        } => {
            let lists = verify(Path::new(site), Path::new(public_key))?;
            for list in &lists {
                println!(
                    "{} {}: version {}, {} packages, {} names to remove, key generation {}",
                    list.fleet,
                    list.group,
                    list.version,
                    list.packages().count(),
                    list.remove.len(),
                    list.key_generation
                );
            }
            let Some(registries) = registries else {
                return Ok(());
            };
            let lines = withdrawn(&lists, Path::new(registries), registry::now()?)?;
            lines.iter().for_each(|line| println!("{line}"));
            if lines.is_empty() {
                println!("The registries withdrew no version of these lists");
                return Ok(());
            }
            let count = lines.len();
            Err(invalid(&format!("withdrawn versions in the lists: {count}")).into())
        }
        Operation::Rotate {
            fleet,
            generation,
            previous_seed,
            new_public_key,
            output,
        } => rotate(
            fleet,
            generation,
            Path::new(previous_seed),
            Path::new(new_public_key),
            Path::new(output),
        ),
        Operation::Device {
            site,
            group,
            address,
            public_key,
            directory,
            allow_services,
            restart,
        } => {
            let lines = device(
                Path::new(site),
                Path::new(public_key),
                Path::new(directory),
                |fleet, key| FleetConfiguration {
                    format_version: FLEET_FORMAT_VERSION,
                    address: address.trim_end_matches('/').into(),
                    fleet,
                    group: group.into(),
                    key,
                    allow_services,
                    restart,
                },
            )?;
            lines.iter().for_each(|line| println!("{line}"));
            Ok(())
        }
    }
}

#[derive(Default)]
struct Options {
    allow_older: bool,
    dry_run: bool,
}

/// The file that the owner writes: a list without the fields that the command
/// adds.
#[derive(Serialize, Deserialize)]
struct Source {
    fleet: String,
    group: String,
    registries: Vec<SourceRegistry>,
    remove: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct SourceRegistry {
    url: String,
    packages: Vec<SourcePackage>,
}

#[derive(Serialize, Deserialize)]
struct SourcePackage {
    name: String,
    version: String,
}

fn failure(path: &Path, message: &str) -> Box<dyn std::error::Error> {
    invalid(&format!("{}: {message}", path.display())).into()
}

fn read_source(path: &Path) -> Result<Source> {
    let bytes = read_bounded(path, MAX_MANIFEST_BYTES)?;
    let text = core::str::from_utf8(&bytes)?;
    let source: Source = json::from_str(text).map_err(|_| {
        failure(
            path,
            "expected JSON with fleet, group, registries and remove",
        )
    })?;
    // The decoder ignores an unknown field. Refuse it, because the owner could
    // expect an effect. A value prints its fields in the order of their names.
    let fields = |text: &str| json::from_str::<json::Value>(text).map(|value| format!("{value:?}"));
    if fields(text)? != fields(&json::to_string(&source))? {
        return Err(failure(path, "unknown field"));
    }
    Ok(source)
}

/// Read the generations of the key of `fleet` from the rotation records of a site.
/// The result starts at generation 1. It is empty without a record, because
/// the site then does not name the key.
fn read_keys(site: &Path, fleet: &str) -> Result<Vec<PackageKey>> {
    let mut keys: Vec<PackageKey> = Vec::new();
    for generation in (2..).take(registry::registry_files(site, "rotations")?.len()) {
        let path = site.join(fleet_rotation_path(generation));
        let file = RotationFile::read(&path).map_err(|error| failure(&path, &error.to_string()))?;
        if keys.is_empty() {
            keys.push(PackageKey {
                generation: 1,
                public_key: file.record.previous_key.clone(),
            });
        }
        let key = keys.last().expect("first key");
        let next = Fleet {
            name: fleet,
            group: "",
            key,
        }
        .next_key(key.generation, file.signed())
        .map_err(|error| failure(&path, &error.to_string()))?;
        if keys.iter().any(|key| key.public_key == next.public_key) {
            return Err(failure(&path, "a previous fleet key becomes the new key"));
        }
        keys.push(next);
    }
    Ok(keys)
}

/// The keys of a site. Without a rotation record, `public_key` is the first one.
fn keys_or_first(site: &Path, fleet: &str, public_key: &SuitePublicKey) -> Result<Vec<PackageKey>> {
    let mut keys = read_keys(site, fleet)?;
    if keys.is_empty() {
        keys.push(
            PackageKey::new(1, public_key)
                .map_err(|error| manifest_error("invalid suite of the fleet key", error))?,
        );
    }
    Ok(keys)
}

/// Verify the list file at `path` with one of `keys`, the newest first.
fn read_list(path: &Path, name: &str, group: &str, keys: &[PackageKey]) -> Result<FleetList> {
    let file = read_bounded(path, MAX_FILE_BYTES)?;
    use xila_package_manager::trust::Error;
    let mut result = Err(Error::InvalidSignature);
    for key in keys.iter().rev() {
        result = Fleet { name, group, key }.verify_list(&file, None);
        if result != Err(Error::InvalidSignature) {
            break;
        }
    }
    result.map_err(|error| failure(path, &error.to_string()))
}

fn encode_list(list: &FleetList) -> Result<String> {
    encode_fleet_list(list).map_err(|error| match error {
        Error::TooLarge => invalid(&format!(
            "the list has {} bytes, but a device accepts at most {MAX_FLEET_LIST_BYTES}: \
             remove some names",
            json::to_string(list).len()
        ))
        .into(),
        _ => invalid(
            "invalid list: check the fleet, each name, a name or an address that occurs two \
             times, a registry without packages, and the limit of 32 names",
        )
        .into(),
    })
}

/// Sign the list of `source`. Give the lines that describe its difference from
/// the previous list to `show` before the signature.
fn sign(
    source: &Path,
    seed: &Path,
    site: &Path,
    registries: &Path,
    options: &Options,
    show: impl FnOnce(&[String]),
) -> Result<()> {
    let source = read_source(source)?;
    let signer = read_signing_key(seed)?;
    let keys = keys_or_first(site, &source.fleet, &signer.public_key())?;
    let key = keys.last().expect("first key");
    if key.public_key_bytes() != Ok(signer.public_key()) {
        return Err(invalid(&format!(
            "the seed is not the one of the fleet key of generation {}",
            key.generation
        ))
        .into());
    }
    let path = site.join(
        fleet_list_path(&source.group)
            .map_err(|error| manifest_error("invalid group name", error))?,
    );
    let previous = path
        .try_exists()?
        .then(|| read_list(&path, &source.fleet, &source.group, &keys))
        .transpose()?;

    let now = registry::now()?;
    let mut list = FleetList {
        format_version: FLEET_LIST_FORMAT_VERSION,
        fleet: source.fleet,
        group: source.group,
        key_generation: key.generation,
        version: previous.as_ref().map_or(1, |list| list.version),
        registries: Vec::new(),
        remove: source.remove,
    };
    for registry in source.registries {
        let copy = open_registry(registries, &registry.url, now)?;
        let packages = registry
            .packages
            .into_iter()
            .map(|package| {
                Ok(FleetPackage {
                    archive_sha256: copy.entry(&package.name, &package.version)?.archive.sha256,
                    name: package.name,
                    version: package.version,
                })
            })
            .collect::<Result<_>>()?;
        list.registries.push(FleetRegistry {
            url: registry.url,
            packages,
        });
    }
    if previous.as_ref() == Some(&list) {
        show(&[format!(
            "No change: {} stays at version {}",
            list.group, list.version
        )]);
        return Ok(());
    }
    if previous.is_some() {
        list.version = list
            .version
            .checked_add(1)
            .ok_or_else(|| invalid("the previous list has the highest version"))?;
    }
    let document = encode_list(&list)?;
    show(&difference(previous.as_ref(), &list, options.allow_older)?);
    if options.dry_run {
        return Ok(());
    }

    let mut file = signer.sign_document(FLEET_LIST_DOMAIN, document.as_bytes())?;
    file.extend_from_slice(document.as_bytes());
    // Read the file as a device does, before it replaces the previous one.
    Fleet {
        name: &list.fleet,
        group: &list.group,
        key,
    }
    .verify_list(&file, None)
    .map_err(|error| failure(&path, &error.to_string()))?;
    fs::create_dir_all(path.parent().expect("a list is in a directory"))?;
    // Replace the previous list in one step.
    let temporary = path.with_extension("new");
    fs::write(&temporary, &file)?;
    fs::rename(&temporary, &path)?;
    Ok(())
}

/// Each package of `list`, with the address of its registry.
fn selected(list: &FleetList) -> impl Iterator<Item = (&str, &FleetPackage)> {
    list.registries.iter().flat_map(|registry| {
        let packages = registry.packages.iter();
        packages.map(|package| (registry.url.as_str(), package))
    })
}

/// Describe the changes from `previous` to `list`. Refuse an older version of a
/// package without `allow_older`.
fn difference(
    previous: Option<&FleetList>,
    list: &FleetList,
    allow_older: bool,
) -> Result<Vec<String>> {
    let mut lines = vec![match previous {
        // The owner can see an incorrect fleet name only here: no previous list
        // has it.
        None => format!(
            "{} {}: first list, version {}",
            list.fleet, list.group, list.version
        ),
        Some(previous) => format!(
            "{}: version {} to {}",
            list.group, previous.version, list.version
        ),
    }];
    for (url, package) in selected(list) {
        let FleetPackage { name, version, .. } = package;
        let old = previous.and_then(|list| selected(list).find(|(_, old)| old.name == *name));
        let Some((old_url, old)) = old else {
            lines.push(format!("+ {name} {version} from {url}"));
            continue;
        };
        if old.version != *version {
            let older = match (
                SemanticVersion::parse(&old.version),
                SemanticVersion::parse(version),
            ) {
                (Some(old), Some(new)) => new < old,
                // Without an order, the owner must decide.
                _ => true,
            };
            if older && !allow_older {
                return Err(invalid(&format!(
                    "{name} {version} is older than {}; use --allow-older to select it",
                    old.version
                ))
                .into());
            }
            let mark = if older {
                "older version"
            } else {
                "new version"
            };
            lines.push(format!("~ {name} {} to {version} ({mark})", old.version));
        } else if old.archive_sha256 != package.archive_sha256 {
            lines.push(format!("~ {name} {version} (another archive)"));
        }
        if old_url != url {
            lines.push(format!("~ {name} from {old_url} to {url}"));
        }
    }
    for name in &list.remove {
        if previous.is_none_or(|previous| !previous.remove.contains(name)) {
            lines.push(format!("- {name} (the devices remove it)"));
        }
    }
    let Some(previous) = previous else {
        return Ok(lines);
    };
    let names = previous.packages().map(|package| &package.name);
    for name in names.chain(&previous.remove) {
        if !list.packages().any(|package| package.name == *name) && !list.remove.contains(name) {
            lines.push(format!(
                "  {name} is not in the list any more (the devices do not change it)"
            ));
        }
    }
    if previous.key_generation != list.key_generation {
        lines.push(format!(
            "  key generation {} to {}",
            previous.key_generation, list.key_generation
        ));
    }
    if lines.len() == 1 {
        lines.push("  only the order changed".into());
    }
    Ok(lines)
}

/// Open the copy of the registry at `url`: the only repository file of
/// `directory` with this address, and the signed site beside it.
fn open_registry(directory: &Path, url: &str, now: u64) -> Result<RegistryCopy> {
    let mut found: Option<(PathBuf, _)> = None;
    for path in registry::sorted_entries(directory)? {
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let repository = decode_repository(&read_bounded(&path, MAX_MANIFEST_BYTES)?)
            .map_err(|_| failure(&path, "invalid repository file"))?;
        // A device refuses a list with such an address, because a second root
        // key could be used without notice.
        if repository.url == url && found.replace((path, repository)).is_some() {
            return Err(failure(
                directory,
                &format!("two repository files have the address {url}"),
            ));
        }
    }
    let (path, repository) = found.ok_or_else(|| {
        failure(
            directory,
            &format!("no repository file has the address {url:?}"),
        )
    })?;
    RegistryCopy::open(path.with_extension(""), &repository, now)
}

/// Verify each list of `site` with the newest fleet key. `public_key` must be
/// the first key or a key that a rotation record authorizes.
fn verify(site: &Path, public_key: &Path) -> Result<Vec<FleetList>> {
    Ok(verify_site(site, public_key)?.0)
}

/// Describe each version of `lists` that its registry withdrew, with the lists
/// that name it and the reason.
fn withdrawn(lists: &[FleetList], registries: &Path, now: u64) -> Result<Vec<String>> {
    // The groups with each version, for each registry.
    let mut addresses: BTreeMap<_, BTreeMap<_, Vec<&str>>> = BTreeMap::new();
    for list in lists {
        for (url, package) in selected(list) {
            let versions = addresses.entry(url).or_default();
            let version = (package.name.as_str(), package.version.as_str());
            versions.entry(version).or_default().push(&list.group);
        }
    }
    let mut lines = Vec::new();
    for (url, versions) in addresses {
        let copy = open_registry(registries, url, now)?;
        for ((name, version), groups) in versions {
            if let Some(reason) = copy.withdrawal(name, version)? {
                let groups = groups.join(", ");
                lines.push(format!(
                    "{name} {version} from {url} is withdrawn: {reason} (lists: {groups})"
                ));
            }
        }
    }
    Ok(lines)
}

/// [`verify`], with the newest fleet key.
fn verify_site(site: &Path, public_key: &Path) -> Result<(Vec<FleetList>, PackageKey)> {
    let public_key = read_public_key(public_key)?;
    let directory = site.join(FLEET_LIST_FORMAT_VERSION.to_string());
    let group = |path: PathBuf| {
        let group = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".list"))
            .filter(|_| fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_file()))
            .ok_or_else(|| failure(&path, "expected a file with the name <group>.list"))?
            .to_owned();
        Ok((path, group))
    };
    let files = registry::sorted_entries(&directory)?
        .into_iter()
        .map(group)
        .collect::<Result<Vec<_>>>()?;
    let (first, _) = files
        .first()
        .ok_or_else(|| failure(&directory, "no list"))?;
    // The signatures of all the records and lists then prove this name.
    let fleet = claimed_fleet(first)?;
    let keys = keys_or_first(site, &fleet, &public_key)?;
    if !keys
        .iter()
        .any(|key| key.public_key_bytes() == Ok(public_key))
    {
        return Err(invalid("the rotation records do not name this public key").into());
    }
    let key = keys.last().expect("first key");
    let lists = files
        .iter()
        .map(|(path, group)| read_list(path, &fleet, group, std::slice::from_ref(key)))
        .collect::<Result<_>>()?;
    Ok((lists, key.clone()))
}

/// Write the record of the change to `generation` of the key of `fleet`.
fn rotate(
    fleet: &str,
    generation: u32,
    previous_seed: &Path,
    new_public_key: &Path,
    output: &Path,
) -> Result<()> {
    let signer = read_signing_key(previous_seed)?;
    let (text, signature) = registry::signed_rotation(
        FLEET_KEY_ROTATION_DOMAIN,
        fleet,
        generation,
        &signer,
        new_public_key,
    )?;
    // Read the record as a device does. It refuses a change from a hybrid key
    // to an Ed25519 key.
    let previous =
        PackageKey::new(generation.saturating_sub(1), &signer.public_key()).map_err(|error| {
            manifest_error("invalid generation or suite of the previous key", error)
        })?;
    let record = SignedRotation {
        bytes: text.as_bytes(),
        signature: &signature,
    };
    Fleet {
        name: fleet,
        group: "",
        key: &previous,
    }
    .next_key(previous.generation, record)
    .map_err(|error| invalid(&format!("a device refuses this change: {error}")))?;
    if let Some(directory) = output.parent() {
        fs::create_dir_all(directory)?;
    }
    registry::write_signed(output, text.as_bytes(), &signature)
}

/// Verify `site`, then write the two files of a device of one group.
/// `configuration` gets the fleet and its newest key.
fn device(
    site: &Path,
    public_key: &Path,
    directory: &Path,
    configuration: impl FnOnce(String, PackageKey) -> FleetConfiguration,
) -> Result<Vec<String>> {
    let (lists, key) = verify_site(site, public_key)?;
    let configuration = configuration(lists[0].fleet.clone(), key);
    let text = encode_fleet_configuration(&configuration)
        .map_err(|_| invalid("invalid group or HTTPS address of the fleet source"))?;
    let path = site.join(
        fleet_list_path(&configuration.group)
            .map_err(|error| manifest_error("invalid group name", error))?,
    );
    let accepted = lists
        .iter()
        .find(|list| list.group == configuration.group)
        .ok_or_else(|| failure(&path, "the site has no list of this group"))?;
    let lines = enrolment(&configuration, accepted)?;
    let list = read_bounded(&path, MAX_FILE_BYTES)?;
    fs::create_dir_all(directory)?;
    let output = directory.join("fleet.json");
    registry::write_new_file(&output, text.as_bytes())?;
    if let Err(error) = registry::write_new_file(&directory.join("fleet.list"), &list) {
        fs::remove_file(output)?;
        return Err(error);
    }
    Ok(lines)
}

/// What a device with `configuration` and `list` follows. The device asks no
/// question, so the owner sees this on the computer.
fn enrolment(configuration: &FleetConfiguration, list: &FleetList) -> Result<Vec<String>> {
    let key = configuration
        .key
        .public_key_bytes()
        .map_err(|error| manifest_error("invalid fleet key", error))?;
    let mut lines = vec![
        format!("Fleet {}, group {}", list.fleet, list.group),
        format!("Address {}", configuration.address),
        format!(
            "Fleet key {}, generation {}",
            trust::fingerprint(&key),
            list.key_generation
        ),
        format!("List version {}", list.version),
    ];
    for (url, package) in selected(list) {
        lines.push(format!(
            "Install {} {} from {url}",
            package.name, package.version
        ));
    }
    lines.extend(list.remove.iter().map(|name| format!("Remove {name}")));
    if configuration.allow_services {
        lines.push("The services of the listed packages are approved.".into());
    }
    if configuration.restart {
        lines.push("The device can restart after a change of a service.".into());
    }
    lines.push("The owner of the fleet key can select the programs of this device.".into());
    Ok(lines)
}

/// The fleet name of a list file before its verification.
fn claimed_fleet(path: &Path) -> Result<String> {
    let file = read_bounded(path, MAX_FILE_BYTES)?;
    file.first()
        .and_then(|suite| Suite::from_byte(*suite).ok()?.signature_bytes().ok())
        .and_then(|length| decode_fleet_list(file.get(length..)?).ok())
        .map(|list| list.fleet)
        .ok_or_else(|| failure(path, "invalid fleet list"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key;
    use xila_package_manifest::{
        Archive, REGISTRY_FORMAT_VERSION, RegistryEntry, SuitePolicy, XilaVersion,
        encode_registry_entry,
    };

    const URL: &str = "https://registry.example.com";
    const VERSIONS: [&str; 3] = ["1.0.0", "1.1.0", "1.10.0"];

    /// A fleet source, the fleet key and the copy of one registry.
    struct Owner {
        _directory: tempfile::TempDir,
        root: PathBuf,
    }

    impl Owner {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let owner = Self {
                root: directory.path().into(),
                _directory: directory,
            };
            owner.new_key("fleet");
            owner.add_registry("main", URL);
            owner
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        fn new_key(&self, name: &str) {
            key::generate(
                &self.path(&format!("{name}.seed")),
                &self.path(&format!("{name}.pub")),
                Suite::Ed25519,
            )
            .unwrap();
        }

        /// Publish a registry with the packages `gateway` and `clock`, and copy
        /// it to `registries/<name>/`.
        fn add_registry(&self, name: &str, url: &str) {
            let source = self.path(&format!("source-{name}"));
            registry::init(
                &source,
                &self.path(&format!("keys-{name}")),
                "root",
                "repository",
                Suite::Ed25519,
                SuitePolicy::Ed25519,
            )
            .unwrap();
            for (package, seed) in [("gateway", 41), ("clock", 42)] {
                let directory = source.join("packages/com/example").join(package);
                fs::create_dir_all(&directory).unwrap();
                let public_key = key::SigningKey::from_seed(Suite::Ed25519, &[seed; 32])
                    .unwrap()
                    .public_key();
                for (index, version) in VERSIONS.iter().enumerate() {
                    let entry = RegistryEntry {
                        schema: None,
                        format_version: REGISTRY_FORMAT_VERSION,
                        name: format!("com.example.{package}"),
                        version: (*version).into(),
                        target: "wasm32-wasip1".into(),
                        xila_version: XilaVersion::new(0, 1),
                        capabilities: vec![],
                        metadata: None,
                        package_key: PackageKey::new(1, &public_key).unwrap(),
                        archive: Archive {
                            url: format!("{url}/{package}-{version}.xpk"),
                            sha256: index.to_string().repeat(64),
                            size: 10,
                        },
                    };
                    fs::write(
                        directory.join(format!("{version}.json")),
                        encode_registry_entry(&entry).unwrap(),
                    )
                    .unwrap();
                }
            }
            self.publish(name, None, 30);
            self.configure(name, url);
        }

        fn publish(&self, name: &str, version: Option<u64>, days: u64) {
            let registries = self.path("registries");
            fs::create_dir_all(&registries).unwrap();
            let site = registries.join(name);
            if site.exists() {
                fs::remove_dir_all(&site).unwrap();
            }
            registry::sign(
                &self.path(&format!("source-{name}")),
                &self.path(&format!("source-{name}/root.pub")),
                &self.path(&format!("keys-{name}/repository.seed")),
                &site,
                version,
                days,
            )
            .unwrap();
        }

        /// Write the repository file of a device for the registry `name`.
        fn configure(&self, name: &str, url: &str) {
            let source = self.path(&format!("source-{name}"));
            registry::repository(
                name,
                url,
                &source.join("root.json"),
                &source.join("root.pub"),
                &self.path("registries"),
            )
            .unwrap();
        }

        fn sign_with(&self, seed: &str, source: &str, options: &Options) -> Result<Vec<String>> {
            let mut shown = Vec::new();
            self.sign_and_show(seed, source, options, |lines| shown = lines.to_vec())?;
            Ok(shown)
        }

        fn sign_and_show(
            &self,
            seed: &str,
            source: &str,
            options: &Options,
            show: impl FnOnce(&[String]),
        ) -> Result<()> {
            let path = self.path("source.json");
            fs::write(&path, source).unwrap();
            sign(
                &path,
                &self.path(&format!("{seed}.seed")),
                &self.path("site"),
                &self.path("registries"),
                options,
                show,
            )
        }

        fn sign(&self, source: &str) -> Result<Vec<String>> {
            self.sign_with("fleet", source, &Options::default())
        }

        /// The only list of the site.
        fn signed(&self) -> FleetList {
            let [list] = self.verify("fleet").unwrap().try_into().unwrap();
            list
        }

        fn verify(&self, key: &str) -> Result<Vec<FleetList>> {
            verify(&self.path("site"), &self.path(&format!("{key}.pub")))
        }

        fn list(&self) -> PathBuf {
            self.path("site/1/north.list")
        }
    }

    fn source(group: &str, gateway: &str, remove: &str) -> String {
        format!(
            r#"{{
  "fleet": "com.example.greenhouses",
  "group": "{group}",
  "registries": [
    {{ "url": "{URL}", "packages": [{{ "name": "com.example.gateway", "version": "{gateway}" }}] }}
  ],
  "remove": [{remove}]
}}"#
        )
    }

    fn message<T: std::fmt::Debug>(result: Result<T>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn signs_the_next_version_of_a_list() {
        let owner = Owner::new();
        assert_eq!(
            owner.sign(&source("north", "1.1.0", "")).unwrap(),
            [
                "com.example.greenhouses north: first list, version 1",
                "+ com.example.gateway 1.1.0 from https://registry.example.com"
            ]
        );
        let list = owner.signed();
        assert_eq!(list.version, 1);
        // The digest comes from the verified entry of the registry.
        let package = list.packages().next().unwrap();
        assert_eq!(package.archive_sha256, "1".repeat(64));

        let first = fs::read(owner.list()).unwrap();
        assert_eq!(
            owner.sign(&source("north", "1.1.0", "")).unwrap(),
            ["No change: north stays at version 1"]
        );
        let next = source("north", "1.10.0", r#""com.example.old""#);
        let dry_run = Options {
            dry_run: true,
            ..Options::default()
        };
        let lines = [
            "north: version 1 to 2",
            "~ com.example.gateway 1.1.0 to 1.10.0 (new version)",
            "- com.example.old (the devices remove it)",
        ];
        assert_eq!(owner.sign_with("fleet", &next, &dry_run).unwrap(), lines);
        assert_eq!(fs::read(owner.list()).unwrap(), first);
        // The same through the command line.
        let text = |name: &str| owner.path(name).to_str().unwrap().to_owned();
        let (source, seed) = (text("source.json"), text("fleet.seed"));
        let (site, registries) = (text("site"), text("registries"));
        let arguments = [
            "fleet",
            "sign",
            &source,
            &seed,
            &site,
            "--registries",
            &registries,
        ];
        crate::run(arguments.into_iter()).unwrap();
        assert_eq!(owner.signed().version, 2);
    }

    /// A person can prepare the source for the owner, so the owner must see each
    /// change before the signature.
    #[test]
    fn shows_each_kind_of_change() {
        const OTHER: &str = "https://other.example.com";
        let owner = Owner::new();
        owner.add_registry("other", OTHER);
        let source = |registries: &[(&str, &[&str])], remove: &str| {
            let registries: Vec<_> = registries
                .iter()
                .map(|(url, names)| {
                    let packages: Vec<_> = names
                        .iter()
                        .map(|name| format!(r#"{{"name":"com.example.{name}","version":"1.0.0"}}"#))
                        .collect();
                    format!(r#"{{"url":"{url}","packages":[{}]}}"#, packages.join(","))
                })
                .collect();
            let registries = registries.join(",");
            format!(
                r#"{{"fleet":"com.example.greenhouses","group":"north","registries":[{registries}],"remove":[{remove}]}}"#
            )
        };
        let steps: [(String, &[&str]); 4] = [
            (
                source(&[(URL, &["gateway", "clock"])], r#""com.example.old""#),
                &[
                    "com.example.greenhouses north: first list, version 1",
                    "+ com.example.gateway 1.0.0 from https://registry.example.com",
                    "+ com.example.clock 1.0.0 from https://registry.example.com",
                    "- com.example.old (the devices remove it)",
                ],
            ),
            (
                source(&[(URL, &["clock", "gateway"])], r#""com.example.old""#),
                &["north: version 1 to 2", "  only the order changed"],
            ),
            // The version and the digest are the same in the two registries.
            (
                source(&[(URL, &["clock"]), (OTHER, &["gateway"])], ""),
                &[
                    "north: version 2 to 3",
                    "~ com.example.gateway from https://registry.example.com to https://other.example.com",
                    "  com.example.old is not in the list any more (the devices do not change it)",
                ],
            ),
            (
                source(&[(OTHER, &["gateway"])], ""),
                &[
                    "north: version 3 to 4",
                    "  com.example.clock is not in the list any more (the devices do not change it)",
                ],
            ),
        ];
        for (source, lines) in steps {
            assert_eq!(owner.sign(&source).unwrap(), lines);
        }

        // A registry never changes a published archive. If it does, show it.
        let list = owner.signed();
        let mut other = list.clone();
        other.registries[0].packages[0].archive_sha256 = "f".repeat(64);
        assert_eq!(
            difference(Some(&list), &other, false).unwrap()[1],
            "~ com.example.gateway 1.0.0 (another archive)"
        );
    }

    #[test]
    fn refuses_a_previous_list_that_is_not_of_this_group_and_key() {
        let owner = Owner::new();
        let north = source("north", "1.0.0", "");
        owner.sign(&north).unwrap();
        owner.new_key("other");
        assert!(
            message(owner.sign_with("other", &north, &Options::default()))
                .contains("not made by a trusted key")
        );
        owner.sign(&source("south", "1.0.0", "")).unwrap();
        fs::copy(owner.path("site/1/south.list"), owner.list()).unwrap();
        assert!(message(owner.sign(&north)).contains("another fleet, group"));
        let mut changed = fs::read(owner.list()).unwrap();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(owner.list(), changed).unwrap();
        assert!(owner.sign(&north).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn signs_with_an_external_program() {
        let owner = Owner::new();
        let north = source("north", "1.0.0", "");
        owner.sign(&north).unwrap();
        let signed = fs::read(owner.list()).unwrap();
        // The program gives the known signature, without the suite byte.
        fs::write(owner.path("signature"), &signed[1..65]).unwrap();
        fs::rename(owner.path("site"), owner.path("site-of-the-seed")).unwrap();
        let program = |script: &str| {
            let key = read_public_key(&owner.path("fleet.pub")).unwrap();
            let text = format!(
                r#"{{"format":"XILA-SIGNER-V1","public_key":"{}","command":["sh","-c","cat > /dev/null; {script}","sh","{}"]}}"#,
                xila_package_manifest::encode_public_key(&key),
                owner.path("signature").display()
            );
            fs::write(owner.path("external.seed"), text).unwrap();
        };
        let sign = |source: &str| owner.sign_with("external", source, &Options::default());
        program("cat $1");
        sign(&north).unwrap();
        assert_eq!(fs::read(owner.list()).unwrap(), signed);
        // The signature of another document, then a program that fails.
        let next = source("north", "1.1.0", "");
        assert!(message(sign(&next)).contains("does not verify"));
        program("exit 1");
        // The owner sees the difference before the program starts.
        let mut shown = Vec::new();
        let result = owner.sign_and_show("external", &next, &Options::default(), |lines| {
            assert_eq!(fs::read(owner.list()).unwrap(), signed);
            shown = lines.to_vec();
        });
        assert!(message(result).contains("external signer"));
        assert_eq!(shown[0], "north: version 1 to 2");
        assert_eq!(shown.len(), 2);
        assert_eq!(fs::read(owner.list()).unwrap(), signed);
        // The two cases that sign nothing do not start the program.
        sign(&north).unwrap();
        let dry_run = Options {
            dry_run: true,
            ..Options::default()
        };
        owner.sign_with("external", &next, &dry_run).unwrap();
    }

    #[test]
    fn a_lower_version_needs_the_option() {
        let owner = Owner::new();
        // 1.10.0 is higher than 1.1.0: the comparison is not the one of texts.
        owner.sign(&source("north", "1.10.0", "")).unwrap();
        let signed = fs::read(owner.list()).unwrap();
        let older = source("north", "1.1.0", "");
        assert!(message(owner.sign(&older)).contains("--allow-older"));
        assert_eq!(fs::read(owner.list()).unwrap(), signed);
        let options = Options {
            allow_older: true,
            ..Options::default()
        };
        assert_eq!(
            owner.sign_with("fleet", &older, &options).unwrap()[1],
            "~ com.example.gateway 1.10.0 to 1.1.0 (older version)"
        );
    }

    #[test]
    fn gives_the_length_of_a_list_that_is_too_long() {
        let package = |index: usize| FleetPackage {
            name: format!("com.example.{}{index}", "a".repeat(60)),
            version: "1.0.0".into(),
            archive_sha256: "a".repeat(64),
        };
        let mut list = FleetList {
            format_version: FLEET_LIST_FORMAT_VERSION,
            fleet: "com.example.greenhouses".into(),
            group: "north".into(),
            key_generation: 1,
            version: 1,
            registries: vec![FleetRegistry {
                url: URL.into(),
                packages: (0..10).map(package).collect(),
            }],
            remove: vec![],
        };
        assert!(encode_list(&list).is_ok());
        // Fewer than 32 names, but too many bytes.
        list.registries[0].packages = (0..28).map(package).collect();
        let error = message(encode_list(&list));
        let length = json::to_string(&list).len();
        assert!(error.contains(&format!("has {length} bytes")), "{error}");
        assert!(error.contains("at most 4096"), "{error}");
    }

    #[test]
    fn refuses_a_source_that_the_registries_do_not_confirm() {
        let owner = Owner::new();
        let sign = |text: String| message(owner.sign(&text));
        assert!(sign(source("north", "2.0.0", "")).contains("does not list"));
        // A control character of the source does not reach the terminal.
        let escape = sign(source("north", r"2\u001b[2J", ""));
        assert!(escape.contains("does not list") && !escape.contains('\u{1b}'));
        let valid = source("north", "1.0.0", "");
        assert!(
            sign(valid.replace(URL, "https://other.example.com"))
                .contains("no repository file has the address")
        );
        assert!(sign(valid.replace("\"remove\"", "\"removed\"")).contains("expected JSON"));
        assert!(
            sign(valid.replace("\"remove\"", "\"expires\": 1, \"remove\""))
                .contains("unknown field")
        );
        assert!(sign(source("../north", "1.0.0", "")).contains("invalid group name"));
        // The same name to install and to remove.
        assert!(
            sign(source("north", "1.0.0", r#""com.example.gateway""#)).contains("invalid list")
        );
        assert!(!owner.path("site").exists());

        // A withdrawn version stays in the index. The devices refuse it.
        let registry = owner.path("source-main");
        registry::withdraw(
            &registry,
            "com.example.gateway",
            "1.0.0",
            Some("wrong target"),
            false,
        )
        .unwrap();
        owner.publish("main", None, 30);
        assert!(sign(valid.clone()).contains("withdrawn"));
        assert!(!owner.path("site").exists());

        // A second registry with the same address and its own root key.
        owner.add_registry("second", URL);
        assert!(sign(valid.clone()).contains("two repository files"));
    }

    #[test]
    fn refuses_a_registry_copy_that_its_root_key_did_not_sign() {
        let owner = Owner::new();
        let text = source("north", "1.0.0", "");
        let sign = || message(owner.sign(&text));
        let site = owner.path("registries/main");
        let change = |name: &str, position: usize| {
            let path = site.join(name);
            let mut bytes = fs::read(&path).unwrap();
            bytes[position] ^= 1;
            fs::write(&path, bytes).unwrap();
        };
        let entry = "packages/com/example/gateway/1.0.0.json";
        change(entry, 40);
        assert!(sign().contains("not listed in the index"));
        change(entry, 40);
        change("index.json.sig", 10);
        assert!(sign().contains("index.json"));
        // An index that expired in 1970.
        owner.publish("main", Some(1), 1);
        assert!(sign().contains("expired"));
        // The files of a registry with another root key.
        owner.add_registry("other", "https://other.example.com");
        fs::rename(&site, owner.path("registries/previous")).unwrap();
        fs::rename(owner.path("registries/other"), &site).unwrap();
        // The repository file has the version of the present root. A device then
        // does not read `roots/`, so its absence must not change the error.
        fs::remove_dir_all(site.join("roots")).unwrap();
        let error = sign();
        assert!(error.contains("root.json"), "{error}");
        assert!(error.contains("not made by a trusted key"), "{error}");
        assert!(!owner.path("site").exists());
    }

    /// The repository file names the first root key, and the registry has the
    /// third root version.
    #[test]
    fn follows_the_published_root_versions_of_a_registry() {
        let owner = Owner::new();
        let registry = owner.path("source-main");
        owner.new_key("root-next");
        let write_root = |seed: &Path, next: Option<&Path>, version: u64| {
            let previous = registry.join(format!("roots/{}.json", version - 1));
            fs::create_dir_all(previous.parent().unwrap()).unwrap();
            for suffix in ["", ".sig"] {
                let from = registry.join(format!("root.json{suffix}"));
                let to = registry.join(format!("roots/{}.json{suffix}", version - 1));
                fs::rename(from, to).unwrap();
            }
            registry::root(
                (seed, if next.is_some() { "root" } else { "root-next" }),
                next.map(|key| (key, "root-next")),
                (&owner.path("keys-main/repository.pub"), "repository"),
                None,
                version,
                &registry.join("root.json"),
                SuitePolicy::Ed25519,
            )
            .unwrap();
        };
        let next_public = owner.path("root-next.pub");
        write_root(&owner.path("keys-main/root.seed"), Some(&next_public), 2);
        write_root(&owner.path("root-next.seed"), None, 3);
        fs::copy(&next_public, registry.join("root.pub")).unwrap();
        owner.publish("main", None, 30);

        let text = source("north", "1.0.0", "");
        assert_eq!(owner.sign(&text).unwrap().len(), 2);
        // Without the version that names the two keys, the chain is not complete.
        fs::remove_file(owner.path("registries/main/roots/2.json")).unwrap();
        assert!(message(owner.sign(&text)).contains("2.json"));
    }

    #[test]
    fn verify_refuses_a_changed_or_moved_list() {
        let owner = Owner::new();
        owner.sign(&source("north", "1.0.0", "")).unwrap();
        owner.sign(&source("south", "1.1.0", "")).unwrap();
        assert_eq!(owner.verify("fleet").unwrap().len(), 2);

        owner.new_key("other");
        assert!(message(owner.verify("other")).contains("not made by a trusted key"));
        assert!(
            message(owner.sign_with("other", &source("north", "1.1.0", ""), &Options::default()))
                .contains("not made by a trusted key")
        );

        let north = fs::read(owner.list()).unwrap();
        fs::copy(owner.path("site/1/south.list"), owner.list()).unwrap();
        assert!(message(owner.verify("fleet")).contains("another fleet, group"));
        let mut changed = north.clone();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(owner.list(), changed).unwrap();
        assert!(owner.verify("fleet").is_err());
        fs::write(owner.list(), north).unwrap();
        fs::write(owner.path("site/1/index.html"), "").unwrap();
        assert!(message(owner.verify("fleet")).contains("<group>.list"));
    }

    #[test]
    fn verify_reports_the_withdrawn_versions() {
        const OTHER: &str = "https://other.example.com";
        let owner = Owner::new();
        owner.add_registry("other", OTHER);
        let north = source("north", "1.0.0", "");
        let second = format!(
            r#"{{ "url": "{OTHER}", "packages": [{{ "name": "com.example.clock", "version": "1.1.0" }}] }}"#
        );
        owner.sign(&north).unwrap();
        owner.sign(&source("south", "1.1.0", "")).unwrap();
        let west = source("west", "1.0.0", "").replace("] }\n", &format!("] }}, {second}\n"));
        owner.sign(&west).unwrap();

        let text = |name: &str| owner.path(name).to_str().unwrap().to_owned();
        let (site, key, registries) = (text("site"), text("fleet.pub"), text("registries"));
        let verify = |options: &[&str]| {
            let arguments = ["fleet", "verify", &site, &key];
            crate::run(arguments.into_iter().chain(options.iter().copied()))
        };
        let with_registries = ["--registries", registries.as_str()];
        verify(&with_registries).unwrap();

        let withdraw = |registry: &str, name: &str, version: &str, reason: &str| {
            let source = owner.path(&format!("source-{registry}"));
            registry::withdraw(&source, name, version, Some(reason), false).unwrap();
            owner.publish(registry, None, 30);
        };
        withdraw("main", "com.example.gateway", "1.0.0", "unsafe parser");
        // No list names this version.
        withdraw("main", "com.example.gateway", "1.10.0", "wrong target");
        withdraw("other", "com.example.clock", "1.1.0", "wrong time");
        let lists = owner.verify("fleet").unwrap();
        let find = |now: u64| withdrawn(&lists, &owner.path("registries"), now);
        let now = registry::now().unwrap();
        assert_eq!(
            find(now).unwrap(),
            [
                format!(
                    "com.example.clock 1.1.0 from {OTHER} is withdrawn: wrong time (lists: west)"
                ),
                format!(
                    "com.example.gateway 1.0.0 from {URL} is withdrawn: unsafe parser (lists: north, west)"
                ),
            ]
        );
        assert!(message(verify(&with_registries)).contains("withdrawn versions in the lists: 2"));
        // Without the option, the command reads no registry.
        verify(&[]).unwrap();

        // An old copy cannot show a new withdrawal.
        assert!(message(find(now + 31 * 86_400)).contains("expired"));
        let entry = "source-main/packages/com/example/gateway/1.1.0.json";
        fs::remove_file(owner.path(entry)).unwrap();
        owner.publish("main", None, 30);
        assert!(message(find(now)).contains("does not list"));
        fs::remove_file(owner.path("registries/main.json")).unwrap();
        assert!(message(verify(&with_registries)).contains("no repository file has the address"));
    }

    /// Write the record of the change from the key `previous` to the key `next`.
    fn change_key(owner: &Owner, generation: u32, previous: &str, next: &str) -> Result<()> {
        rotate(
            "com.example.greenhouses",
            generation,
            &owner.path(&format!("{previous}.seed")),
            &owner.path(&format!("{next}.pub")),
            &owner.path(&format!("prepared/{generation}.json")),
        )
    }

    #[test]
    fn a_prepared_record_moves_a_site_to_the_spare_key() {
        let owner = Owner::new();
        owner.new_key("spare");
        change_key(&owner, 2, "fleet", "spare").unwrap();
        let options = Options::default();
        let north = source("north", "1.0.0", "");
        owner.sign(&north).unwrap();
        owner.sign(&source("south", "1.0.0", "")).unwrap();

        // The spare key signs nothing before the record is published.
        assert!(owner.sign_with("spare", &north, &options).is_err());
        fs::rename(owner.path("prepared"), owner.path("site/rotations")).unwrap();
        // The site is not complete before the spare key signs each list.
        assert!(message(owner.verify("fleet")).contains("north.list"));
        assert!(message(owner.sign(&north)).contains("generation 2"));
        // The content does not change, but the generation of the key does.
        owner.sign_with("spare", &north, &options).unwrap();
        assert!(message(owner.verify("fleet")).contains("south.list"));
        owner
            .sign_with("spare", &source("south", "1.1.0", ""), &options)
            .unwrap();
        for key in ["fleet", "spare"] {
            let lists = owner.verify(key).unwrap();
            assert!(
                lists
                    .iter()
                    .all(|list| list.version == 2 && list.key_generation == 2)
            );
        }
        owner.new_key("other");
        assert!(message(owner.verify("other")).contains("do not name this public key"));

        // A device that has the first key follows the published files.
        let first =
            PackageKey::new(1, &read_public_key(&owner.path("fleet.pub")).unwrap()).unwrap();
        let fleet = |key| Fleet {
            name: "com.example.greenhouses",
            group: "north",
            key,
        };
        let list = fs::read(owner.list()).unwrap();
        assert!(fleet(&first).verify_list(&list, None).is_err());
        let record = RotationFile::read(&owner.path("site/rotations/2.json")).unwrap();
        let second = fleet(&first).next_key(1, record.signed()).unwrap();
        assert!(fleet(&second).verify_list(&list, None).is_ok());
    }

    #[test]
    fn a_fleet_key_changes_to_the_hybrid_suite_but_not_back() {
        let owner = Owner::new();
        let text = |name: &str| owner.path(name).to_str().unwrap().to_owned();
        let (hybrid_seed, hybrid) = (text("hybrid.seed"), text("hybrid.pub"));
        key::generate(
            hybrid_seed.as_ref(),
            hybrid.as_ref(),
            Suite::Ed25519SlhDsaSha2_128s,
        )
        .unwrap();
        let (seed, public) = (text("fleet.seed"), text("fleet.pub"));
        let rotate = |generation, seed: &str, public: &str| {
            let output = text(&format!("site/rotations/{generation}.json"));
            let fleet = "com.example.greenhouses";
            crate::run(["fleet", "rotate", fleet, generation, seed, public, &output].into_iter())
        };
        rotate("2", &seed, &hybrid).unwrap();
        assert!(message(rotate("3", &hybrid_seed, &public)).contains("a device refuses"));
        assert!(!owner.path("site/rotations/3.json").exists());

        let north = source("north", "1.0.0", "");
        owner
            .sign_with("hybrid", &north, &Options::default())
            .unwrap();
        let file = fs::read(owner.list()).unwrap();
        assert_eq!(file[0], Suite::Ed25519SlhDsaSha2_128s as u8);
        let site = text("site");
        for key in [&public, &hybrid] {
            crate::run(["fleet", "verify", &site, key].into_iter()).unwrap();
        }
    }

    #[test]
    fn refuses_a_site_with_an_incorrect_key_history() {
        let owner = Owner::new();
        owner.new_key("spare");
        let options = Options::default();
        for generation in [0, 1] {
            assert!(change_key(&owner, generation, "fleet", "spare").is_err());
        }
        assert!(!owner.path("prepared").exists());
        change_key(&owner, 2, "fleet", "spare").unwrap();
        change_key(&owner, 3, "spare", "fleet").unwrap();
        fs::rename(owner.path("prepared"), owner.path("site-records")).unwrap();
        fs::create_dir_all(owner.path("site")).unwrap();
        fs::rename(owner.path("site-records"), owner.path("site/rotations")).unwrap();
        let north = source("north", "1.0.0", "");
        assert!(message(owner.sign(&north)).contains("a previous fleet key"));
        // Without generation 2, a device with the first key stops there.
        for suffix in ["", ".sig"] {
            fs::remove_file(owner.path(&format!("site/rotations/2.json{suffix}"))).unwrap();
        }
        assert!(message(owner.sign(&north)).contains("2.json"));
        // A record of a package key with the same name.
        fs::remove_dir_all(owner.path("site/rotations")).unwrap();
        fs::create_dir_all(owner.path("site/rotations")).unwrap();
        registry::rotate(
            "com.example.greenhouses",
            2,
            &owner.path("fleet.seed"),
            &owner.path("spare.pub"),
            &owner.path("site/rotations/2.json"),
        )
        .unwrap();
        assert!(
            message(owner.sign_with("spare", &north, &options))
                .contains("not made by a trusted key")
        );
    }

    #[test]
    fn writes_the_files_of_a_device() {
        let owner = Owner::new();
        owner.sign(&source("north", "1.0.0", "")).unwrap();
        let text = |name: &str| owner.path(name).to_str().unwrap().to_owned();
        let (site, key, image) = (text("site"), text("fleet.pub"), text("image"));
        let device = |group: &str, address: &str| {
            let arguments = [
                "fleet",
                "device",
                &site,
                group,
                address,
                &key,
                &image,
                "--allow-services",
            ];
            crate::run(arguments.into_iter())
        };
        assert!(device("south", "https://fleet.example.com").is_err());
        assert!(device("north", "http://fleet.example.com").is_err());
        assert!(!owner.path("image").exists());
        device("north", "https://fleet.example.com/").unwrap();
        let configuration = xila_package_manifest::decode_fleet_configuration(
            &fs::read(owner.path("image/fleet.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(configuration.address, "https://fleet.example.com");
        assert!(configuration.allow_services && !configuration.restart);
        assert_eq!(configuration.group, "north");
        // The device has a floor before its first connection.
        let fleet = Fleet {
            name: &configuration.fleet,
            group: &configuration.group,
            key: &configuration.key,
        };
        let saved = fs::read(owner.path("image/fleet.list")).unwrap();
        assert!(fleet.floor(saved).is_ok());
        assert!(device("north", "https://fleet.example.com").is_err());
    }

    #[test]
    fn shows_what_a_device_will_follow() {
        let owner = Owner::new();
        owner
            .sign(&source("north", "1.0.0", "\"com.example.old\""))
            .unwrap();
        let show = |output: &str, approved: bool| {
            super::device(
                &owner.path("site"),
                &owner.path("fleet.pub"),
                &owner.path(output),
                |fleet, key| FleetConfiguration {
                    format_version: FLEET_FORMAT_VERSION,
                    address: "https://fleet.example.com".into(),
                    fleet,
                    group: "north".into(),
                    key,
                    allow_services: approved,
                    restart: approved,
                },
            )
            .unwrap()
            .join("\n")
        };
        let text = show("image", false);
        for expected in [
            ", group north\nAddress https://fleet.example.com\nFleet key ",
            ", generation 1\nList version 1\nInstall ",
            &format!(" 1.0.0 from {URL}\n"),
            "\nRemove com.example.old\nThe owner of the fleet key can select the programs",
        ] {
            assert!(text.contains(expected), "{expected}: {text}");
        }
        let text = show("approved", true);
        assert!(
            text.contains("are approved.\nThe device can restart"),
            "{text}"
        );
    }
}
