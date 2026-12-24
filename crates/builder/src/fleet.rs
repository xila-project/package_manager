//! Sign the files of a fleet source: the lists of the exact packages
//! that each group of devices must run. All operations work offline.
//!
//! The formats and the checks of the device live in
//! [`xila_package_manifest::fleet`] and [`xila_package_manager::fleet`].

use crate::{
    Result, invalid,
    key::read_signing_key,
    manifest_error,
    registry::{self, RegistryCopy, read_bounded},
};
use getargs_derive::{GetArgs, Subcommand};
use miniserde::{Deserialize, Serialize, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
use xila_package_manager::fleet::Fleet;
use xila_package_manifest::{
    Error, FLEET_LIST_DOMAIN, FLEET_LIST_FORMAT_VERSION, FleetList, FleetPackage, FleetRegistry,
    MAX_FLEET_LIST_BYTES, MAX_MANIFEST_BYTES, PackageKey, SemanticVersion, decode_repository,
    encode_fleet_list, fleet_list_path,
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

/// Verify the list file at `path` as a device with `key` does.
fn read_list(path: &Path, name: &str, group: &str, key: &PackageKey) -> Result<FleetList> {
    let file = read_bounded(path, MAX_FILE_BYTES)?;
    Fleet { name, group, key }
        .verify_list(&file, None)
        .map_err(|error| failure(path, &error.to_string()))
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
    let key = &PackageKey::new(1, &signer.public_key())
        .map_err(|error| manifest_error("invalid suite of the fleet key", error))?;
    let path = site.join(
        fleet_list_path(&source.group)
            .map_err(|error| manifest_error("invalid group name", error))?,
    );
    let previous = path
        .try_exists()?
        .then(|| read_list(&path, &source.fleet, &source.group, key))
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
    let document = encode_fleet_list(&list).map_err(|error| match error {
        Error::TooLarge => invalid("the list needs more than 4096 bytes"),
        _ => invalid(
            "invalid list: check the fleet, each name, a name or an address that occurs two \
             times, a registry without packages, and the limit of 32 names",
        ),
    })?;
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
    RegistryCopy::open(&path.with_extension(""), &repository, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::{self, read_public_key};
    use xila_package_manifest::{
        Archive, REGISTRY_FORMAT_VERSION, RegistryEntry, Suite, SuitePolicy, XilaVersion,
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

        /// The list of the site, as a device with the first key reads it.
        fn signed(&self) -> FleetList {
            let key = read_public_key(&self.path("fleet.pub")).unwrap();
            let key = PackageKey::new(1, &key).unwrap();
            read_list(&self.list(), "com.example.greenhouses", "north", &key).unwrap()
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
        assert!(sign().contains("root.json"));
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
}
