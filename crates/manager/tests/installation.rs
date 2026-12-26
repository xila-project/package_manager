//! Installation transactions over an in-memory storage that can lose power
//! after any number of writes, including in the middle of a file write.

use core::assert_matches;
use std::{
    collections::BTreeMap,
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

use xila_package_manager::installation::{self, Activated, Error, Layout, Mode, Outcome, Storage};
use xila_package_manifest::{
    FORMAT_VERSION, MANIFEST_PATH, Manifest, ManifestFile, ORIGIN_FORMAT_VERSION,
    ORIGIN_SCHEMA_URL, Operation, Origin, XilaVersion, is_temporary_entry,
};

const LAYOUT: Layout<'static> = Layout {
    bundles: "/applications/bundles",
    origins: "/configuration/system/packages/installed",
    journal: "/configuration/system/packages/transaction.json",
};
const NAME: &str = "dev.xila.clock";
const BUNDLE: &str = "/applications/bundles/dev.xila.clock";
const STAGING: &str = ".incoming-1";
const DATA: &str = "/users/administrator/.local/dev.xila.clock/settings.json";

/// Poll a future that never waits (the memory storage is synchronous).
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("memory storage never waits"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Failure {
    PowerLoss,
    NotFound,
    AlreadyExists,
    NotADirectory,
    NoSpace,
    Unreadable,
}

/// The canonical manifest of a test bundle of `version`.
fn manifest(version: &str) -> String {
    xila_package_manifest::encode(&Manifest {
        schema: None,
        format_version: FORMAT_VERSION,
        name: NAME.into(),
        version: version.into(),
        target: "wasm32-wasip1".into(),
        xila_version: XilaVersion { major: 0, minor: 1 },
        capabilities: Vec::new(),
        files: vec![ManifestFile {
            path: "executables/clock.wasm".into(),
            size: 4,
            sha256: "a".repeat(64),
        }],
        metadata: None,
    })
    .unwrap()
}

/// Files (`Some`) and directories (`None`) by absolute path.
#[derive(Clone, Default)]
struct Memory {
    entries: BTreeMap<String, Option<Vec<u8>>>,
    /// Writes left before power is lost; `None` never loses power.
    budget: Option<usize>,
    off: bool,
    writes: usize,
    /// No file can be written while this path exists: the disk is full until
    /// it is deleted.
    full_while: Option<String>,
    /// File writes left before the disk is full; `None` never fills it. The
    /// disk then stays full, whatever is deleted.
    space: Option<usize>,
    /// The rename between these paths has no space for its directory entry.
    refused_rename: Option<(String, String)>,
    /// Inspections left before one of them fails once.
    failed_inspection: Option<usize>,
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

impl Memory {
    fn new() -> Self {
        let mut memory = Self::default();
        for directory in [
            "/applications",
            LAYOUT.bundles,
            "/configuration",
            "/configuration/system",
            "/configuration/system/packages",
            LAYOUT.origins,
            "/users",
            "/users/administrator",
            "/users/administrator/.local",
            "/users/administrator/.local/dev.xila.clock",
        ] {
            memory.entries.insert(directory.into(), None);
        }
        memory
            .entries
            .insert(DATA.into(), Some(b"{\"alarm\":7}".to_vec()));
        memory
    }

    fn directory(&mut self, path: &str) {
        self.entries.insert(path.into(), None);
    }

    fn file(&mut self, path: &str, bytes: &[u8]) {
        self.entries.insert(path.into(), Some(bytes.to_vec()));
    }

    /// A verified bundle of `version` with an entrypoint named after it.
    fn bundle(&mut self, path: &str, version: &str) {
        self.directory(path);
        self.directory(&format!("{path}/executables"));
        self.file(&format!("{path}/version"), version.as_bytes());
        self.directory(&format!("{path}/.xila"));
        self.file(
            &format!("{path}/{MANIFEST_PATH}"),
            manifest(version).as_bytes(),
        );
        self.file(
            &format!("{path}/executables/clock-{version}.wasm"),
            b"\0asm",
        );
    }

    fn staged(&mut self, version: &str) {
        self.bundle(&format!("{}/{STAGING}", LAYOUT.bundles), version);
    }

    fn version(&self, path: &str) -> Option<String> {
        self.entries
            .get(&format!("{path}/version"))
            .and_then(|bytes| bytes.as_deref())
            .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
    }

    fn paths_below(&self, path: &str) -> Vec<String> {
        let prefix = format!("{path}/");
        self.entries
            .keys()
            .filter(|key| key.as_str() == path || key.starts_with(&prefix))
            .cloned()
            .collect()
    }

    fn power(&self) -> Result<(), Failure> {
        if self.off {
            Err(Failure::PowerLoss)
        } else {
            Ok(())
        }
    }

    /// Count one write; `true` when power is lost during it.
    fn lose_power(&mut self) -> bool {
        self.writes += 1;
        match &mut self.budget {
            Some(0) => {
                self.off = true;
                true
            }
            Some(budget) => {
                *budget -= 1;
                false
            }
            None => false,
        }
    }

    /// Count one inspection or read, and fail the one that the test selects.
    fn inspect(&mut self) -> Result<(), Failure> {
        match self.failed_inspection {
            Some(0) => {
                self.failed_inspection = None;
                return Err(Failure::Unreadable);
            }
            Some(left) => self.failed_inspection = Some(left - 1),
            None => {}
        }
        Ok(())
    }

    fn restart(&mut self) {
        self.off = false;
        self.budget = None;
    }

    fn require_directory(&self, path: &str) -> Result<(), Failure> {
        match self.entries.get(path) {
            Some(None) => Ok(()),
            Some(Some(_)) => Err(Failure::NotADirectory),
            None => Err(Failure::NotFound),
        }
    }
}

impl Storage for Memory {
    type Error = Failure;

    async fn exists(&mut self, path: &str) -> Result<bool, Failure> {
        self.power()?;
        self.inspect()?;
        Ok(self.entries.contains_key(path))
    }

    async fn rename(&mut self, from: &str, to: &str) -> Result<(), Failure> {
        self.power()?;
        if !self.entries.contains_key(from) {
            return Err(Failure::NotFound);
        }
        if self.entries.contains_key(to) {
            return Err(Failure::AlreadyExists);
        }
        self.require_directory(parent(to))?;
        if self
            .refused_rename
            .as_ref()
            .is_some_and(|(refused_from, refused_to)| refused_from == from && refused_to == to)
        {
            return Err(Failure::NoSpace);
        }
        if self.lose_power() {
            return Err(Failure::PowerLoss);
        }
        for path in self.paths_below(from) {
            let value = self.entries.remove(&path).unwrap();
            self.entries
                .insert(format!("{to}{}", &path[from.len()..]), value);
        }
        Ok(())
    }

    async fn remove(&mut self, path: &str) -> Result<(), Failure> {
        self.power()?;
        let paths = self.paths_below(path);
        if paths.is_empty() {
            return Ok(());
        }
        // A tree is deleted one entry at a time, deepest first.
        for path in paths.into_iter().rev() {
            if self.lose_power() {
                return Err(Failure::PowerLoss);
            }
            self.entries.remove(&path);
        }
        Ok(())
    }

    async fn read(&mut self, path: &str, limit: usize) -> Result<Option<Vec<u8>>, Failure> {
        self.power()?;
        self.inspect()?;
        match self.entries.get(path) {
            None => Ok(None),
            Some(None) => Err(Failure::NotADirectory),
            Some(Some(bytes)) => Ok(Some(bytes[..bytes.len().min(limit)].to_vec())),
        }
    }

    async fn write(&mut self, path: &str, bytes: &[u8]) -> Result<(), Failure> {
        self.power()?;
        self.require_directory(parent(path))?;
        if let Some(path) = &self.full_while
            && self.entries.contains_key(path)
        {
            return Err(Failure::NoSpace);
        }
        match &mut self.space {
            Some(0) => {
                // The file exists, but only the first half has space.
                self.file(path, &bytes[..bytes.len() / 2]);
                return Err(Failure::NoSpace);
            }
            Some(space) => *space -= 1,
            None => {}
        }
        if self.lose_power() {
            // Torn write: only the first half reached the storage.
            self.file(path, &bytes[..bytes.len() / 2]);
            return Err(Failure::PowerLoss);
        }
        self.file(path, bytes);
        Ok(())
    }

    async fn list(&mut self, path: &str) -> Result<Vec<String>, Failure> {
        self.power()?;
        self.require_directory(path)?;
        let prefix = format!("{path}/");
        Ok(self
            .entries
            .keys()
            .filter_map(|key| key.strip_prefix(&prefix))
            .filter(|rest| !rest.contains('/'))
            .map(Into::into)
            .collect())
    }
}

fn origin(version: &str, repository: Option<&str>) -> Origin {
    Origin {
        schema: Some(ORIGIN_SCHEMA_URL.into()),
        format_version: ORIGIN_FORMAT_VERSION,
        repository: repository.map(Into::into),
        name: NAME.into(),
        version: version.into(),
        archive_sha256: "a".repeat(64),
        package_key: repository.map(|_| {
            xila_package_manifest::PackageKey::new(
                1,
                &xila_package_manifest::SuitePublicKey::from_ed25519(
                    &ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
            )
            .unwrap()
        }),
        previous_version: None,
        previous_archive_sha256: None,
    }
}

fn installed_origin(memory: &mut Memory) -> Option<Origin> {
    block_on(installation::origin(memory, &LAYOUT, NAME)).unwrap()
}

fn activate(memory: &mut Memory, version: &str, mode: Mode) -> Result<Activated, Error<Failure>> {
    block_on(installation::activate(
        memory,
        &LAYOUT,
        STAGING,
        origin(version, Some("xila")),
        mode,
        &[],
    ))
}

/// A device with `version` installed from the `xila` repository.
fn installed(version: &str) -> Memory {
    let mut memory = Memory::new();
    memory.staged(version);
    assert_eq!(
        activate(&mut memory, version, Mode::Install),
        Ok(Activated::Installed)
    );
    memory
}

/// After recovery, the device is in a consistent state; returns its version.
fn assert_consistent(memory: &mut Memory) -> Option<String> {
    let journal = LAYOUT.journal;
    assert!(!memory.entries.contains_key(journal), "journal left");
    assert!(
        !memory.entries.contains_key(&format!("{journal}.new")),
        "journal sibling left"
    );
    let entries = block_on(memory.list(LAYOUT.bundles)).unwrap();
    assert!(
        entries.iter().all(|entry| !is_temporary_entry(entry)),
        "temporary entries left: {entries:?}"
    );
    assert_eq!(
        memory.entries.get(DATA),
        Some(&Some(b"{\"alarm\":7}".to_vec())),
        "user data changed"
    );
    let version = memory.version(BUNDLE);
    let origin = installed_origin(memory);
    assert_eq!(
        origin.map(|origin| origin.version),
        version,
        "origin disagrees with the bundle"
    );
    if let Some(version) = &version {
        // Exactly the files of that version: nothing obsolete survives.
        let entrypoints: Vec<_> = memory
            .paths_below(&format!("{BUNDLE}/executables"))
            .into_iter()
            .skip(1)
            .collect();
        assert_eq!(
            entrypoints,
            [format!("{BUNDLE}/executables/clock-{version}.wasm")]
        );
    }
    version
}

/// Interrupt `operation` after every possible number of writes, recover
/// (itself interrupted at every step once), and return each resulting origin.
fn interrupt_everywhere_origins(
    prepare: impl Fn() -> Memory,
    operation: impl Fn(&mut Memory) -> bool,
    allowed: &[Option<&str>],
) -> Vec<Option<Origin>> {
    let mut outcomes = Vec::new();
    for budget in 0.. {
        let mut memory = prepare();
        memory.budget = Some(budget);
        let succeeded = operation(&mut memory);
        if !memory.off {
            assert!(succeeded, "operation failed without a power loss");
            assert!(budget > 0);
            break;
        }
        assert!(!succeeded);
        // Power returns, and recovery may itself be interrupted.
        for recovery_budget in 0.. {
            let mut device = memory.clone();
            device.restart();
            device.budget = Some(recovery_budget);
            let recovered = block_on(installation::recover(&mut device, &LAYOUT)).is_ok();
            device.restart();
            if !recovered {
                block_on(installation::recover(&mut device, &LAYOUT)).unwrap();
            }
            let version = assert_consistent(&mut device);
            assert!(
                allowed.contains(&version.as_deref()),
                "unexpected {version:?} after {budget} writes"
            );
            outcomes.push(installed_origin(&mut device));
            if recovered {
                break;
            }
        }
    }
    outcomes
}

fn interrupt_everywhere(
    prepare: impl Fn() -> Memory,
    operation: impl Fn(&mut Memory) -> bool,
    allowed: &[Option<&str>],
) -> Vec<Option<String>> {
    interrupt_everywhere_origins(prepare, operation, allowed)
        .into_iter()
        .map(|origin| origin.map(|origin| origin.version))
        .collect()
}

#[test]
fn installs_a_verified_bundle_and_records_its_origin() {
    let mut memory = installed("0.1.0");
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
    assert_eq!(
        installed_origin(&mut memory).unwrap().repository.as_deref(),
        Some("xila")
    );
    memory.staged("0.1.0");
    assert_eq!(
        activate(&mut memory, "0.1.0", Mode::Install),
        Err(Error::AlreadyInstalled {
            version: Some("0.1.0".into())
        })
    );
    // A failed activation leaves its staging directory to recovery.
    let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    assert_eq!(recovery.transaction, None);
    assert_eq!(recovery.removed, [STAGING]);
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
}

#[test]
fn rejects_invalid_staging_directories() {
    let mut memory = Memory::new();
    assert_eq!(
        activate(&mut memory, "0.1.0", Mode::Install),
        Err(Error::InvalidStaging)
    );
    memory.bundle("/applications/bundles/elsewhere", "0.1.0");
    let result = block_on(installation::activate(
        &mut memory,
        &LAYOUT,
        "elsewhere",
        origin("0.1.0", None),
        Mode::Install,
        &[],
    ));
    assert_eq!(result, Err(Error::InvalidStaging));
    assert_eq!(
        activate(&mut Memory::new(), "0.1.0", Mode::Upgrade),
        Err(Error::InvalidStaging)
    );
    let mut memory = Memory::new();
    memory.staged("0.1.0");
    assert_eq!(
        activate(&mut memory, "0.1.0", Mode::Upgrade),
        Err(Error::NotInstalled)
    );
}

#[test]
fn upgrade_replaces_the_bundle_and_keeps_user_data() {
    let mut memory = installed("0.1.0");
    memory.staged("0.2.0");
    assert_eq!(
        activate(&mut memory, "0.2.0", Mode::Upgrade),
        Ok(Activated::Upgraded {
            previous: Some(Box::new(origin("0.1.0", Some("xila"))))
        })
    );
    // The 0.1.0 entrypoint is gone with the old bundle; the data stays.
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
}

#[test]
fn upgrade_requires_a_newer_version_from_the_same_repository() {
    let mut memory = installed("0.2.0");
    memory.staged("0.2.0");
    for version in ["0.2.0", "0.1.9", "0.2.0-beta.1", "latest"] {
        assert_matches!(
            activate(&mut memory, version, Mode::Upgrade),
            Err(Error::NotNewer { .. })
        );
    }
    let other = block_on(installation::activate(
        &mut memory,
        &LAYOUT,
        STAGING,
        origin("0.3.0", Some("community")),
        Mode::Upgrade,
        &[],
    ));
    assert_eq!(
        other,
        Err(Error::OtherRepository {
            installed: Some("xila".into()),
            offered: Some("community".into())
        })
    );
    let local = block_on(installation::activate(
        &mut memory,
        &LAYOUT,
        STAGING,
        origin("0.3.0", None),
        Mode::Upgrade,
        &[],
    ));
    assert_matches!(local, Err(Error::OtherRepository { .. }));
    assert_eq!(
        format!("{}", local.unwrap_err()),
        "it was installed from xila, not from a local archive"
    );
    block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
}

/// A local installation that pins the developer key of its archive.
fn installed_with_developer_key(repository: Option<&str>) -> Memory {
    let mut memory = Memory::new();
    memory.staged("0.1.0");
    let mut pinned = origin("0.1.0", Some("xila"));
    pinned.repository = repository.map(Into::into);
    block_on(installation::activate(
        &mut memory,
        &LAYOUT,
        STAGING,
        pinned,
        Mode::Install,
        &[],
    ))
    .unwrap();
    memory.staged("0.2.0");
    memory
}

fn offer(memory: &mut Memory, offered: Origin, mode: Mode) -> Result<Activated, Error<Failure>> {
    block_on(installation::activate(
        memory,
        &LAYOUT,
        STAGING,
        offered,
        mode,
        &[],
    ))
}

#[test]
fn only_an_explicit_request_discards_the_developer_key_of_a_local_installation() {
    use xila_package_manager::trust;
    let unauthorized = Err(Error::PackageKey(trust::Error::Unauthorized));

    let mut memory = installed_with_developer_key(None);
    let pinned = installed_origin(&mut memory).unwrap();
    assert!(pinned.package_key.is_some());
    assert_eq!(
        offer(&mut memory, origin("0.2.0", None), Mode::Upgrade),
        unauthorized
    );
    assert_eq!(installed_origin(&mut memory), Some(pinned.clone()));
    assert_eq!(
        offer(
            &mut memory,
            origin("0.2.0", None),
            Mode::UpgradeDiscardingKey
        ),
        Ok(Activated::Upgraded {
            previous: Some(Box::new(pinned))
        })
    );
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
    assert_eq!(installed_origin(&mut memory).unwrap().package_key, None);
}

#[test]
fn discarding_the_developer_key_keeps_the_other_upgrade_rules() {
    let mut memory = installed_with_developer_key(None);
    assert!(matches!(
        offer(
            &mut memory,
            origin("0.1.0", None),
            Mode::UpgradeDiscardingKey
        ),
        Err(Error::NotNewer { .. })
    ));
    assert!(matches!(
        offer(
            &mut memory,
            origin("0.2.0", Some("xila")),
            Mode::UpgradeDiscardingKey
        ),
        Err(Error::OtherRepository { .. })
    ));

    // An offered developer key must still continue the pinned one.
    let mut other_key = origin("0.2.0", Some("xila"));
    other_key.repository = None;
    other_key.package_key = Some(
        xila_package_manifest::PackageKey::new(
            1,
            &xila_package_manifest::SuitePublicKey::from_ed25519(
                &ed25519_dalek::SigningKey::from_bytes(&[43; 32])
                    .verifying_key()
                    .to_bytes(),
            ),
        )
        .unwrap(),
    );
    assert_eq!(
        offer(&mut memory, other_key, Mode::UpgradeDiscardingKey),
        Err(Error::PackageKey(
            xila_package_manager::trust::Error::Unauthorized
        ))
    );

    // A repository installation never becomes a local one.
    let mut memory = installed_with_developer_key(Some("xila"));
    assert!(matches!(
        offer(
            &mut memory,
            origin("0.2.0", None),
            Mode::UpgradeDiscardingKey
        ),
        Err(Error::OtherRepository { .. })
    ));
}

#[test]
fn only_an_explicit_request_installs_an_older_version() {
    let mut memory = installed("0.2.0");
    memory.staged("0.1.0");
    for mode in [Mode::Upgrade, Mode::UpgradeDiscardingKey] {
        assert!(matches!(
            activate(&mut memory, "0.1.0", mode),
            Err(Error::NotNewer { .. })
        ));
    }
    let pinned = installed_origin(&mut memory).unwrap();
    assert_eq!(
        activate(&mut memory, "0.1.0", Mode::UpgradeOrDowngrade),
        Ok(Activated::Upgraded {
            previous: Some(Box::new(pinned.clone()))
        })
    );
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
    let origin = installed_origin(&mut memory).unwrap();
    assert_eq!(origin.package_key, pinned.package_key);

    // The mode also accepts a newer version, but not the installed one.
    memory.staged("0.2.0");
    for version in ["0.1.0", "0.1.0+build", "latest"] {
        assert!(matches!(
            activate(&mut memory, version, Mode::UpgradeOrDowngrade),
            Err(Error::NotNewer { .. })
        ));
    }
    activate(&mut memory, "0.2.0", Mode::UpgradeOrDowngrade).unwrap();
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
}

#[test]
fn a_downgrade_keeps_the_source_and_key_rules() {
    let key = |generation, seed: u8| {
        xila_package_manifest::PackageKey::new(
            generation,
            &xila_package_manifest::SuitePublicKey::from_ed25519(
                &ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .to_bytes(),
            ),
        )
        .unwrap()
    };
    // The installed version has the second key of the package.
    let mut memory = Memory::new();
    memory.staged("0.2.0");
    let mut rotated = origin("0.2.0", Some("xila"));
    rotated.package_key = Some(key(2, 43));
    offer(&mut memory, rotated.clone(), Mode::Install).unwrap();
    memory.staged("0.1.0");

    let mut before_rotation = origin("0.1.0", Some("xila"));
    before_rotation.package_key = Some(key(1, 42));
    let mut other_key = before_rotation.clone();
    other_key.package_key = Some(key(2, 42));
    let mut no_key = origin("0.1.0", None);
    no_key.repository = Some("xila".into());
    for offered in [before_rotation, other_key] {
        assert_eq!(
            offer(&mut memory, offered, Mode::UpgradeOrDowngrade),
            Err(Error::PackageKey(
                xila_package_manager::trust::Error::Unauthorized
            ))
        );
    }
    assert!(offer(&mut memory, no_key, Mode::UpgradeOrDowngrade).is_err());
    assert!(matches!(
        offer(&mut memory, origin("0.1.0", None), Mode::UpgradeOrDowngrade),
        Err(Error::OtherRepository { .. })
    ));
    assert_eq!(installed_origin(&mut memory), Some(rotated));
}

#[test]
fn an_interrupted_downgrade_keeps_a_working_version_at_every_step() {
    let outcomes = interrupt_everywhere(
        || {
            let mut memory = installed("0.2.0");
            memory.staged("0.1.0");
            memory
        },
        |memory| activate(memory, "0.1.0", Mode::UpgradeOrDowngrade).is_ok(),
        &[Some("0.1.0"), Some("0.2.0")],
    );
    assert!(outcomes.contains(&Some("0.1.0".into())));
    assert!(outcomes.contains(&Some("0.2.0".into())));
}

#[test]
fn an_interrupted_upgrade_that_discards_the_key_keeps_one_consistent_origin() {
    let outcomes = interrupt_everywhere(
        || installed_with_developer_key(None),
        |memory| offer(memory, origin("0.2.0", None), Mode::UpgradeDiscardingKey).is_ok(),
        &[Some("0.1.0"), Some("0.2.0")],
    );
    assert!(outcomes.contains(&Some("0.1.0".into())));
    assert!(outcomes.contains(&Some("0.2.0".into())));
}

#[test]
fn bundles_seeded_without_an_origin_can_be_upgraded_and_removed() {
    let mut memory = Memory::new();
    memory.bundle(BUNDLE, "0.0.1");
    memory.staged("0.1.0");
    assert_eq!(
        activate(&mut memory, "0.1.0", Mode::Upgrade),
        Ok(Activated::Upgraded { previous: None })
    );
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));

    let mut memory = Memory::new();
    memory.bundle(BUNDLE, "0.0.1");
    assert_eq!(
        block_on(installation::remove(&mut memory, &LAYOUT, NAME)),
        Ok(None)
    );
    assert_eq!(assert_consistent(&mut memory), None);
}

#[test]
fn a_bundle_without_an_origin_refuses_a_version_that_is_not_newer() {
    for offered in ["0.1.0", "0.2.0"] {
        let mut memory = Memory::new();
        memory.bundle(BUNDLE, "0.2.0");
        memory.staged(offered);
        assert_eq!(
            activate(&mut memory, offered, Mode::Upgrade),
            Err(Error::NotNewer {
                installed: "0.2.0".into(),
                offered: offered.into(),
            })
        );
        assert_eq!(memory.version(BUNDLE).as_deref(), Some("0.2.0"));
    }

    // An explicit request installs the older version and records its origin.
    let mut memory = Memory::new();
    memory.bundle(BUNDLE, "0.2.0");
    memory.staged("0.1.0");
    assert_eq!(
        activate(&mut memory, "0.1.0", Mode::UpgradeOrDowngrade),
        Ok(Activated::Upgraded { previous: None })
    );
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));

    // Without a manifest, the version is unknown.
    let mut memory = Memory::new();
    memory.directory(BUNDLE);
    memory.staged("0.3.0");
    let error = activate(&mut memory, "0.3.0", Mode::Upgrade).unwrap_err();
    assert_eq!(error, Error::InstalledManifest);
    // The message must tell the user how to continue.
    assert!(error.to_string().contains("remove the package first"));
}

#[test]
fn remove_deletes_the_bundle_and_origin_but_keeps_user_data() {
    let mut memory = installed("0.1.0");
    assert_eq!(
        block_on(installation::remove(&mut memory, &LAYOUT, NAME)),
        Ok(Some(origin("0.1.0", Some("xila"))))
    );
    assert_eq!(assert_consistent(&mut memory), None);
    assert!(memory.paths_below(BUNDLE).is_empty());
    assert_eq!(
        block_on(installation::remove(&mut memory, &LAYOUT, NAME)),
        Err(Error::NotInstalled)
    );
    assert_matches!(
        block_on(installation::remove(&mut memory, &LAYOUT, "../system")),
        Err(Error::Record(_))
    );
}

#[test]
fn recovery_removes_abandoned_temporary_entries_only() {
    let mut memory = installed("0.1.0");
    memory.bundle("/applications/bundles/.incoming-7", "0.9.0");
    memory.file("/applications/bundles/.download-3.xpk", b"partial");
    memory.bundle("/applications/bundles/.removing-dev.xila.other", "0.1.0");
    memory.directory("/applications/bundles/.hidden");
    let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    assert_eq!(
        recovery.removed,
        [".download-3.xpk", ".incoming-7", ".removing-dev.xila.other"]
    );
    assert!(memory.entries.contains_key("/applications/bundles/.hidden"));
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
}

#[test]
fn a_pending_or_malformed_journal_blocks_new_operations() {
    let mut memory = installed("0.1.0");
    memory.file(LAYOUT.journal, b"{not json");
    memory.staged("0.2.0");
    assert_eq!(
        activate(&mut memory, "0.2.0", Mode::Upgrade),
        Err(Error::Pending)
    );
    assert_eq!(
        block_on(installation::remove(&mut memory, &LAYOUT, NAME)),
        Err(Error::Pending)
    );
    // Recovery refuses to guess; the journal is kept for inspection.
    assert_matches!(
        block_on(installation::recover(&mut memory, &LAYOUT)),
        Err(Error::Record(_))
    );
    assert!(memory.entries.contains_key(LAYOUT.journal));

    // An incomplete sibling, without a journal, is a write that never happened.
    let mut memory = installed("0.1.0");
    memory.file(&format!("{}.new", LAYOUT.journal), b"{\"format_ver");
    let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    assert_eq!(recovery.transaction, None);
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
}

#[test]
fn interrupted_install_either_completes_or_leaves_nothing() {
    let prepare = || {
        let mut memory = Memory::new();
        memory.staged("0.1.0");
        memory
    };
    let outcomes = interrupt_everywhere(
        prepare,
        |memory| activate(memory, "0.1.0", Mode::Install).is_ok(),
        &[None, Some("0.1.0")],
    );
    // Early interruptions roll back, later ones roll forward.
    assert!(outcomes.contains(&None));
    assert!(outcomes.contains(&Some("0.1.0".into())));
}

#[test]
fn interrupted_upgrade_keeps_a_working_version_at_every_step() {
    let prepare = || {
        let mut memory = installed("0.1.0");
        memory.staged("0.2.0");
        memory
    };
    let outcomes = interrupt_everywhere(
        prepare,
        |memory| activate(memory, "0.2.0", Mode::Upgrade).is_ok(),
        // Never nothing: the previous version stays until the new one is active.
        &[Some("0.1.0"), Some("0.2.0")],
    );
    assert!(outcomes.contains(&Some("0.1.0".into())));
    assert!(outcomes.contains(&Some("0.2.0".into())));
}

#[test]
fn recovery_keeps_the_old_record_when_the_staging_directory_disappears() {
    let staging = format!("{}/{STAGING}", LAYOUT.bundles);
    let mut rolled_back = 0;
    for budget in 0.. {
        let mut memory = installed("0.1.0");
        memory.staged("0.2.0");
        memory.budget = Some(budget);
        if activate(&mut memory, "0.2.0", Mode::Upgrade).is_ok() {
            break;
        }
        memory.restart();
        // Power was lost before the old bundle moved.
        if memory.version(BUNDLE).as_deref() == Some("0.1.0") {
            block_on(memory.remove(&staging)).unwrap();
            let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
            rolled_back += usize::from(matches!(
                recovery.transaction,
                Some((_, Outcome::RolledBack))
            ));
            assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
        }
    }
    assert!(rolled_back > 0);
}

#[test]
fn a_full_disk_does_not_block_an_upgrade_or_its_recovery() {
    // The disk has no space until the previous bundle is gone.
    let previous = format!("{}/.previous-{NAME}", LAYOUT.bundles);
    let mut memory = installed("0.1.0");
    memory.staged("0.2.0");
    memory.full_while = Some(previous.clone());
    assert!(activate(&mut memory, "0.2.0", Mode::Upgrade).is_ok());
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));

    // The same after a power loss between the two renames.
    let mut memory = installed("0.1.0");
    memory.staged("0.2.0");
    memory.budget = Some(3);
    assert!(activate(&mut memory, "0.2.0", Mode::Upgrade).is_err());
    assert!(!memory.entries.contains_key(BUNDLE), "bundle moved aside");
    memory.restart();
    memory.full_while = Some(previous);
    block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
}

/// Activate a staged `version`; after a failure, recover as the next command does.
fn activate_or_recover(memory: &mut Memory, version: &str, mode: Mode) -> bool {
    activate(memory, version, mode).is_ok()
        || block_on(installation::recover(memory, &LAYOUT)).is_ok()
}

#[test]
fn a_full_disk_rolls_back_an_installation_at_every_write() {
    const OTHER: &str = "dev.xila.other";
    // The writes are the journal and the origin record.
    for space in 0..2 {
        let mut memory = Memory::new();
        memory.bundle(&LAYOUT.bundle(OTHER), "0.1.0");
        memory.staged("0.1.0");
        memory.space = Some(space);
        assert_eq!(
            activate(&mut memory, "0.1.0", Mode::Install),
            Err(Error::Storage(Failure::NoSpace))
        );
        let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
        assert_eq!(
            recovery.transaction.map(|(_, outcome)| outcome),
            (space == 1).then_some(Outcome::RolledBack)
        );
        assert_eq!(assert_consistent(&mut memory), None);

        // The disk is still full, and a removal is the way to free space.
        block_on(installation::remove(&mut memory, &LAYOUT, OTHER)).unwrap();
        assert!(!memory.entries.contains_key(&LAYOUT.bundle(OTHER)));
        memory.space = None;
        memory.staged("0.1.0");
        activate(&mut memory, "0.1.0", Mode::Install).unwrap();
        assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
    }
}

#[test]
fn an_interrupted_installation_on_a_full_disk_leaves_all_or_nothing() {
    for space in 0..3 {
        let outcomes = interrupt_everywhere(
            || {
                let mut memory = Memory::new();
                memory.staged("0.1.0");
                memory.space = Some(space);
                memory
            },
            |memory| activate_or_recover(memory, "0.1.0", Mode::Install),
            &[None, Some("0.1.0")],
        );
        assert!(outcomes.contains(&None));
    }
}

#[test]
fn a_refused_rename_rolls_back_an_installation_or_upgrade() {
    let staging = LAYOUT.bundle(STAGING);
    let previous = LAYOUT.bundle(&format!(".previous-{NAME}"));
    let record = LAYOUT.origin(NAME);
    for (version, mode, from, to) in [
        (None, Mode::Install, staging.as_str(), BUNDLE),
        (None, Mode::Install, &format!("{record}.new"), &record),
        (Some("0.1.0"), Mode::Upgrade, BUNDLE, previous.as_str()),
        (Some("0.1.0"), Mode::Upgrade, &staging, BUNDLE),
    ] {
        let prepare = || {
            let mut memory = version.map_or_else(Memory::new, installed);
            memory.staged("0.2.0");
            memory.refused_rename = Some((from.into(), to.into()));
            memory
        };
        let mut memory = prepare();
        assert_eq!(
            activate(&mut memory, "0.2.0", mode),
            Err(Error::Storage(Failure::NoSpace))
        );
        let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
        assert_eq!(recovery.transaction.unwrap().1, Outcome::RolledBack);
        assert_eq!(assert_consistent(&mut memory).as_deref(), version);

        interrupt_everywhere(
            prepare,
            |memory| activate_or_recover(memory, "0.2.0", mode),
            &[version],
        );
    }
}

/// Every state that a power loss leaves during the activation of 0.2.0.
fn interrupted_activations(version: Option<&str>) -> Vec<Memory> {
    let mode = version.map_or(Mode::Install, |_| Mode::Upgrade);
    let mut states = Vec::new();
    for budget in 0.. {
        let mut memory = version.map_or_else(Memory::new, installed);
        memory.staged("0.2.0");
        memory.budget = Some(budget);
        let _ = activate(&mut memory, "0.2.0", mode);
        let interrupted = memory.off;
        memory.restart();
        if !interrupted {
            break;
        }
        states.push(memory);
    }
    states
}

/// Whether the bundle and the origin record of 0.2.0 are both in place.
fn is_complete(memory: &Memory, previous: Option<&str>) -> bool {
    let record = memory.entries.get(&LAYOUT.origin(NAME));
    let mut expected = origin("0.2.0", Some("xila"));
    if let Some(version) = previous {
        expected.previous_version = Some(version.into());
        expected.previous_archive_sha256 = Some("a".repeat(64));
    }
    let expected = xila_package_manifest::encode_origin(&expected).unwrap();
    memory.version(BUNDLE).as_deref() == Some("0.2.0")
        && record == Some(&Some(expected.into_bytes()))
}

#[test]
fn a_complete_activation_survives_a_full_disk() {
    for version in [None, Some("0.1.0")] {
        let mut complete = 0;
        for mut memory in interrupted_activations(version) {
            if !is_complete(&memory, version) {
                continue;
            }
            complete += 1;
            memory.space = Some(0);
            block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
            assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
            block_on(installation::remove(&mut memory, &LAYOUT, NAME)).unwrap();
            assert_eq!(assert_consistent(&mut memory), None);
        }
        assert!(complete > 0);
    }
}

#[test]
fn a_failed_inspection_does_not_undo_an_activation() {
    for version in [None, Some("0.1.0")] {
        for state in interrupted_activations(version) {
            let mut expected = state.clone();
            block_on(installation::recover(&mut expected, &LAYOUT)).unwrap();
            let expected = assert_consistent(&mut expected);
            for inspection in 0.. {
                let mut memory = state.clone();
                memory.failed_inspection = Some(inspection);
                let recovered = block_on(installation::recover(&mut memory, &LAYOUT));
                let finished = memory.failed_inspection.take().is_some();
                if recovered.is_err() {
                    block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
                }
                assert_eq!(assert_consistent(&mut memory), expected);
                if finished {
                    break;
                }
            }
        }
    }
}

#[test]
fn a_failed_read_does_not_let_a_refused_rename_undo_a_complete_activation() {
    let record = LAYOUT.origin(NAME);
    for version in [None, Some("0.1.0")] {
        for state in interrupted_activations(version) {
            if !is_complete(&state, version) {
                continue;
            }
            for inspection in 0.. {
                let mut memory = state.clone();
                memory.failed_inspection = Some(inspection);
                memory.refused_rename = Some((format!("{record}.new"), record.clone()));
                let recovered = block_on(installation::recover(&mut memory, &LAYOUT));
                let finished = memory.failed_inspection.take().is_some();
                if recovered.is_err() {
                    block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
                }
                assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
                if finished {
                    break;
                }
            }
        }
    }
}

#[test]
fn an_upgrade_reuses_the_space_of_the_previous_origin_record() {
    // Another program took the space of the previous bundle.
    for mut state in interrupted_activations(Some("0.1.0")) {
        state.full_while = Some(LAYOUT.origin(NAME));
        for budget in 0.. {
            let mut memory = state.clone();
            memory.budget = Some(budget);
            let recovered = block_on(installation::recover(&mut memory, &LAYOUT)).is_ok();
            memory.restart();
            if !recovered {
                block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
            }
            assert!(assert_consistent(&mut memory).is_some());
            if recovered {
                break;
            }
        }
    }
}

#[test]
fn a_refused_rename_rolls_back_a_removal() {
    let removing = LAYOUT.bundle(&format!(".removing-{NAME}"));
    let prepare = || {
        let mut memory = installed("0.1.0");
        memory.refused_rename = Some((BUNDLE.into(), removing.clone()));
        memory
    };
    let mut memory = prepare();
    assert_eq!(
        block_on(installation::remove(&mut memory, &LAYOUT, NAME)),
        Err(Error::Storage(Failure::NoSpace))
    );
    let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    assert_eq!(recovery.transaction.unwrap().1, Outcome::RolledBack);
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));

    interrupt_everywhere(
        prepare,
        |memory| {
            block_on(installation::remove(memory, &LAYOUT, NAME)).is_ok()
                || block_on(installation::recover(memory, &LAYOUT)).is_ok()
        },
        &[Some("0.1.0")],
    );
}

#[test]
fn a_removal_needs_no_space() {
    for space in 0..2 {
        let outcomes = interrupt_everywhere(
            || {
                let mut memory = installed("0.1.0");
                memory.space = Some(space);
                memory
            },
            |memory| block_on(installation::remove(memory, &LAYOUT, NAME)).is_ok(),
            &[None, Some("0.1.0")],
        );
        assert!(outcomes.contains(&None));
    }
}

#[test]
fn interrupted_remove_is_finished_by_recovery() {
    let outcomes = interrupt_everywhere(
        || installed("0.1.0"),
        |memory| block_on(installation::remove(memory, &LAYOUT, NAME)).is_ok(),
        &[None, Some("0.1.0")],
    );
    assert!(outcomes.contains(&None));
}

#[test]
fn recovery_reports_the_interrupted_transaction() {
    // Power is lost right after the journal and the first rename of an upgrade.
    let mut memory = installed("0.1.0");
    memory.staged("0.2.0");
    // Journal: sibling write, (no) removal, rename; then bundle → previous.
    memory.budget = Some(3);
    assert!(activate(&mut memory, "0.2.0", Mode::Upgrade).is_err());
    assert!(!memory.entries.contains_key(BUNDLE), "bundle moved aside");
    memory.restart();
    let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    let (transaction, outcome) = recovery.transaction.unwrap();
    assert_eq!(transaction.operation, Operation::Upgrade);
    assert_eq!(outcome, Outcome::Completed);
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));

    // The staging directory vanished mid-upgrade: the previous version returns.
    let mut memory = installed("0.1.0");
    memory.staged("0.2.0");
    memory.budget = Some(3);
    assert!(activate(&mut memory, "0.2.0", Mode::Upgrade).is_err());
    memory.restart();
    block_on(memory.remove(&format!("{}/{STAGING}", LAYOUT.bundles))).unwrap();
    let recovery = block_on(installation::recover(&mut memory, &LAYOUT)).unwrap();
    assert_eq!(recovery.transaction.unwrap().1, Outcome::RolledBack);
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.1.0"));
}

#[test]
fn upgrade_persists_the_key_only_after_a_valid_rotation_chain() {
    use ed25519_dalek::{Signer, SigningKey};
    use xila_package_manager::trust::{self, SignedRotation};
    use xila_package_manifest::{
        PackageKey, ROTATION_DOMAIN, ROTATION_FORMAT_VERSION, Rotation, encode_public_key,
        encode_rotation, signed_message,
    };

    let first = SigningKey::from_bytes(&[42; 32]);
    let second = SigningKey::from_bytes(&[43; 32]);
    let third = SigningKey::from_bytes(&[44; 32]);
    let pin = |generation, key: &SigningKey| {
        PackageKey::new(
            generation,
            &xila_package_manifest::SuitePublicKey::from_ed25519(&key.verifying_key().to_bytes()),
        )
        .unwrap()
    };
    let record = |generation, previous: &SigningKey, new: &SigningKey| {
        encode_rotation(&Rotation {
            schema: None,
            format_version: ROTATION_FORMAT_VERSION,
            name: NAME.into(),
            generation,
            previous_key: encode_public_key(&xila_package_manifest::SuitePublicKey::from_ed25519(
                &previous.verifying_key().to_bytes(),
            )),
            new_key: encode_public_key(&xila_package_manifest::SuitePublicKey::from_ed25519(
                &new.verifying_key().to_bytes(),
            )),
        })
        .unwrap()
    };
    let sign = |key: &SigningKey, document: &str| {
        [
            &[1][..],
            &key.sign(
                &signed_message(
                    ROTATION_DOMAIN,
                    &xila_package_manifest::SuitePublicKey::from_ed25519(
                        &key.verifying_key().to_bytes(),
                    ),
                    document.as_bytes(),
                )
                .unwrap(),
            )
            .to_bytes(),
        ]
        .concat()
    };
    let second_record = record(2, &first, &second);
    let third_record = record(3, &second, &third);
    let second_signature = sign(&first, &second_record);
    let third_signature = sign(&second, &third_record);
    let forged_signature = sign(&third, &second_record);
    let second_rotation = SignedRotation {
        bytes: second_record.as_bytes(),
        signature: &second_signature,
    };
    let third_rotation = SignedRotation {
        bytes: third_record.as_bytes(),
        signature: &third_signature,
    };
    let forged_rotation = SignedRotation {
        bytes: second_record.as_bytes(),
        signature: &forged_signature,
    };
    let mut memory = installed("0.1.0");
    assert_eq!(
        installed_origin(&mut memory).unwrap().package_key,
        Some(pin(1, &first))
    );
    memory.staged("0.2.0");
    activate(&mut memory, "0.2.0", Mode::Upgrade).unwrap();
    let digest_a = "a".repeat(64);
    assert_eq!(
        installed_origin(&mut memory).unwrap().previous(),
        Some(("0.1.0", digest_a.as_str()))
    );

    let upgrade = |memory: &mut Memory, version, package_key, rotations: &[SignedRotation<'_>]| {
        let mut origin = origin(version, Some("xila"));
        origin.package_key = Some(package_key);
        block_on(installation::activate(
            memory,
            &LAYOUT,
            STAGING,
            origin,
            Mode::Upgrade,
            rotations,
        ))
    };
    memory.staged("0.3.0");
    assert_eq!(
        upgrade(&mut memory, "0.3.0", pin(1, &second), &[]),
        Err(Error::PackageKey(trust::Error::Unauthorized))
    );
    assert_eq!(
        upgrade(&mut memory, "0.3.0", pin(2, &second), &[forged_rotation]),
        Err(Error::PackageKey(trust::Error::InvalidSignature))
    );
    assert_eq!(
        installed_origin(&mut memory).unwrap().package_key,
        Some(pin(1, &first))
    );

    let mut one_rotation = memory.clone();
    upgrade(
        &mut one_rotation,
        "0.3.0",
        pin(2, &second),
        &[second_rotation],
    )
    .unwrap();
    let rotated = installed_origin(&mut one_rotation).unwrap();
    assert_eq!(rotated.package_key, Some(pin(2, &second)));
    assert_eq!(rotated.previous(), None);

    assert_eq!(
        upgrade(&mut memory, "0.3.0", pin(3, &third), &[third_rotation]),
        Err(Error::PackageKey(trust::Error::Unauthorized))
    );
    upgrade(
        &mut memory,
        "0.3.0",
        pin(3, &third),
        &[second_rotation, third_rotation],
    )
    .unwrap();
    let rotated = installed_origin(&mut memory).unwrap();
    assert_eq!(rotated.package_key, Some(pin(3, &third)));
    assert_eq!(rotated.previous(), None);

    memory.staged("0.4.0");
    assert_eq!(
        upgrade(&mut memory, "0.4.0", pin(1, &first), &[]),
        Err(Error::PackageKey(trust::Error::Unauthorized))
    );
}

#[test]
fn install_refuses_an_invalid_package_public_key() {
    let mut memory = Memory::new();
    memory.staged("0.1.0");
    let mut offered = origin("0.1.0", Some("xila"));
    offered.package_key = Some(
        xila_package_manifest::PackageKey::new(
            1,
            &xila_package_manifest::SuitePublicKey::from_ed25519(&[0; 32]),
        )
        .unwrap(),
    );
    assert_eq!(
        block_on(installation::activate(
            &mut memory,
            &LAYOUT,
            STAGING,
            offered,
            Mode::Install,
            &[]
        )),
        Err(Error::PackageKey(
            xila_package_manager::trust::Error::Unauthorized
        ))
    );
    assert!(installed_origin(&mut memory).is_none());
}

fn origin_with_digest(version: &str, repository: Option<&str>, digest: &str) -> Origin {
    let mut record = origin(version, repository);
    record.archive_sha256 = digest.into();
    record
}

#[test]
fn origin_previous_follows_the_activation_transition_table() {
    let digest_a = "a".repeat(64);
    let digest_b = "b".repeat(64);
    let digest_c = "c".repeat(64);

    // Fresh install ignores any caller-supplied previous fields.
    let mut memory = Memory::new();
    memory.staged("0.1.0");
    let mut first = origin_with_digest("0.1.0", Some("xila"), &digest_a);
    first.previous_version = Some("0.0.1".into());
    first.previous_archive_sha256 = Some(digest_c.clone());
    offer(&mut memory, first, Mode::Install).unwrap();
    assert_eq!(installed_origin(&mut memory).unwrap().previous(), None);

    // Same-key upgrade records the replaced version and digest, ignoring caller input.
    memory.staged("0.2.0");
    let mut second = origin_with_digest("0.2.0", Some("xila"), &digest_b);
    second.previous_version = Some("0.0.1".into());
    second.previous_archive_sha256 = Some(digest_c.clone());
    offer(&mut memory, second, Mode::Upgrade).unwrap();
    assert_eq!(
        installed_origin(&mut memory).unwrap().previous(),
        Some(("0.1.0", digest_a.as_str()))
    );

    // A second upgrade replaces the previous entry (depth 1).
    memory.staged("0.3.0");
    offer(
        &mut memory,
        origin_with_digest("0.3.0", Some("xila"), &digest_c),
        Mode::Upgrade,
    )
    .unwrap();
    assert_eq!(
        installed_origin(&mut memory).unwrap().previous(),
        Some(("0.2.0", digest_b.as_str()))
    );

    // Rollback or downgrade clears previous.
    memory.staged("0.2.0");
    offer(
        &mut memory,
        origin_with_digest("0.2.0", Some("xila"), &digest_b),
        Mode::UpgradeOrDowngrade,
    )
    .unwrap();
    assert_eq!(installed_origin(&mut memory).unwrap().previous(), None);

    // UpgradeOrDowngrade to a strictly newer version still records previous.
    memory.staged("0.3.0");
    offer(
        &mut memory,
        origin_with_digest("0.3.0", Some("xila"), &digest_c),
        Mode::UpgradeOrDowngrade,
    )
    .unwrap();
    assert_eq!(
        installed_origin(&mut memory).unwrap().previous(),
        Some(("0.2.0", digest_b.as_str()))
    );

    // Local authenticated same-key upgrade records previous.
    let mut local_keyed = installed_with_developer_key(None);
    let mut next_local = origin_with_digest("0.2.0", Some("xila"), &digest_b);
    next_local.repository = None;
    offer(&mut local_keyed, next_local.clone(), Mode::Upgrade).unwrap();
    assert_eq!(
        installed_origin(&mut local_keyed).unwrap().previous(),
        Some(("0.1.0", digest_a.as_str()))
    );

    // UpgradeDiscardingKey always clears previous, even if a key is still passed.
    local_keyed.staged("0.3.0");
    let mut kept_key = next_local;
    kept_key.version = "0.3.0".into();
    kept_key.archive_sha256 = digest_c.clone();
    offer(&mut local_keyed, kept_key, Mode::UpgradeDiscardingKey).unwrap();
    assert_eq!(installed_origin(&mut local_keyed).unwrap().previous(), None);

    let mut discarded = installed_with_developer_key(None);
    offer(
        &mut discarded,
        origin_with_digest("0.2.0", None, &digest_b),
        Mode::UpgradeDiscardingKey,
    )
    .unwrap();
    assert_eq!(installed_origin(&mut discarded).unwrap().previous(), None);

    // Untrusted local installs never record previous, even when adding a key.
    let mut untrusted = Memory::new();
    untrusted.staged("0.1.0");
    offer(
        &mut untrusted,
        origin_with_digest("0.1.0", None, &digest_a),
        Mode::Install,
    )
    .unwrap();
    untrusted.staged("0.2.0");
    offer(
        &mut untrusted,
        origin_with_digest("0.2.0", None, &digest_b),
        Mode::Upgrade,
    )
    .unwrap();
    assert_eq!(installed_origin(&mut untrusted).unwrap().previous(), None);
    untrusted.staged("0.3.0");
    let mut newly_keyed = origin_with_digest("0.3.0", Some("xila"), &digest_c);
    newly_keyed.repository = None;
    offer(&mut untrusted, newly_keyed, Mode::Upgrade).unwrap();
    assert_eq!(installed_origin(&mut untrusted).unwrap().previous(), None);

    // Upgrading a bundle without an origin record clears previous.
    let mut unrecorded = Memory::new();
    unrecorded.bundle(BUNDLE, "0.1.0");
    unrecorded.staged("0.2.0");
    offer(
        &mut unrecorded,
        origin_with_digest("0.2.0", Some("xila"), &digest_b),
        Mode::Upgrade,
    )
    .unwrap();
    assert_eq!(installed_origin(&mut unrecorded).unwrap().previous(), None);
}

#[test]
fn interrupted_upgrade_and_rollback_keep_previous_consistent() {
    let digest_a = "a".repeat(64);
    let digest_b = "b".repeat(64);
    let expected = ("0.1.0", digest_a.as_str());
    let check = |outcomes: Vec<Option<Origin>>, allowed: &[(&str, Option<(&str, &str)>)]| {
        let mut seen = Vec::new();
        for origin in outcomes {
            let origin = origin.unwrap();
            let pair = (origin.version.as_str(), origin.previous());
            let index = allowed
                .iter()
                .position(|candidate| *candidate == pair)
                .unwrap_or_else(|| panic!("unexpected {pair:?}"));
            if !seen.contains(&index) {
                seen.push(index);
            }
        }
        assert_eq!(seen.len(), allowed.len());
    };

    let upgrade_outcomes = interrupt_everywhere_origins(
        || {
            let mut memory = installed("0.1.0");
            memory.staged("0.2.0");
            memory
        },
        |memory| {
            offer(
                memory,
                origin_with_digest("0.2.0", Some("xila"), &digest_b),
                Mode::Upgrade,
            )
            .is_ok()
        },
        &[Some("0.1.0"), Some("0.2.0")],
    );
    check(
        upgrade_outcomes,
        &[("0.1.0", None), ("0.2.0", Some(expected))],
    );

    let upgraded = || {
        let mut memory = installed("0.1.0");
        memory.staged("0.2.0");
        offer(
            &mut memory,
            origin_with_digest("0.2.0", Some("xila"), &digest_b),
            Mode::Upgrade,
        )
        .unwrap();
        memory.staged("0.1.0");
        memory
    };
    let rollback_outcomes = interrupt_everywhere_origins(
        upgraded,
        |memory| {
            offer(
                memory,
                origin_with_digest("0.1.0", Some("xila"), &digest_a),
                Mode::UpgradeOrDowngrade,
            )
            .is_ok()
        },
        &[Some("0.2.0"), Some("0.1.0")],
    );
    check(
        rollback_outcomes,
        &[("0.2.0", Some(expected)), ("0.1.0", None)],
    );
}

#[test]
fn full_disk_upgrade_and_rollback_preserve_previous_consistency() {
    let digest_a = "a".repeat(64);
    let digest_b = "b".repeat(64);
    let expected = ("0.1.0", digest_a.as_str());
    let previous_bundle = format!("{}/.previous-{NAME}", LAYOUT.bundles);
    let staging = LAYOUT.bundle(STAGING);

    // Upgrade completes on a disk that is full until the old bundle is deleted.
    let mut memory = installed("0.1.0");
    memory.staged("0.2.0");
    memory.full_while = Some(previous_bundle.clone());
    offer(
        &mut memory,
        origin_with_digest("0.2.0", Some("xila"), &digest_b),
        Mode::Upgrade,
    )
    .unwrap();
    assert_eq!(assert_consistent(&mut memory).as_deref(), Some("0.2.0"));
    assert_eq!(
        installed_origin(&mut memory).unwrap().previous(),
        Some(expected)
    );

    // Rollback from 0.2.0 to 0.1.0 completes on a full disk and clears previous,
    // both directly and after a power loss between the two renames.
    let mut rollback = memory.clone();
    rollback.staged("0.1.0");
    rollback.full_while = Some(previous_bundle.clone());
    offer(
        &mut rollback,
        origin_with_digest("0.1.0", Some("xila"), &digest_a),
        Mode::UpgradeOrDowngrade,
    )
    .unwrap();
    assert_eq!(assert_consistent(&mut rollback).as_deref(), Some("0.1.0"));
    assert_eq!(installed_origin(&mut rollback).unwrap().previous(), None);

    let mut interrupted = memory.clone();
    interrupted.staged("0.1.0");
    interrupted.budget = Some(3);
    assert!(
        offer(
            &mut interrupted,
            origin_with_digest("0.1.0", Some("xila"), &digest_a),
            Mode::UpgradeOrDowngrade,
        )
        .is_err()
    );
    assert!(!interrupted.entries.contains_key(BUNDLE));
    interrupted.restart();
    interrupted.full_while = Some(previous_bundle);
    block_on(installation::recover(&mut interrupted, &LAYOUT)).unwrap();
    assert_eq!(
        assert_consistent(&mut interrupted).as_deref(),
        Some("0.1.0")
    );
    assert_eq!(installed_origin(&mut interrupted).unwrap().previous(), None);

    // A refused rename rolls back cleanly and keeps the existing previous entry.
    let mut refused = memory.clone();
    refused.staged("0.1.0");
    refused.refused_rename = Some((staging, BUNDLE.into()));
    assert_eq!(
        offer(
            &mut refused,
            origin_with_digest("0.1.0", Some("xila"), &digest_a),
            Mode::UpgradeOrDowngrade,
        ),
        Err(Error::Storage(Failure::NoSpace))
    );
    let recovery = block_on(installation::recover(&mut refused, &LAYOUT)).unwrap();
    assert_eq!(recovery.transaction.unwrap().1, Outcome::RolledBack);
    assert_eq!(assert_consistent(&mut refused).as_deref(), Some("0.2.0"));
    assert_eq!(
        installed_origin(&mut refused).unwrap().previous(),
        Some(expected)
    );

    // Reusing the space of the old origin record works across every rollback cut.
    for budget in 0.. {
        let mut state = memory.clone();
        state.staged("0.1.0");
        state.budget = Some(budget);
        let _ = offer(
            &mut state,
            origin_with_digest("0.1.0", Some("xila"), &digest_a),
            Mode::UpgradeOrDowngrade,
        );
        let cut = state.off;
        state.restart();
        if !cut {
            break;
        }
        state.full_while = Some(LAYOUT.origin(NAME));
        for recovery_budget in 0.. {
            let mut device = state.clone();
            device.budget = Some(recovery_budget);
            let recovered = block_on(installation::recover(&mut device, &LAYOUT)).is_ok();
            device.restart();
            if !recovered {
                block_on(installation::recover(&mut device, &LAYOUT)).unwrap();
            }
            let version = assert_consistent(&mut device).unwrap();
            let current = installed_origin(&mut device).unwrap();
            let expected_previous = if version == "0.2.0" {
                Some(expected)
            } else {
                assert_eq!(version, "0.1.0");
                None
            };
            assert_eq!(current.previous(), expected_previous);
            if recovered {
                break;
            }
        }
    }
}
