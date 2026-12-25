//! Download the files of a registry that a device without a network needs to
//! install one archive (decision record 0040).

use std::process::{Command, Stdio};

use xila_package_manifest::decode_repository;

use super::*;

/// Reads each file with `fetch` and keeps it in `directory`, at its path in the
/// registry. The directory thus has exactly the files that the verification
/// reads.
struct Download<'a, F> {
    repository: &'a Repository,
    directory: &'a Path,
    fetch: F,
}

impl<F: Fn(&str, usize) -> Result<Vec<u8>>> RegistryFiles for Download<'_, F> {
    fn location(&self, relative: &str) -> PathBuf {
        self.repository.file_url(relative).into()
    }

    fn read(&self, relative: &str, limit: usize) -> Result<Vec<u8>> {
        let url = self.repository.file_url(relative);
        // Each error names the file, also when `fetch` does not.
        let bytes =
            (self.fetch)(&url, limit).map_err(|error| invalid(&format!("{url}: {error}")))?;
        let path = self.directory.join(relative);
        fs::create_dir_all(path.parent().expect("a file has a parent"))?;
        write_new_file(&path, &bytes)?;
        Ok(bytes)
    }
}

/// Write the registry files for `archive` to the new directory `output`, in the
/// layout of the registry. `repository` is the repository file of the device: it
/// gives the address and the root key.
///
/// The command verifies the files and the archive as the device does. After an
/// error, there is no output directory.
pub fn download(repository: &Path, archive: &Path, output: &Path) -> Result<()> {
    download_with(repository, archive, output, now()?, fetch)
}

fn download_with(
    repository: &Path,
    archive: &Path,
    output: &Path,
    now: u64,
    fetch: impl Fn(&str, usize) -> Result<Vec<u8>>,
) -> Result<()> {
    if fs::symlink_metadata(output).is_ok() {
        return Err(failure(output, "the output directory exists"));
    }
    let repository = decode_repository(&read_bounded(repository, MAX_MANIFEST_BYTES)?)
        .map_err(|_| failure(repository, "invalid repository file"))?;
    let bytes = fs::read(archive)?;
    // This name and version only select the entry. The entry gives the key and
    // the hash that `verify_archive` checks.
    let manifest =
        xila_package_reader::inspect_unsigned(&bytes).map_err(package_verification_error)?;

    let parent = match output.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let staging = tempfile::Builder::new()
        .prefix(".registry-files-")
        .tempdir_in(parent)?;
    let directory = staging.path().join("files");
    let files = Download {
        repository: &repository,
        directory: &directory,
        fetch,
    };
    let copy = RegistryCopy::open(files, &repository, now)?;
    let entry = copy.entry(&manifest.name, &manifest.version)?;
    copy.verify_rotations(&entry)?;
    verify_archive(&entry, &bytes)?;
    fs::rename(&directory, output)?;
    println!(
        "Verified {} {} from {}: index v{} (expires {})",
        entry.name, entry.version, repository.url, copy.index.version, copy.index.expires,
    );
    println!("{}", output.display());
    Ok(())
}

/// GET `url`. The signatures protect the content of a file. Only HTTPS protects
/// against an older root, because a root has no expiry date.
fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
    curl(url, limit, "=https")
}

/// Only a test uses `protocols` other than HTTPS.
fn curl(url: &str, limit: usize, protocols: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("curl")
        // Ignore the configuration file of the user. It must be the first one.
        .arg("--disable")
        .args(["--silent", "--show-error", "--fail", "--globoff"])
        .args(["--proto", protocols, "--proto-redir", protocols])
        .args(["--location", "--max-redirs", "5"])
        .args(["--connect-timeout", "30", "--max-time", "120"])
        .args(["--url", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| invalid(&format!("cannot start curl for the download: {error}")))?;
    let mut bytes = Vec::new();
    let output = child.stdout.take().expect("standard output is a pipe");
    // The end of this statement closes the pipe, so curl stops at the limit.
    let read = output.take(limit as u64 + 1).read_to_end(&mut bytes);
    let status = child.wait()?;
    read?;
    if bytes.len() > limit {
        return Err(invalid(&format!("larger than {limit} bytes")).into());
    }
    if !status.success() {
        return Err(invalid("the download failed").into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::SigningKey;
    use std::cell::RefCell;
    use xila_package_manifest::{
        FORMAT_VERSION, MAX_DEVICE_INDEX_BYTES, Manifest, SIGNED_DOMAIN, XilaVersion,
    };
    use xila_package_writer::{SourceFile, write_package};

    const URL: &str = "https://registry.example.com";
    const NAME: &str = "com.example.gateway";
    const ENTRY: &str = "packages/com/example/gateway";
    /// The time of the publication.
    const NOW: u64 = 1_000;
    /// The files for version 1.0.0, without the signatures.
    const FIRST: [&str; 3] = [
        ROOT_PATH,
        INDEX_PATH,
        "packages/com/example/gateway/1.0.0.json",
    ];

    /// A published registry with version 1.0.0 of the first package key and
    /// version 2.0.0 of the second one.
    struct Publisher {
        _directory: tempfile::TempDir,
        path: PathBuf,
        requests: RefCell<Vec<String>>,
    }

    impl Publisher {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let publisher = Self {
                path: directory.path().into(),
                _directory: directory,
                requests: RefCell::default(),
            };
            let path = |name: &str| publisher.path(name);
            let (suite, policy) = (Suite::Ed25519, SuitePolicy::Ed25519);
            init(
                &path("registry"),
                &path("keys"),
                "root",
                "repository",
                suite,
                policy,
            )
            .unwrap();
            for key in ["first", "second", "next-root"] {
                let (seed, public) = (format!("{key}.seed"), format!("{key}.pub"));
                crate::key::generate(&path(&seed), &path(&public), suite).unwrap();
            }
            fs::create_dir_all(path("registry").join(ENTRY)).unwrap();
            for (version, key, generation) in [("1.0.0", "first", 1), ("2.0.0", "second", 2)] {
                publisher.archive(version, key, version, b"\0asm");
                entry(
                    &path(&format!("{version}.xpk")),
                    &path(&format!("{key}.pub")),
                    generation,
                    &format!("{URL}/{version}.xpk"),
                    &path("registry").join(format!("{ENTRY}/{version}.json")),
                )
                .unwrap();
            }
            let rotation = path("registry/rotations/com/example/gateway/2.json");
            fs::create_dir_all(rotation.parent().unwrap()).unwrap();
            let (seed, public) = (path("first.seed"), path("second.pub"));
            rotate(NAME, 2, &seed, &public, &rotation).unwrap();
            repository(
                "example",
                URL,
                &path("registry/root.json"),
                &path("registry/root.pub"),
                &path(""),
            )
            .unwrap();
            publisher.publish();
            publisher
        }

        fn path(&self, name: &str) -> PathBuf {
            self.path.join(name)
        }

        /// Write `<file>.xpk`, a signed archive with one program.
        fn archive(&self, version: &str, key: &str, file: &str, program: &[u8]) {
            let path = "executables/gateway.wasm";
            let manifest = Manifest {
                schema: Some(xila_package_manifest::SCHEMA_URL.into()),
                format_version: FORMAT_VERSION,
                name: NAME.into(),
                version: version.into(),
                target: "wasm32-wasip1".into(),
                xila_version: XilaVersion::new(0, 1),
                capabilities: vec![],
                files: vec![xila_package_manifest::ManifestFile {
                    path: path.into(),
                    size: program.len() as u64,
                    sha256: sha256_hex(program),
                }],
                metadata: None,
            };
            let json = xila_package_manifest::encode(&manifest).unwrap();
            let key: SigningKey =
                crate::key::read_signing_key(&self.path(&format!("{key}.seed"))).unwrap();
            let signature = key.sign_document(SIGNED_DOMAIN, json.as_bytes()).unwrap();
            let files = [SourceFile {
                path,
                bytes: program,
            }];
            let mut archive = Vec::new();
            write_package(&mut archive, &manifest, &files, Some(&signature)).unwrap();
            fs::write(self.path(&format!("{file}.xpk")), archive).unwrap();
        }

        /// Replace the published site.
        fn publish(&self) {
            let site = self.path("site");
            if site.exists() {
                fs::remove_dir_all(&site).unwrap();
            }
            sign(
                &self.path("registry"),
                &self.path("registry/root.pub"),
                &self.path("keys/repository.seed"),
                &site,
                Some(NOW),
                30,
            )
            .unwrap();
        }

        fn download_at(&self, archive: &str, now: u64) -> Result<()> {
            self.requests.borrow_mut().clear();
            download_with(
                &self.path("example.json"),
                &self.path(&format!("{archive}.xpk")),
                &self.path("output"),
                now,
                |url, limit| {
                    let relative = url.strip_prefix(URL).unwrap().strip_prefix('/').unwrap();
                    self.requests.borrow_mut().push(relative.into());
                    Ok(read_bounded(&self.path("site").join(relative), limit)?)
                },
            )
        }

        /// The error of a download, which must leave no file.
        fn refusal_at(&self, archive: &str, now: u64) -> String {
            let error = self.download_at(archive, now).unwrap_err().to_string();
            assert!(!self.path("output").exists());
            let staging = sorted_entries(&self.path).unwrap();
            let staging = staging.iter().find(|path| {
                let name = path.file_name().unwrap().to_str().unwrap();
                name.starts_with(".registry-files-")
            });
            assert_eq!(staging, None);
            error
        }

        fn refusal(&self, archive: &str) -> String {
            self.refusal_at(archive, NOW)
        }

        /// Download the files for `archive`. They must be `expected`, with their
        /// signatures, as published, and a device must accept the directory.
        fn accept(&self, archive: &str, expected: &[&str]) {
            self.download_at(archive, NOW).unwrap();
            let output = self.path("output");
            let mut files = Vec::new();
            collect_site(&output, &output, &mut files).unwrap();
            let mut expected: Vec<_> = expected
                .iter()
                .flat_map(|path| [path.to_string(), format!("{path}{SIGNATURE_SUFFIX}")])
                .collect();
            files.sort();
            expected.sort();
            assert_eq!(files, expected);
            for file in &files {
                let published = fs::read(self.path("site").join(file)).unwrap();
                assert_eq!(fs::read(output.join(file)).unwrap(), published, "{file}");
            }
            let mut requests = self.requests.borrow().clone();
            requests.sort();
            assert_eq!(requests, expected);

            let repository = fs::read(self.path("example.json")).unwrap();
            let repository = decode_repository(&repository).unwrap();
            let copy = RegistryCopy::open(output.clone(), &repository, NOW).unwrap();
            let entry = copy.entry(NAME, archive).unwrap();
            copy.verify_rotations(&entry).unwrap();
            fs::remove_dir_all(output).unwrap();
        }
    }

    #[test]
    fn downloads_only_the_files_for_the_archive() {
        let publisher = Publisher::new();
        publisher.accept("1.0.0", &FIRST);
        // A device with the first package key needs the rotation.
        let second = [
            ROOT_PATH,
            INDEX_PATH,
            "packages/com/example/gateway/2.0.0.json",
            "rotations/com/example/gateway/2.json",
        ];
        publisher.accept("2.0.0", &second);
    }

    /// A device follows at most 32 records in one synchronization, but the
    /// package continues to have new keys.
    #[test]
    fn downloads_more_records_than_a_device_follows() {
        let publisher = Publisher::new();
        let path = |name: &str| publisher.path(name);
        let mut previous = "second".to_string();
        for generation in 3..=34 {
            let key = format!("key-{generation}");
            let (seed, public) = (path(&format!("{key}.seed")), path(&format!("{key}.pub")));
            crate::key::generate(&seed, &public, Suite::Ed25519).unwrap();
            let record = path("registry").join(trust::rotation_path(NAME, generation));
            let previous_seed = path(&format!("{previous}.seed"));
            rotate(NAME, generation, &previous_seed, &public, &record).unwrap();
            previous = key;
        }
        publisher.archive("3.0.0", &previous, "3.0.0", b"\0asm");
        entry(
            &path("3.0.0.xpk"),
            &path(&format!("{previous}.pub")),
            34,
            &format!("{URL}/3.0.0.xpk"),
            &path("registry").join(format!("{ENTRY}/3.0.0.json")),
        )
        .unwrap();
        publisher.publish();

        let mut expected = vec![
            ROOT_PATH.to_string(),
            INDEX_PATH.into(),
            format!("{ENTRY}/3.0.0.json"),
        ];
        expected.extend((2..=34).map(|generation| trust::rotation_path(NAME, generation)));
        let expected: Vec<_> = expected.iter().map(String::as_str).collect();
        publisher.accept("3.0.0", &expected);

        // The same check as on a device with the first key, then with the second.
        let registry = path("registry");
        let check = |installed: &str| {
            let file = |version: &str| registry.join(format!("{ENTRY}/{version}.json"));
            check_rotation(&registry, &file(installed), &file("3.0.0"))
        };
        assert!(check("1.0.0").is_err());
        check("2.0.0").unwrap();
    }

    #[test]
    fn refuses_an_entry_whose_key_does_not_end_the_rotations() {
        let publisher = Publisher::new();
        publisher.download_at("2.0.0", NOW).unwrap();
        let repository = fs::read(publisher.path("example.json")).unwrap();
        let repository = decode_repository(&repository).unwrap();
        let copy = RegistryCopy::open(publisher.path("output"), &repository, NOW).unwrap();
        let mut entry = copy.entry(NAME, "2.0.0").unwrap();
        copy.verify_rotations(&entry).unwrap();
        let first = read_public_key(&publisher.path("first.pub")).unwrap();
        entry.package_key = PackageKey::new(2, &first).unwrap();
        let error = copy.verify_rotations(&entry).unwrap_err().to_string();
        assert!(error.contains("rotations"), "{error}");
    }

    /// A later publisher adds a member to each document. This command reads them
    /// as a device does. The check of a publication refuses them.
    #[test]
    fn accepts_added_members_as_a_device_does() {
        let publisher = Publisher::new();
        let site = publisher.path("site");
        let entry = "packages/com/example/gateway/2.0.0.json";
        let rotation = "rotations/com/example/gateway/2.json";
        let replace = |path: &str, text: &str| {
            let (seed, domain) = match path {
                ROOT_PATH => ("keys/root.seed", ROOT_DOMAIN),
                INDEX_PATH => ("keys/repository.seed", INDEX_DOMAIN),
                _ if path == rotation => ("first.seed", ROTATION_DOMAIN),
                _ => ("keys/repository.seed", ENTRY_DOMAIN),
            };
            let key = crate::key::read_signing_key(&publisher.path(seed)).unwrap();
            let signature = key.sign_document(domain, text.as_bytes()).unwrap();
            fs::write(site.join(path), text).unwrap();
            fs::write(signature_path(&site.join(path)), signature).unwrap();
        };
        let extended = |path: &str| {
            let text = fs::read_to_string(site.join(path)).unwrap();
            format!("{},\"added\":1}}", text.strip_suffix('}').unwrap())
        };
        for changed in [&[entry][..], &[rotation], &[entry, rotation]] {
            publisher.publish();
            let index = fs::read(site.join(INDEX_PATH)).unwrap();
            let mut index = decode_index(&index).unwrap();
            for file in &mut index.files {
                if changed.contains(&file.path.as_str()) {
                    let text = extended(&file.path);
                    file.sha256 = sha256_hex(text.as_bytes());
                    file.size = text.len() as u64;
                    replace(&file.path, &text);
                }
            }
            replace(INDEX_PATH, &encode_index(&index).unwrap());
            let root = publisher.path("registry/root.pub");
            let error = verify_signed(&site, &root, None).unwrap_err().to_string();
            assert!(error.contains(changed[0]), "{error}");
            assert!(error.contains("not canonical"), "{error}");
        }
        for path in [INDEX_PATH, ROOT_PATH] {
            replace(path, &extended(path));
        }
        publisher.accept("2.0.0", &[ROOT_PATH, INDEX_PATH, entry, rotation]);
    }

    #[test]
    fn refuses_a_missing_or_changed_file() {
        let publisher = Publisher::new();
        let rotation = "rotations/com/example/gateway/2.json";
        let entry = "packages/com/example/gateway/2.0.0.json";
        for path in [ROOT_PATH, INDEX_PATH, entry, rotation] {
            for name in [path.to_string(), format!("{path}{SIGNATURE_SUFFIX}")] {
                let file = publisher.path("site").join(&name);
                let original = fs::read(&file).unwrap();
                fs::remove_file(&file).unwrap();
                let error = publisher.refusal("2.0.0");
                assert!(error.contains(&name), "{error}");
                let mut changed = original.clone();
                *changed.last_mut().unwrap() ^= 1;
                fs::write(&file, changed).unwrap();
                let error = publisher.refusal("2.0.0");
                assert!(
                    error.contains(path) || error.contains("rotations: "),
                    "{error}"
                );
                fs::write(&file, vec![b' '; MAX_DEVICE_INDEX_BYTES + 1]).unwrap();
                assert!(publisher.refusal("2.0.0").contains("size limit"));
                fs::write(&file, original).unwrap();
            }
        }
        publisher.download_at("2.0.0", NOW).unwrap();
    }

    #[test]
    fn refuses_an_expired_index_and_another_root_key() {
        let publisher = Publisher::new();
        let expired = publisher.refusal_at("1.0.0", NOW + 30 * 86_400);
        assert!(expired.contains("expired"), "{expired}");
        let other = encode_public_key(&read_public_key(&publisher.path("second.pub")).unwrap());
        let other = encode_repository(&Repository::new("example", URL, &other).unwrap()).unwrap();
        fs::write(publisher.path("example.json"), other).unwrap();
        let error = publisher.refusal("1.0.0");
        assert!(error.contains("not made by a trusted key"), "{error}");
        fs::write(publisher.path("example.json"), "{}").unwrap();
        assert!(
            publisher
                .refusal("1.0.0")
                .contains("invalid repository file")
        );
    }

    #[test]
    fn refuses_an_archive_that_the_registry_does_not_authorize() {
        let publisher = Publisher::new();
        publisher.archive("1.0.0", "first", "changed", b"\0asm changed");
        assert!(publisher.refusal("changed").contains("differs"));
        publisher.archive("3.0.0", "first", "unlisted", b"\0asm");
        assert!(publisher.refusal("unlisted").contains("does not list"));
        fs::write(publisher.path("damaged.xpk"), "no archive").unwrap();
        publisher.refusal("damaged");
        assert!(publisher.requests.borrow().is_empty());

        let registry = publisher.path("registry");
        withdraw(&registry, NAME, "1.0.0", Some("unsafe parser"), false).unwrap();
        publisher.publish();
        assert!(publisher.refusal("1.0.0").contains("withdrawn"));
    }

    /// The repository file names the first root key, and only the third root
    /// version has another signer.
    #[test]
    fn downloads_the_root_versions_after_the_pinned_one() {
        let publisher = Publisher::new();
        let registry = publisher.path("registry");
        let next = publisher.path("next-root.pub");
        for (version, seed, id, listed) in [
            (2, "keys/root.seed", "root", Some((next.as_path(), "next"))),
            (3, "next-root.seed", "next", None),
        ] {
            fs::create_dir_all(registry.join(ROOTS_DIRECTORY)).unwrap();
            let retired = registry.join(root_version_path(version - 1));
            let current = registry.join(ROOT_PATH);
            fs::rename(&current, &retired).unwrap();
            fs::rename(signature_path(&current), signature_path(&retired)).unwrap();
            root(
                (&publisher.path(seed), id),
                listed,
                (&publisher.path("keys/repository.pub"), "repository"),
                None,
                version,
                &current,
                SuitePolicy::Ed25519,
            )
            .unwrap();
        }
        fs::copy(&next, registry.join("root.pub")).unwrap();
        publisher.publish();
        let versions = ["roots/1.json", "roots/2.json"];
        publisher.accept("1.0.0", &[&FIRST[..], &versions].concat());
        // A step must hold the version of its name.
        let first = publisher.path("site/roots/1.json");
        let second = publisher.path("site/roots/2.json");
        fs::copy(&second, &first).unwrap();
        fs::copy(signature_path(&second), signature_path(&first)).unwrap();
        let error = publisher.refusal("1.0.0");
        assert!(error.contains("holds version 2"), "{error}");
        publisher.publish();
        fs::remove_file(second).unwrap();
        let error = publisher.refusal("1.0.0");
        assert!(error.contains("roots/2.json"), "{error}");
    }

    /// A server without a trusted key must not select the number of downloads.
    #[test]
    fn stops_at_the_first_refused_root_version() {
        let publisher = Publisher::new();
        let foreign = publisher.path("foreign.json");
        root(
            (&publisher.path("next-root.seed"), "next"),
            None,
            (&publisher.path("keys/repository.pub"), "repository"),
            None,
            1_000,
            &foreign,
            SuitePolicy::Ed25519,
        )
        .unwrap();
        fs::create_dir_all(publisher.path("site/roots")).unwrap();
        for path in [ROOT_PATH, "roots/1.json", "roots/2.json"] {
            let file = publisher.path("site").join(path);
            fs::copy(&foreign, &file).unwrap();
            fs::copy(signature_path(&foreign), signature_path(&file)).unwrap();
        }
        let error = publisher.refusal("1.0.0");
        assert!(error.contains("roots/1.json"), "{error}");
        assert!(error.contains("not made by a trusted key"), "{error}");
        let requests = [
            "root.json",
            "root.json.sig",
            "roots/1.json",
            "roots/1.json.sig",
        ];
        assert_eq!(*publisher.requests.borrow(), requests);
    }

    #[test]
    fn keeps_an_existing_output() {
        let publisher = Publisher::new();
        fs::create_dir(publisher.path("output")).unwrap();
        let error = publisher.download_at("1.0.0", NOW).unwrap_err();
        assert!(error.to_string().contains("exists"));
        assert!(publisher.requests.borrow().is_empty());
    }

    /// Local files replace the server, so the test needs no network.
    #[test]
    fn curl_reads_a_file_within_the_limit_and_only_with_the_protocol() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("file");
        fs::write(&path, b"0123456789").unwrap();
        let url = format!("file://{}", path.display());
        let refusal = |result: Result<Vec<u8>>| result.unwrap_err().to_string();

        assert_eq!(curl(&url, 10, "=file").unwrap(), b"0123456789");
        assert!(refusal(curl(&url, 9, "=file")).contains("larger than 9 bytes"));
        let missing = refusal(curl(&format!("{url}.missing"), 10, "=file"));
        assert!(missing.contains("the download failed"), "{missing}");
        // The command line uses `fetch`, which refuses the same file.
        let refused = refusal(fetch(&url, 10));
        assert!(refused.contains("the download failed"), "{refused}");
    }
}
