//! Golden fixtures for the signed-data contract of
//! [documentation/signed-data.md](../../../documentation/signed-data.md).
//!
//! The fixed test keys below are public test vectors, never secrets. The
//! checked-in files under `tests/fixtures/golden/` are produced by the host
//! signing code (`SigningKey::sign_document`) and consumed unchanged by the
//! `no_std` verifier tests in `xila-package-verification`, `xila-package-manager`
//! and `xila-package-reader`.
//!
//! Regenerate after an intentional format change with:
//!
//! ```sh
//! cargo test -p xila-package-builder --lib golden::tests::regenerate -- --ignored --nocapture
//! ```
//!
//! `golden_fixtures_match_the_host_signer` then fails until the new bytes are
//! committed, so the host and target sides can never drift silently.

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use xila_package_bundle::{FileHasher, encode_sha256, verify_signature};
    use xila_package_manifest::{
        Archive, ENTRY_DOMAIN, FORMAT_VERSION, INDEX_DOMAIN, INDEX_FORMAT_VERSION,
        INDEX_SCHEMA_URL, Index, IndexFile, Manifest, NamedKey, PackageKey, ROOT_DOMAIN,
        ROOT_SCHEMA_URL, ROTATION_DOMAIN, ROTATION_FORMAT_VERSION, ROTATION_SCHEMA_URL,
        RegistryEntry, Root, Rotation, SCHEMA_URL, SIGNED_DOMAIN, SuitePolicy,
        TRUST_FORMAT_VERSION, XilaVersion, encode_index, encode_public_key, encode_registry_entry,
        encode_root, encode_rotation,
    };
    use xila_package_verification::{Sha256Verifier, Suite, SuitePublicKey};
    use xila_package_writer::{SourceFile, write_package};

    use crate::key::{SigningKey, read_signing_key};

    /// Fixed, public test seeds. They sign only golden fixtures.
    const ROOT_SEED: [u8; 32] = [0x11; 32];
    const REPOSITORY_SEED: [u8; 32] = [0x22; 32];
    const PACKAGE_SEED: [u8; 32] = [0x33; 32];
    const NEXT_PACKAGE_SEED: [u8; 32] = [0x44; 32];

    #[cfg(feature = "fleet")]
    const FLEET_SEED: [u8; 32] = [0x55; 32];

    const SEED_HEADER: &[u8] = b"XILA-SEED-V1\0";
    const ENTRY_PATH: &str = "packages/dev/xila/clock/0.1.0.json";
    const ROTATION_PATH: &str = "rotations/dev/xila/clock/2.json";
    const ARCHIVE_URL: &str = "https://releases.example.com/dev.xila.clock-0.1.0-wasm32-wasip1.xpk";

    fn golden_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/golden")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256Verifier::new();
        hasher.update(bytes).unwrap();
        encode_sha256(&hasher.finalize().unwrap())
    }

    fn seed_file(suite: Suite, seed: &[u8; 32]) -> Vec<u8> {
        [SEED_HEADER, &[suite as u8], seed].concat()
    }

    struct Golden {
        root: Vec<u8>,
        root_signature: Vec<u8>,
        index: Vec<u8>,
        index_signature: Vec<u8>,
        entry: Vec<u8>,
        entry_signature: Vec<u8>,
        rotation: Vec<u8>,
        rotation_signature: Vec<u8>,
        manifest: Vec<u8>,
        manifest_signature: Vec<u8>,
        payload: Vec<u8>,
        archive: Vec<u8>,
    }

    fn build() -> (Golden, SigningKey, SigningKey, SigningKey, SuitePublicKey) {
        let root_key = SigningKey::from_seed(Suite::Ed25519, &ROOT_SEED).unwrap();
        let repository_key = SigningKey::from_seed(Suite::Ed25519, &REPOSITORY_SEED).unwrap();
        let package_key = SigningKey::from_seed(Suite::Ed25519, &PACKAGE_SEED).unwrap();
        let next_key = SigningKey::from_seed(Suite::Ed25519, &NEXT_PACKAGE_SEED)
            .unwrap()
            .public_key();

        let payload = b"\0asm\x01\0\0\0golden clock payload".to_vec();
        let mut executable = FileHasher::new("executables/clock.wasm").unwrap();
        executable.update(&payload).unwrap();
        let manifest = Manifest {
            schema: Some(SCHEMA_URL.into()),
            format_version: FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            version: "0.1.0".into(),
            target: "wasm32-wasip1".into(),
            xila_version: XilaVersion::new(0, 1),
            capabilities: vec![],
            files: vec![executable.finish().unwrap()],
            metadata: None,
        };
        let manifest_json = xila_package_manifest::encode(&manifest).unwrap();
        let manifest_signature = package_key
            .sign_document(SIGNED_DOMAIN, manifest_json.as_bytes())
            .unwrap();
        let mut archive = Vec::new();
        write_package(
            &mut archive,
            &manifest,
            &[SourceFile {
                path: "executables/clock.wasm",
                bytes: &payload,
            }],
            Some(&manifest_signature),
        )
        .unwrap();

        let entry = RegistryEntry::from_manifest(
            &manifest,
            PackageKey::new(1, &package_key.public_key()).unwrap(),
            Archive {
                url: ARCHIVE_URL.into(),
                sha256: sha256_hex(&archive),
                size: archive.len() as u64,
            },
        )
        .unwrap();
        let entry_json = encode_registry_entry(&entry).unwrap();
        let entry_signature = repository_key
            .sign_document(ENTRY_DOMAIN, entry_json.as_bytes())
            .unwrap();

        let rotation = Rotation {
            schema: Some(ROTATION_SCHEMA_URL.into()),
            format_version: ROTATION_FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            generation: 2,
            previous_key: encode_public_key(&package_key.public_key()),
            new_key: encode_public_key(&next_key),
        };
        let rotation_json = encode_rotation(&rotation).unwrap();
        let rotation_signature = package_key
            .sign_document(ROTATION_DOMAIN, rotation_json.as_bytes())
            .unwrap();

        let index = Index {
            schema: Some(INDEX_SCHEMA_URL.into()),
            format_version: INDEX_FORMAT_VERSION,
            version: 1_800_000_000,
            expires: 1_802_592_000,
            files: vec![
                IndexFile {
                    path: ENTRY_PATH.into(),
                    sha256: sha256_hex(entry_json.as_bytes()),
                    size: entry_json.len() as u64,
                    withdrawn: None,
                },
                IndexFile {
                    path: ROTATION_PATH.into(),
                    sha256: sha256_hex(rotation_json.as_bytes()),
                    size: rotation_json.len() as u64,
                    withdrawn: None,
                },
            ],
        };
        let index_json = encode_index(&index).unwrap();
        let index_signature = repository_key
            .sign_document(INDEX_DOMAIN, index_json.as_bytes())
            .unwrap();

        let root = Root {
            schema: Some(ROOT_SCHEMA_URL.into()),
            format_version: TRUST_FORMAT_VERSION,
            firmware_keys: vec![],
            version: 1,
            root_keys: vec![NamedKey {
                id: "golden-root".into(),
                public_key: encode_public_key(&root_key.public_key()),
            }],
            root_policy: SuitePolicy::Ed25519,
            repository_keys: vec![NamedKey {
                id: "golden-repository".into(),
                public_key: encode_public_key(&repository_key.public_key()),
            }],
            repository_policy: SuitePolicy::Ed25519,
            package_policy: SuitePolicy::Ed25519,
        };
        let root_json = encode_root(&root).unwrap();
        let root_signature = root_key
            .sign_document(ROOT_DOMAIN, root_json.as_bytes())
            .unwrap();

        (
            Golden {
                root: root_json.into_bytes(),
                root_signature,
                index: index_json.into_bytes(),
                index_signature,
                entry: entry_json.into_bytes(),
                entry_signature,
                rotation: rotation_json.into_bytes(),
                rotation_signature,
                manifest: manifest_json.into_bytes(),
                manifest_signature,
                payload,
                archive,
            },
            root_key,
            repository_key,
            package_key,
            next_key,
        )
    }

    fn write(directory: &Path, name: &str, bytes: &[u8]) {
        let path = directory.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
    }

    /// The path and the bytes of each fleet file. The list pins the golden
    /// archive.
    #[cfg(feature = "fleet")]
    fn fleet_files(entry: &[u8]) -> [(&'static str, Vec<u8>); 3] {
        use xila_package_manifest::{
            FLEET_LIST_DOMAIN, FLEET_LIST_FORMAT_VERSION, FleetList, FleetPackage, FleetRegistry,
        };
        let entry = xila_package_manifest::decode_registry_entry(entry).unwrap();
        let key = SigningKey::from_seed(Suite::Ed25519, &FLEET_SEED).unwrap();
        let document = xila_package_manifest::encode_fleet_list(&FleetList {
            format_version: FLEET_LIST_FORMAT_VERSION,
            fleet: "com.example.greenhouses".into(),
            group: "north".into(),
            key_generation: 1,
            version: 1,
            registries: vec![FleetRegistry {
                url: "https://registry.example.com".into(),
                packages: vec![FleetPackage {
                    name: entry.name,
                    version: entry.version,
                    archive_sha256: entry.archive.sha256,
                }],
            }],
            remove: vec!["dev.xila.weather".into()],
        })
        .unwrap();
        let mut file = key
            .sign_document(FLEET_LIST_DOMAIN, document.as_bytes())
            .unwrap();
        file.extend_from_slice(document.as_bytes());
        [
            ("test-fleet.seed", seed_file(Suite::Ed25519, &FLEET_SEED)),
            ("test-fleet.pub", key.public_key().as_bytes().to_vec()),
            ("fleet/1/north.list", file),
        ]
    }

    #[cfg(feature = "fleet")]
    #[test]
    fn golden_fleet_files_match_the_host_signer() {
        let directory = golden_dir();
        for (path, bytes) in fleet_files(&fs::read(directory.join(ENTRY_PATH)).unwrap()) {
            assert_eq!(fs::read(directory.join(path)).unwrap(), bytes, "{path}");
        }
    }

    /// Rewrite every golden fixture from the fixed test keys. Run explicitly:
    /// `cargo test -p xila-package-builder --lib golden -- --ignored`.
    #[test]
    #[ignore = "rewrites tests/fixtures/golden; run explicitly after a format change"]
    fn regenerate_golden_fixtures() {
        let directory = golden_dir();
        let (golden, root_key, repository_key, package_key, next_key) = build();
        write(
            &directory,
            "test-root.seed",
            &seed_file(Suite::Ed25519, &ROOT_SEED),
        );
        write(
            &directory,
            "test-repository.seed",
            &seed_file(Suite::Ed25519, &REPOSITORY_SEED),
        );
        write(
            &directory,
            "test-package.seed",
            &seed_file(Suite::Ed25519, &PACKAGE_SEED),
        );
        write(
            &directory,
            "test-root.pub",
            root_key.public_key().as_bytes(),
        );
        write(
            &directory,
            "test-repository.pub",
            repository_key.public_key().as_bytes(),
        );
        write(
            &directory,
            "test-package.pub",
            package_key.public_key().as_bytes(),
        );
        write(&directory, "test-next.pub", next_key.as_bytes());
        write(&directory, "root.json", &golden.root);
        write(&directory, "root.json.sig", &golden.root_signature);
        write(&directory, "index.json", &golden.index);
        write(&directory, "index.json.sig", &golden.index_signature);
        write(&directory, ENTRY_PATH, &golden.entry);
        write(
            &directory,
            &format!("{ENTRY_PATH}.sig"),
            &golden.entry_signature,
        );
        write(&directory, ROTATION_PATH, &golden.rotation);
        write(
            &directory,
            &format!("{ROTATION_PATH}.sig"),
            &golden.rotation_signature,
        );
        write(&directory, "manifest.json", &golden.manifest);
        write(&directory, "manifest.sig", &golden.manifest_signature);
        write(&directory, "executables/clock.wasm", &golden.payload);
        write(&directory, "clock.xpk", &golden.archive);
        #[cfg(feature = "fleet")]
        for (path, bytes) in fleet_files(&golden.entry) {
            write(&directory, path, &bytes);
        }
    }

    /// The host signer must reproduce the checked-in signature bytes exactly.
    #[test]
    fn golden_fixtures_match_the_host_signer() {
        let directory = golden_dir();
        let (golden, root_key, repository_key, package_key, next_key) = build();

        // The in-memory documents equal the checked-in files.
        assert_eq!(golden.root, fs::read(directory.join("root.json")).unwrap());
        assert_eq!(
            golden.index,
            fs::read(directory.join("index.json")).unwrap()
        );
        assert_eq!(golden.entry, fs::read(directory.join(ENTRY_PATH)).unwrap());
        assert_eq!(
            golden.rotation,
            fs::read(directory.join(ROTATION_PATH)).unwrap()
        );
        assert_eq!(
            golden.manifest,
            fs::read(directory.join("manifest.json")).unwrap()
        );
        assert_eq!(
            golden.payload,
            fs::read(directory.join("executables/clock.wasm")).unwrap()
        );
        assert_eq!(
            golden.archive,
            fs::read(directory.join("clock.xpk")).unwrap()
        );

        // The seed files parse through the production key loader and match the
        // keys that produced the fixtures.
        let read = |name: &str| read_signing_key(&directory.join(name)).unwrap();
        assert_eq!(read("test-root.seed").public_key(), root_key.public_key());
        assert_eq!(
            read("test-repository.seed").public_key(),
            repository_key.public_key()
        );
        assert_eq!(
            read("test-package.seed").public_key(),
            package_key.public_key()
        );
        assert_eq!(
            fs::read(directory.join("test-root.pub")).unwrap(),
            root_key.public_key().as_bytes()
        );
        assert_eq!(
            fs::read(directory.join("test-repository.pub")).unwrap(),
            repository_key.public_key().as_bytes()
        );
        assert_eq!(
            fs::read(directory.join("test-package.pub")).unwrap(),
            package_key.public_key().as_bytes()
        );
        assert_eq!(
            fs::read(directory.join("test-next.pub")).unwrap(),
            next_key.as_bytes()
        );

        // Signing each checked-in document again reproduces the checked-in
        // detached signature byte for byte (Ed25519 is deterministic).
        for (seed, domain, document, signature) in [
            ("test-root.seed", ROOT_DOMAIN, "root.json", "root.json.sig"),
            (
                "test-repository.seed",
                INDEX_DOMAIN,
                "index.json",
                "index.json.sig",
            ),
            (
                "test-repository.seed",
                ENTRY_DOMAIN,
                ENTRY_PATH,
                &format!("{ENTRY_PATH}.sig"),
            ),
            (
                "test-package.seed",
                ROTATION_DOMAIN,
                ROTATION_PATH,
                &format!("{ROTATION_PATH}.sig"),
            ),
            (
                "test-package.seed",
                SIGNED_DOMAIN,
                "manifest.json",
                "manifest.sig",
            ),
        ] {
            let signer = read(seed);
            let document = fs::read(directory.join(document)).unwrap();
            let expected = fs::read(directory.join(signature)).unwrap();
            assert_eq!(
                signer.sign_document(domain, &document).unwrap(),
                expected,
                "{signature} is not reproduced by the host signer"
            );
        }

        // The signed manifest verifies under the package key, and the archive
        // rebuilds bit for bit from the checked-in manifest, signature and payload.
        let manifest = fs::read(directory.join("manifest.json")).unwrap();
        let signature = fs::read(directory.join("manifest.sig")).unwrap();
        let payload = fs::read(directory.join("executables/clock.wasm")).unwrap();
        verify_signature(&manifest, &signature, &package_key.public_key()).unwrap();
        let decoded = xila_package_manifest::decode(&manifest).unwrap();
        let mut archive = Vec::new();
        write_package(
            &mut archive,
            &decoded,
            &[SourceFile {
                path: "executables/clock.wasm",
                bytes: &payload,
            }],
            Some(&signature),
        )
        .unwrap();
        assert_eq!(archive, fs::read(directory.join("clock.xpk")).unwrap());
    }
}
