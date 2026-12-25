//! Build and sign self-contained Xila bundles (host tool only).
//!
//! The developer edits xila-package.json; build generates .xila/manifest.json
//! containing hashes for all files. The optional tagged detached signature
//! authenticates the exact runtime manifest and hence every declared payload.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use xila_package_bundle::{Inventory, verify_signature};
use xila_package_manifest::{
    DEVELOPER_FORMAT_VERSION, DEVELOPER_MANIFEST_FILENAME, DEVELOPER_SCHEMA_URL, DeveloperManifest,
    MANIFEST_PATH, Manifest, SIGNATURE_PATH, XilaVersion, decode_developer, encode_developer,
};

use crate::{
    InventoryMode, Result, capability, collect_files, hash_file, invalid, manifest_error, native,
    pack, safe_file, service,
    shortcut::{self, Shortcut},
};

fn check_regular_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid("expected a regular file (no symlinks)").into());
    }
    Ok(())
}

fn check_directory(path: &Path) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(invalid("expected a real directory (no symlinks)").into());
    }
    Ok(path.canonicalize()?)
}

fn output_parent(destination: &Path) -> Result<PathBuf> {
    if destination.file_name().is_none() {
        return Err(invalid("output path must end in a name").into());
    }
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    check_directory(parent)
}

fn check_output_outside_source(destination: &Path, source: &Path) -> Result<()> {
    if output_parent(destination)?.starts_with(source) {
        return Err(invalid("output cannot be inside the input directory").into());
    }
    Ok(())
}

fn check_output_absent(destination: &Path) -> Result<()> {
    if fs::symlink_metadata(destination).is_ok() {
        return Err(invalid("destination already exists; refusing to overwrite").into());
    }
    Ok(())
}

fn temporary_directory(destination: &Path) -> Result<PathBuf> {
    let name = destination
        .file_name()
        .ok_or_else(|| invalid("output path must have a filename"))?
        .to_string_lossy();
    Ok(destination.with_file_name(format!(".{name}.xila-build-{}", std::process::id())))
}

fn read_runtime_manifest(path: &Path) -> Result<(Manifest, Vec<u8>)> {
    check_regular_file(path)?;
    let raw = fs::read(path)?;
    let manifest = xila_package_manifest::decode(&raw)
        .map_err(|error| manifest_error("invalid runtime manifest", error))?;
    let canonical = xila_package_manifest::encode(&manifest)
        .map_err(|_| invalid("invalid runtime manifest"))?;
    if canonical.as_bytes() != raw {
        return Err(invalid("noncanonical runtime manifest").into());
    }
    Ok((manifest, raw))
}

/// Prepare a developer-owned source directory. Generated hashes and signature
/// are deliberately absent from this human-authored configuration.
pub struct InitOptions<'a> {
    pub directory: &'a Path,
    pub name: &'a str,
    pub version: &'a str,
    pub target: &'a str,
    pub xila_version: XilaVersion,
    pub entrypoint: Option<&'a str>,
    pub display_name: Option<&'a str>,
    pub standalone: bool,
}

pub fn init(options: InitOptions<'_>) -> Result<()> {
    let InitOptions {
        directory,
        name,
        version,
        target,
        xila_version,
        entrypoint,
        display_name,
        standalone,
    } = options;
    check_output_absent(directory)?;
    if standalone && (entrypoint.is_some() || display_name.is_some()) {
        return Err(invalid("standalone packages do not have application metadata").into());
    }
    let shortcut = if standalone {
        None
    } else {
        let default = if target == "wasm32-wasip1" {
            "executables/main.wasm"
        } else {
            "executables/main"
        };
        Some(Shortcut::for_executable(
            display_name.unwrap_or(name),
            entrypoint.unwrap_or(default),
            target,
        )?)
    };
    let config = DeveloperManifest {
        schema: Some(DEVELOPER_SCHEMA_URL.into()),
        format_version: DEVELOPER_FORMAT_VERSION,
        name: name.into(),
        version: version.into(),
        target: target.into(),
        xila_version,
        capabilities: vec![],
        metadata: None,
    };
    let text = encode_developer(&config).map_err(|_| invalid("invalid authoring metadata"))?;
    fs::create_dir(directory)?;
    let result = (|| -> Result<()> {
        fs::create_dir(directory.join(xila_package_manifest::EXECUTABLES_DIRECTORY))?;
        fs::create_dir(directory.join("resources"))?;
        if let Some(shortcut) = shortcut {
            fs::create_dir(directory.join(shortcut::DIRECTORY))?;
            fs::write(
                directory.join(shortcut::DIRECTORY).join("main.json"),
                miniserde::json::to_string(&shortcut),
            )?;
        }
        fs::write(directory.join(DEVELOPER_MANIFEST_FILENAME), text)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(directory);
    }
    result
}

fn sign_manifest(raw_manifest: &[u8], key_path: &Path) -> Result<Vec<u8>> {
    let signer = crate::key::read_signing_key(key_path)?;
    let signature = signer.sign_document(xila_package_manifest::SIGNED_DOMAIN, raw_manifest)?;
    verify_signature(raw_manifest, &signature, &signer.public_key())
        .map_err(|_| invalid("signature self-check failed"))?;
    Ok(signature)
}

fn inspect_bundle(root: &Path) -> Result<(Manifest, Vec<u8>, Option<Vec<u8>>)> {
    check_directory(&root.join(".xila"))?;
    let (manifest, raw) = read_runtime_manifest(&root.join(MANIFEST_PATH))?;
    let mut signature = None;
    for entry in fs::read_dir(root.join(".xila"))? {
        let entry = entry?;
        check_regular_file(&entry.path())?;
        if entry.file_name() == "manifest.sig" {
            signature = Some(crate::key::read_signature(&entry.path())?);
        } else if entry.file_name() != "manifest.json" {
            return Err(invalid("unexpected .xila metadata").into());
        }
    }
    if fs::symlink_metadata(root.join(DEVELOPER_MANIFEST_FILENAME)).is_ok() {
        return Err(invalid("developer config must not be shipped with the bundle").into());
    }
    let mut actual = Vec::new();
    collect_files(root, root, &mut actual, InventoryMode::Bundle)?;
    actual.sort_by(|a, b| a.path.cmp(&b.path));
    let mut declared = manifest.files.clone();
    declared.sort_by(|a, b| a.path.cmp(&b.path));
    if actual != declared {
        return Err(invalid("bundle file inventory/hashes differ from runtime manifest").into());
    }
    capability::validate(&manifest)?;
    native::validate_bundle(root, &manifest)?;
    shortcut::validate_bundle(root, &manifest)?;
    service::validate_bundle(root, &manifest)?;
    Ok((manifest, raw, signature))
}

/// Construct an unpacked bundle from a folder containing xila-package.json.
///
/// The runtime manifest contains hash+length+path for *every* payload file.
/// --signing-key is optional only for unsigned local development, and must
/// point to an external tagged private seed.
pub fn build(source: &Path, output: &Path, signing_key: Option<&Path>) -> Result<()> {
    let source = check_directory(source)?;
    check_output_outside_source(output, &source)?;
    check_output_absent(output)?;
    if fs::symlink_metadata(source.join(".xila")).is_ok() {
        return Err(invalid(".xila is reserved for generated metadata").into());
    }
    let developer_path = source.join(DEVELOPER_MANIFEST_FILENAME);
    check_regular_file(&developer_path)?;
    let config = decode_developer(&fs::read(&developer_path)?)
        .map_err(|error| manifest_error("invalid developer manifest", error))?;

    let mut files = Vec::new();
    collect_files(&source, &source, &mut files, InventoryMode::Developer)?;
    let mut inventory = Inventory::new();
    for file in files {
        // The native writer uses restricted USTAR and rejects longer names.
        if !file.path.is_ascii() || file.path.len() > 99 {
            return Err(invalid("payload filename must be ASCII and <= 99 bytes").into());
        }
        inventory
            .push(file)
            .map_err(|_| invalid("invalid bundle inventory"))?;
    }
    let manifest = inventory
        .finish(config)
        .map_err(|_| invalid("invalid package file inventory or metadata"))?;
    let raw = xila_package_manifest::encode(&manifest)
        .map_err(|_| invalid("generated runtime manifest failed validation"))?;

    let signature = if let Some(key_path) = signing_key {
        let key_path = key_path.canonicalize()?;
        if key_path.starts_with(&source) {
            return Err(invalid("signing key must be outside source directory").into());
        }
        Some(sign_manifest(raw.as_bytes(), &key_path)?)
    } else {
        None
    };

    let stage = temporary_directory(output)?;
    fs::create_dir(&stage)?; // Exclusive: never remove an existing stage.
    let operation = (|| -> Result<()> {
        fs::create_dir(stage.join(".xila"))?;
        fs::write(stage.join(MANIFEST_PATH), &raw)?;
        if let Some(signature) = &signature {
            fs::write(stage.join(SIGNATURE_PATH), signature)?;
        }
        for file in &manifest.files {
            let from = safe_file(&source, &file.path)?;
            let to = stage.join(&file.path);
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(from, &to)?;
            let (size, sha256) = hash_file(&to, &file.path)?;
            if size != file.size || sha256 != file.sha256 {
                return Err(invalid("payload modified during bundle construction").into());
            }
        }
        let (persisted, persisted_raw, persisted_signature) = inspect_bundle(&stage)?;
        if persisted != manifest || persisted_raw != raw.as_bytes() {
            return Err(invalid("bundle changed during construction").into());
        }
        if let Some(signature) = signature
            && persisted_signature != Some(signature)
        {
            return Err(invalid("signature was not persisted").into());
        }
        check_output_absent(output)?;
        fs::rename(&stage, output)?;
        Ok(())
    })();
    if operation.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    operation
}

/// Export the exact bytes to be signed by an external signer/HSM/KMS/CI.
/// This supports developer-owned signing identities without exposing a key.
pub fn export_signing_payload(bundle: &Path, public_key: &Path, output: &Path) -> Result<()> {
    let root = check_directory(bundle)?;
    check_output_outside_source(output, &root)?;
    check_output_absent(output)?;
    let (_, raw, signature) = inspect_bundle(&root)?;
    if signature.is_some() {
        return Err(invalid("bundle is already signed").into());
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    let key = crate::key::read_public_key(public_key)?;
    let message = xila_package_bundle::signing_message(&raw, &key)
        .map_err(|_| invalid("invalid signing message"))?;
    file.write_all(&message)?;
    file.sync_all()?;
    Ok(())
}

/// Attach a signature made elsewhere, after verifying it against a
/// developer-supplied tagged public key. Never accept blind signatures.
pub fn attach_signature(bundle: &Path, signature: &Path, public_key: &Path) -> Result<()> {
    let root = check_directory(bundle)?;
    let (_, raw, existing) = inspect_bundle(&root)?;
    if existing.is_some() {
        return Err(invalid("bundle is already signed").into());
    }
    let signature = crate::key::read_signature(signature)?;
    let public = crate::key::read_public_key(public_key)?;
    verify_signature(&raw, &signature, &public)
        .map_err(|_| invalid("detached signature did not verify"))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join(SIGNATURE_PATH))?;
    file.write_all(&signature)?;
    file.sync_all()?;
    Ok(())
}

/// Validate manifest, all resources and optional publisher signature.
/// Unsigned bundles are only accepted when no public key was supplied.
pub fn verify(bundle: &Path, public_key: Option<&Path>) -> Result<Manifest> {
    let root = check_directory(bundle)?;
    let (manifest, raw, signature) = inspect_bundle(&root)?;
    if let Some(public_key) = public_key {
        let signature = signature.ok_or_else(|| invalid("signature is missing"))?;
        verify_signature(&raw, &signature, &crate::key::read_public_key(public_key)?)
            .map_err(|_| invalid("bundle signature invalid"))?;
    }
    Ok(manifest)
}

/// Write a deterministic .xpk TAR archive from the *already validated* bundle.
pub fn archive(bundle: &Path, output: &Path) -> Result<()> {
    let root = check_directory(bundle)?;
    check_output_outside_source(output, &root)?;
    check_output_absent(output)?;
    inspect_bundle(&root)?;
    pack(
        &root,
        &root.join(MANIFEST_PATH),
        output,
        fs::symlink_metadata(root.join(SIGNATURE_PATH))
            .is_ok()
            .then(|| root.join(SIGNATURE_PATH))
            .as_deref(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::tempdir;
    use xila_package_manifest::SuitePublicKey;
    use xila_package_manifest::{decode, decode_developer};

    fn setup(root: &Path) -> (PathBuf, PathBuf) {
        let source = root.join("source");
        init(InitOptions {
            directory: &source,
            name: "example.xila.weather",
            version: "1.0.0",
            target: "wasm32-wasip1",
            xila_version: XilaVersion::new(0, 1),
            entrypoint: Some("executables/weather.wasm"),
            display_name: Some("Weather"),
            standalone: false,
        })
        .unwrap();
        fs::write(source.join("executables/weather.wasm"), b"wasm executable").unwrap();
        fs::create_dir_all(source.join("resources/translations")).unwrap();
        fs::write(source.join("resources/icon.png"), b"icon bytes").unwrap();
        fs::write(
            source.join("resources/translations/en.json"),
            b"{\"hello\":\"world\"}",
        )
        .unwrap();
        (source, root.join("Weather.app"))
    }

    #[test]
    fn init_and_build_have_distinct_authoring_and_signed_manifest() {
        let temp = tempdir().unwrap();
        let (source, bundle) = setup(temp.path());
        let authored =
            decode_developer(&fs::read(source.join(DEVELOPER_MANIFEST_FILENAME)).unwrap()).unwrap();
        assert_eq!(authored.name, "example.xila.weather");
        assert_eq!(authored.xila_version, XilaVersion::new(0, 1));
        build(&source, &bundle, None).unwrap();
        assert!(!bundle.join(DEVELOPER_MANIFEST_FILENAME).exists());
        assert!(bundle.join(MANIFEST_PATH).exists());
        assert!(!bundle.join(SIGNATURE_PATH).exists());
        let runtime = decode(&fs::read(bundle.join(MANIFEST_PATH)).unwrap()).unwrap();
        assert_eq!(runtime.xila_version, authored.xila_version);
        assert_eq!(runtime.files.len(), 4);
        assert!(
            runtime
                .files
                .iter()
                .any(|f| f.path == "resources/translations/en.json")
        );
        assert!(runtime.file("shortcuts/main.json").is_some());
        assert!(runtime.file("executables/weather.wasm").is_some());
        assert_eq!(
            fs::read(bundle.join("resources/icon.png")).unwrap(),
            b"icon bytes"
        );
        assert!(verify(&bundle, None).is_ok());
        assert!(
            init(InitOptions {
                directory: &source,
                name: "example.xila.weather",
                version: "1.0.0",
                target: "wasm32-wasip1",
                xila_version: XilaVersion::new(0, 1),
                entrypoint: None,
                display_name: None,
                standalone: false,
            })
            .is_err()
        );
    }

    #[test]
    fn archive_roundtrip_and_detect_resource_tampering() {
        let temp = tempdir().unwrap();
        let (source, bundle) = setup(temp.path());
        build(&source, &bundle, None).unwrap();
        let archive_path = temp.path().join("Weather.xpk");
        archive(&bundle, &archive_path).unwrap();
        let manifest =
            xila_package_reader::inspect_unsigned(&fs::read(&archive_path).unwrap()).unwrap();
        assert_eq!(manifest.files.len(), 4);

        fs::write(bundle.join("resources/icon.png"), b"changed").unwrap();
        assert!(verify(&bundle, None).is_err());
        assert!(archive(&bundle, &temp.path().join("tampered.xpk")).is_err());
        assert!(!temp.path().join("tampered.xpk").exists());
    }

    #[test]
    fn signed_bundle_authenticates_all_resources() {
        let temp = tempdir().unwrap();
        let (source, bundle) = setup(temp.path());
        let private_path = temp.path().join("private.key");
        let public_path = temp.path().join("public.key");
        crate::key::generate(
            &private_path,
            &public_path,
            xila_package_manifest::Suite::Ed25519SlhDsaSha2_128s,
        )
        .unwrap();
        build(&source, &bundle, Some(&private_path)).unwrap();
        assert!(verify(&bundle, Some(&public_path)).is_ok());
        let xpk = temp.path().join("signed.xpk");
        archive(&bundle, &xpk).unwrap();
        let key = crate::key::read_public_key(&public_path).unwrap();
        let bytes = fs::read(&xpk).unwrap();
        let manifest = xila_package_reader::verify_signed(&bytes, &key).unwrap();
        assert_eq!(manifest.files.len(), 4);
        let mut reader = xila_package_reader::StreamingVerifier::new(Some(&key));
        for block in bytes.as_chunks::<512>().0 {
            reader.push(block).unwrap();
        }
        assert_eq!(reader.finish().unwrap().to_manifest().unwrap(), manifest);

        fs::write(bundle.join("resources/translations/en.json"), b"evil").unwrap();
        assert!(verify(&bundle, Some(&public_path)).is_err());
        assert!(archive(&bundle, &temp.path().join("bad.xpk")).is_err());
    }

    #[test]
    fn external_signer_round_trip_and_invalid_signature() {
        let temp = tempdir().unwrap();
        let (source, bundle) = setup(temp.path());
        build(&source, &bundle, None).unwrap();
        let payload = temp.path().join("to-sign.bin");
        let seed = [8u8; 32];
        let signer = SigningKey::from_bytes(&seed);
        let public_path = temp.path().join("public.key");
        fs::write(
            &public_path,
            SuitePublicKey::from_ed25519(signer.verifying_key().as_bytes()).as_bytes(),
        )
        .unwrap();
        export_signing_payload(&bundle, &public_path, &payload).unwrap();
        let signature_path = temp.path().join("signature");
        fs::write(
            &signature_path,
            [
                &[1][..],
                &signer.sign(&fs::read(&payload).unwrap()).to_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        attach_signature(&bundle, &signature_path, &public_path).unwrap();
        assert!(verify(&bundle, Some(&public_path)).is_ok());
        assert!(
            export_signing_payload(&bundle, &public_path, &temp.path().join("other.bin")).is_err()
        );

        let new_bundle = temp.path().join("unsigned.app");
        build(&source, &new_bundle, None).unwrap();
        let wrong_sig = temp.path().join("wrong.sig");
        fs::write(&wrong_sig, [0u8; 64]).unwrap();
        assert!(attach_signature(&new_bundle, &wrong_sig, &public_path).is_err());
        assert!(!new_bundle.join(SIGNATURE_PATH).exists());
    }

    #[test]
    fn reject_unexpected_files_and_invalid_entrypoint() {
        let temp = tempdir().unwrap();
        let (source, bundle) = setup(temp.path());
        fs::remove_file(source.join("executables/weather.wasm")).unwrap();
        assert!(build(&source, &bundle, None).is_err());
        assert!(!bundle.exists());
        fs::write(source.join("executables/weather.wasm"), b"restored").unwrap();
        fs::create_dir(source.join(".xila")).unwrap();
        assert!(build(&source, &bundle, None).is_err());
    }

    #[test]
    fn do_not_overwrite_existing_bundle_or_build_inside_source() {
        let temp = tempdir().unwrap();
        let (source, bundle) = setup(temp.path());
        assert!(build(&source, &source.join("nested.app"), None).is_err());
        fs::create_dir(&bundle).unwrap();
        fs::write(bundle.join("important"), b"keep").unwrap();
        assert!(build(&source, &bundle, None).is_err());
        assert_eq!(fs::read(bundle.join("important")).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlinked_payloads() {
        use std::os::unix::fs::symlink;
        let temp = tempdir().unwrap();
        let (source, bundle) = setup(temp.path());
        symlink(
            source.join("executables/weather.wasm"),
            source.join("shortcut.wasm"),
        )
        .unwrap();
        assert!(build(&source, &bundle, None).is_err());
        assert!(!bundle.exists());
    }

    #[test]
    fn executable_only_package_can_be_built() {
        let temp = tempdir().unwrap();
        let source = temp.path().join("tool");
        init(InitOptions {
            directory: &source,
            name: "dev.xila.tool",
            version: "1.0.0",
            target: "wasm32-wasip1",
            xila_version: XilaVersion::new(0, 1),
            entrypoint: None,
            display_name: None,
            standalone: true,
        })
        .unwrap();
        fs::write(source.join("executables/tool.wasm"), b"standalone wasm").unwrap();
        let bundle = temp.path().join("Tool.app");
        build(&source, &bundle, None).unwrap();
        let manifest = verify(&bundle, None).unwrap();
        assert!(
            manifest
                .files
                .iter()
                .all(|file| !file.path.starts_with("shortcuts/"))
        );
    }
}
