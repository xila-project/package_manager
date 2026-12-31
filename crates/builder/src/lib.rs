#![doc = include_str!("../README.md")]
//!
//! # Library
//!
//! The `xila-package` command line is also a library, so that other host
//! tools (such as the `xila package` subcommand of `xila-project/tools`) run
//! exactly the same code: [`CommandLine`] is the parsed command line,
//! [`execute`] runs it and [`run`] parses and runs raw arguments.
#[cfg(feature = "trust-anchors")]
pub mod anchors;
mod bundle;
mod capability;
mod catalog;
#[cfg(feature = "firmware-update")]
pub mod firmware;
#[cfg(feature = "fleet")]
pub mod fleet;
#[cfg(test)]
mod golden;
mod key;
mod native;
mod presentation;
mod project;
mod python;
mod registry;
mod remap;
mod service;
mod shortcut;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InventoryMode {
    Legacy,
    Developer,
    Bundle,
}
use getargs_derive::{GetArgs, Subcommand};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};
use xila_package_bundle::FileHasher;
use xila_package_manifest::{
    FORMAT_VERSION, Manifest, ManifestFile, Suite, SuitePolicy, XilaVersion,
};
use xila_package_writer::SourceFile;

/// Result of a command: any failure is reported as a boxed error.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn manifest_error(context: &str, error: xila_package_manifest::Error) -> io::Error {
    match error {
        xila_package_manifest::Error::UnsupportedVersion => {
            invalid(&format!("{context}: unsupported format version"))
        }
        xila_package_manifest::Error::UnsupportedSuite => {
            invalid(&format!("{context}: unsupported signature suite of a key"))
        }
        xila_package_manifest::Error::InvalidCapability => invalid(&format!(
            "{context}: invalid capability, or the same one two times"
        )),
        _ => invalid(context),
    }
}

fn package_verification_error(error: xila_package_reader::Error) -> io::Error {
    match error {
        xila_package_reader::Error::UnsupportedManifestVersion => {
            invalid("unsupported package manifest format version")
        }
        _ => invalid("signed package verification failed"),
    }
}

fn hash_file(path: &Path, relative: &str) -> Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher =
        FileHasher::new(relative).map_err(|_| invalid("invalid file path for hashing"))?;
    let mut buffer = [0u8; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher
            .update(&buffer[..read])
            .map_err(|_| invalid("file hashing failed"))?;
    }
    let metadata = hasher
        .finish()
        .map_err(|_| invalid("file hashing failed"))?;
    Ok((metadata.size, metadata.sha256))
}

fn collect_files(
    root: &Path,
    current: &Path,
    output: &mut Vec<ManifestFile>,
    mode: InventoryMode,
) -> Result<()> {
    let mut paths = fs::read_dir(current)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    for path in paths {
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid("symbolic links are not allowed").into());
        }
        if current == root {
            if path.file_name().is_some_and(|name| name == ".xila") {
                if mode == InventoryMode::Bundle && metadata.is_dir() {
                    continue;
                }
                return Err(invalid(".xila is reserved for bundle metadata").into());
            }
            if mode == InventoryMode::Developer
                && path
                    .file_name()
                    .is_some_and(|name| name == xila_package_manifest::DEVELOPER_MANIFEST_FILENAME)
            {
                if !metadata.is_file() {
                    return Err(invalid("developer manifest is not a regular file").into());
                }
                continue;
            }
        }
        if metadata.is_dir() {
            collect_files(root, &path, output, mode)?;
            continue;
        }
        if !metadata.is_file() {
            return Err(invalid("special files are not allowed").into());
        }
        let relative = path.strip_prefix(root)?;
        let mut components = Vec::new();
        for component in relative.iter() {
            components.push(component.to_str().ok_or_else(|| invalid("non-UTF8 path"))?);
        }
        let name = components.join("/");
        xila_package_manifest::validate_path(&name).map_err(|_| {
            invalid(&format!(
                "{name:?}: a file path must be safe and have at most {} printable ASCII characters",
                xila_package_manifest::MAX_PATH_BYTES
            ))
        })?;
        let (size, sha256) = hash_file(&path, &name)?;
        output.push(ManifestFile {
            path: name,
            size,
            sha256,
        });
        if output.len() > xila_package_manifest::MAX_FILES {
            return Err(invalid("too many files").into());
        }
    }
    Ok(())
}

fn write_manifest(output: &Path, manifest: &Manifest) -> Result<()> {
    let text = xila_package_manifest::encode(manifest)
        .map_err(|_| invalid("manifest failed validation"))?;
    fs::write(output, text)?;
    Ok(())
}

fn generate(
    source: &Path,
    output: &Path,
    name: &str,
    version: &str,
    target: &str,
    xila_version: XilaVersion,
) -> Result<()> {
    let root = source.canonicalize()?;
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if parent.canonicalize()?.starts_with(&root) {
        return Err(invalid("output manifest must reside outside the source directory").into());
    }
    let mut files = Vec::new();
    collect_files(&root, &root, &mut files, InventoryMode::Legacy)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = Manifest {
        schema: Some(xila_package_manifest::SCHEMA_URL.into()),
        format_version: FORMAT_VERSION,
        name: name.into(),
        version: version.into(),
        target: target.into(),
        xila_version,
        capabilities: vec![],
        files,
        metadata: None,
    };
    write_manifest(output, &manifest)
}

fn update(source: &Path, manifest_path: &Path) -> Result<()> {
    let bytes = fs::read(manifest_path)?;
    let mut manifest = xila_package_manifest::decode(&bytes)
        .map_err(|error| manifest_error("invalid existing manifest", error))?;
    let root = source.canonicalize()?;
    if manifest_path.canonicalize()?.starts_with(&root) {
        return Err(invalid("manifest must reside outside the source directory").into());
    }
    let mut files = Vec::new();
    collect_files(&root, &root, &mut files, InventoryMode::Legacy)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    manifest.files = files;
    write_manifest(manifest_path, &manifest)
}

fn safe_file(root: &Path, path: &str) -> Result<PathBuf> {
    xila_package_manifest::validate_path(path).map_err(|_| invalid("unsafe file path"))?;
    let mut current = root.to_path_buf();
    for part in path.split('/') {
        current.push(part);
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid("symlink in source path").into());
        }
    }
    if !fs::symlink_metadata(&current)?.is_file() {
        return Err(invalid("expected regular file").into());
    }
    Ok(current)
}

fn pack(
    source: &Path,
    manifest_path: &Path,
    output: &Path,
    signature: Option<&Path>,
) -> Result<()> {
    let root = source.canonicalize()?;
    let raw_manifest = fs::read(manifest_path)?;
    let manifest = xila_package_manifest::decode(&raw_manifest)
        .map_err(|error| manifest_error("invalid manifest", error))?;
    if signature.is_some() {
        let canonical =
            xila_package_manifest::encode(&manifest).map_err(|_| invalid("invalid manifest"))?;
        if canonical.as_bytes() != raw_manifest {
            return Err(invalid("cannot attach a signature to a noncanonical manifest").into());
        }
    }
    let mut bytes = Vec::new();
    for declared in &manifest.files {
        let content = fs::read(safe_file(&root, &declared.path)?)?;
        native::validate_file(&declared.path, &content, &manifest)?;
        bytes.push(content);
    }
    let sources: Vec<_> = manifest
        .files
        .iter()
        .zip(bytes.iter())
        .map(|(declared, bytes)| SourceFile {
            path: &declared.path,
            bytes,
        })
        .collect();

    let signature = signature.map(key::read_signature).transpose()?;

    // Write to a sibling temporary file first; do not leave a partial archive.
    let temporary = output.with_extension("xpk.tmp");
    let operation = (|| -> Result<()> {
        let file = File::create(&temporary)?;
        xila_package_writer::write_package(file, &manifest, &sources, signature.as_deref())?;
        // The reader is a second implementation of framing/inventory checks.
        let archive = fs::read(&temporary)?;
        xila_package_reader::inspect_unsigned(&archive)
            .map_err(|_| invalid("archive verification failed"))?;
        fs::rename(&temporary, output)?;
        Ok(())
    })();
    if operation.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    operation
}

/// Refuse a document that differs from the text that this program writes: an
/// unknown or repeated member, another order, white space or another `$schema`.
pub(crate) fn require_exact(
    name: impl std::fmt::Display,
    encoded: std::result::Result<String, xila_package_manifest::Error>,
    bytes: &[u8],
) -> std::io::Result<()> {
    if encoded.is_ok_and(|text| text.as_bytes() == bytes) {
        return Ok(());
    }
    Err(invalid(&format!("{name}: the document is not canonical")))
}

fn canonical_manifest(manifest: &Path) -> Result<Vec<u8>> {
    let raw = fs::read(manifest)?;
    let decoded = xila_package_manifest::decode(&raw)
        .map_err(|error| manifest_error("invalid manifest", error))?;
    let canonical =
        xila_package_manifest::encode(&decoded).map_err(|_| invalid("invalid manifest"))?;
    if canonical.as_bytes() != raw {
        return Err(invalid("cannot sign a noncanonical manifest").into());
    }
    Ok(raw)
}

fn manifest_signing_payload(manifest: &Path, public_key: &Path, output: &Path) -> Result<()> {
    let raw = canonical_manifest(manifest)?;
    let key = key::read_public_key(public_key)?;
    let message = xila_package_bundle::signing_message(&raw, &key)
        .map_err(|_| invalid("invalid signing message"))?;
    key::write_new(output, &message, false)?;
    Ok(())
}

fn sign_manifest(manifest: &Path, signing_key: &Path, output: &Path) -> Result<()> {
    let raw = canonical_manifest(manifest)?;
    let signer = key::read_signing_key(signing_key)?;
    let signature = signer.sign_document(xila_package_manifest::SIGNED_DOMAIN, &raw)?;
    key::write_new(output, &signature, false)?;
    Ok(())
}

/// Verify a signed archive against a caller-selected tagged public key.
fn verify_archive(archive: &Path, public_key: &Path) -> Result<()> {
    let key = key::read_public_key(public_key)?;
    xila_package_reader::verify_signed(&fs::read(archive)?, &key)
        .map_err(package_verification_error)?;
    Ok(())
}

/// Build and inspect packages for Xila.
#[derive(Debug, GetArgs)]
#[command(name = "xila-package", version)]
pub struct CommandLine<'a> {
    #[command(subcommand)]
    command: Command<'a>,
}

/// Subcommands of [`CommandLine`].
#[derive(Debug, Subcommand)]
pub enum Command<'a> {
    /// Build a Cargo, C or Python project and create a verified .xpk archive.
    Build {
        /// Project directory containing Cargo.toml or xila-package.json.
        project_directory: &'a str,
        /// New .xpk file (default `target/<identifier>-<version>.xpk` in the project).
        #[arg(long)]
        output: Option<&'a str>,
        /// Tagged private seed file or external signer file. Omit it for an
        /// unsigned package.
        #[arg(long)]
        signing_key: Option<&'a str>,
        /// Override the target triple in the project metadata.
        #[arg(long)]
        target: Option<&'a str>,
        /// Select the C build system (make or cmake).
        #[arg(long)]
        build_system: Option<&'a str>,
    },
    /// Generate or update a package manifest.
    Manifest(ManifestCommand<'a>),
    /// Build an unpacked, self-contained application bundle or archive it.
    Bundle(BundleCommand<'a>),
    /// Generate or inspect tagged signing keys (stateless, explicit paths).
    Key(KeyCommand<'a>),
    /// Build, sign and verify signed TLS trust anchor files.
    #[cfg(feature = "trust-anchors")]
    Anchors(anchors::AnchorsCommand<'a>),
    /// Create, sign, verify and inspect signed firmware update files.
    #[cfg(feature = "firmware-update")]
    Firmware(firmware::FirmwareCommand<'a>),
    /// Sign and verify the package lists of a fleet of devices.
    #[cfg(feature = "fleet")]
    Fleet(fleet::FleetCommand<'a>),
    /// Generate or check registry entries for released, signed archives.
    Registry(RegistryCommand<'a>),
    /// Build, check or inspect the presentation document (README and desk
    /// icon) that catalogs show for a package version.
    Presentation(PresentationCommand<'a>),
    /// Check which device targets can run a package target.
    Target(TargetCommand<'a>),
    /// Verify a signed archive against an externally trusted raw public key.
    Verify {
        archive: &'a str,
        public_key: &'a str,
    },
    /// Create an archive from the validated manifest and source files.
    Pack {
        /// Directory containing the application payload files.
        directory: &'a str,
        /// Path to the manifest JSON file.
        manifest: &'a str,
        /// Destination archive path.
        output: &'a str,
        /// Optional suite-tagged signature prepared outside this tool.
        signature: Option<&'a str>,
    },
}

#[derive(Debug, GetArgs)]
pub struct RegistryCommand<'a> {
    #[command(subcommand)]
    command: RegistryOperation<'a>,
}

#[derive(Debug, Subcommand)]
pub enum RegistryOperation<'a> {
    /// Write the registry entry of a signed archive; never overwrites.
    Entry {
        /// Signed .xpk archive.
        archive: &'a str,
        /// Tagged public key of the package.
        public_key: &'a str,
        /// HTTPS download URL of the archive.
        url: &'a str,
        /// New registry entry JSON file.
        output: &'a str,
        /// Package key generation (default 1).
        #[arg(long)]
        generation: Option<&'a str>,
    },
    /// Check registry entries and rotation chains. With --archives, also check the archives.
    Check {
        /// Registry root containing packages and rotations.
        root: &'a str,
        /// Directory of downloaded .xpk archives, named after their URLs.
        #[arg(long)]
        archives: Option<&'a str>,
        /// Approved registry checkout for validating publication changes.
        #[arg(long)]
        previous: Option<&'a str>,
    },
    /// Check that a registry entry describes exactly a signed archive.
    Verify {
        /// Registry entry JSON file.
        entry: &'a str,
        /// Signed .xpk archive.
        archive: &'a str,
    },
    /// Create a rotation record and sign it with the previous package key.
    Rotate {
        /// Package identifier.
        name: &'a str,
        /// New package key generation.
        generation: u32,
        /// Private seed or external signer file of the previous package key.
        previous_seed: &'a str,
        /// Tagged public key of the new package key.
        new_public_key: &'a str,
        /// New rotation JSON file. The signature goes next to it.
        output: &'a str,
    },
    /// Withdraw a published version: devices refuse to install it, and an
    /// upgrade skips it. Edits the registry checkout, needs no key, and applies
    /// at the next `registry sign`.
    Withdraw {
        /// Registry root containing packages.
        root: &'a str,
        /// Package identifier.
        name: &'a str,
        /// Published version.
        version: &'a str,
        /// Why the version must not be installed: 1 to 96 printable ASCII
        /// characters, for the warning of the device.
        #[arg(long)]
        reason: &'a str,
        /// Check and print the change, but write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Take back the withdrawal of a version. Applies at the next `registry sign`.
    Reinstate {
        /// Registry root containing packages and withdrawals.
        root: &'a str,
        /// Package identifier.
        name: &'a str,
        /// Withdrawn version.
        version: &'a str,
        /// Check and print the change, but write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Verify the chain from a trusted entry to an offered entry.
    CheckRotation {
        /// Registry root containing rotations.
        root: &'a str,
        /// Trusted entry JSON file.
        previous: &'a str,
        /// Offered entry JSON file.
        offered: &'a str,
    },
    /// Check that an ownership claim names the exact namespace for a first entry.
    CheckOwner {
        /// First registry entry JSON file.
        entry: &'a str,
        /// Namespace ownership claim JSON file.
        claim: &'a str,
    },
    /// Write a root-signed root.json (and root.json.sig) naming the root and
    /// repository keys. Run offline with the root key; never overwrites.
    Root {
        /// Private seed or external signer file of the root key.
        root_seed: &'a str,
        /// Identifier of the root key, e.g. root-2026.
        root_id: &'a str,
        /// Tagged public key of the repository key.
        repository_public_key: &'a str,
        /// Identifier of the repository key, e.g. repository-2026.
        repository_id: &'a str,
        /// Root version; must increase with every new root.
        version: u64,
        /// New root.json file (the signature is written next to it).
        output: &'a str,
        /// Package suite policy: ed25519, ed25519-or-hybrid or hybrid-required.
        #[arg(long)]
        package_policy: Option<&'a str>,
        /// Directory of one to four tagged firmware public keys named `<identifier>.pub`.
        #[arg(long)]
        firmware_keys: Option<&'a str>,
        /// Tagged public key that will sign the next root version. Use it to
        /// replace the root key; needs --next-root-id.
        #[arg(long)]
        next_root_public_key: Option<&'a str>,
        /// Identifier of the next root key.
        #[arg(long)]
        next_root_id: Option<&'a str>,
    },
    /// Check a registry, then write it signed by the repository key into a
    /// new directory with signed entries and index, and the existing signed rotations.
    Sign {
        /// Registry root containing root.json, packages and rotations.
        registry: &'a str,
        /// Tagged public key of the root key (as pinned on devices).
        root_public_key: &'a str,
        /// Private seed or external signer file of a repository key listed in
        /// root.json.
        repository_seed: &'a str,
        /// New output directory.
        output: &'a str,
        /// Index version (default: current Unix time).
        #[arg(long)]
        version: Option<&'a str>,
        /// Days until the index expires (default 30).
        #[arg(long)]
        expires_in_days: Option<&'a str>,
    },
    /// Create a new registry: root key, repository key, signed root.json and
    /// the empty layout. Private keys go outside the registry; never overwrites.
    Init {
        /// New registry directory (must be absent or empty).
        directory: &'a str,
        /// Directory for the private seeds, outside the registry (created
        /// owner-only if absent; an existing one must be empty and, on Unix,
        /// 0700, and is left untouched; other platforms only check that it is
        /// empty).
        key_directory: &'a str,
        /// Identifier of the root key (default root).
        #[arg(long)]
        root_id: Option<&'a str>,
        /// Identifier of the repository key (default repository).
        #[arg(long)]
        repository_id: Option<&'a str>,
        /// Suite name of the root and repository keys. Defaults to ed25519.
        #[arg(long)]
        suite: Option<&'a str>,
        /// Package suite policy: ed25519, ed25519-or-hybrid (default) or
        /// hybrid-required.
        #[arg(long)]
        package_policy: Option<&'a str>,
    },
    /// Print the fingerprint of a raw public key, as devices show it before
    /// trusting a repository's root key.
    Fingerprint {
        /// Tagged public key file.
        public_key: &'a str,
    },
    /// Write the file that configures a registry in the storage image of a
    /// device, with its root key and the version of the root that this key
    /// signed. Never overwrites.
    Repository {
        /// Name of the registry on the device, e.g. community.
        name: &'a str,
        /// HTTPS base URL of the registry.
        url: &'a str,
        /// Current root.json of the registry. Its signature must be the
        /// sibling .sig file.
        root: &'a str,
        /// Tagged public key that signed this root.
        root_public_key: &'a str,
        /// Directory of the new file `<name>.json` (created if absent).
        directory: &'a str,
    },
    /// Download the signed files that a device needs to install an archive
    /// without a network, and verify them as the device does. Needs `curl`.
    Download {
        /// Repository file of the device, `<name>.json`: the address and the
        /// root key of the registry.
        repository: &'a str,
        /// Signed .xpk archive that the device will install.
        archive: &'a str,
        /// New directory, for `package install ARCHIVE --registry-files`.
        output: &'a str,
    },
    /// Verify a signed registry from the pinned root key, as a device would.
    VerifySigned {
        /// Signed registry directory (output of `registry sign`).
        site: &'a str,
        /// Tagged public key of the root key.
        root_public_key: &'a str,
        /// Reject an index expired at this Unix time (default: now; 0 skips).
        #[arg(long)]
        now: Option<&'a str>,
    },
}

fn parse_number(value: Option<&str>, name: &str) -> Result<Option<u64>> {
    value
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| invalid(&format!("--{name} must be a non-negative integer")).into())
        })
        .transpose()
}

/// The suite of a new key. Without a name, Ed25519.
fn parse_suite(name: Option<&str>) -> Result<Suite> {
    Ok(name
        .map(Suite::from_name)
        .transpose()?
        .unwrap_or(Suite::Ed25519))
}

fn parse_package_policy(name: Option<&str>) -> Result<SuitePolicy> {
    match name {
        Some("ed25519") => Ok(SuitePolicy::Ed25519),
        None | Some("ed25519-or-hybrid") => Ok(SuitePolicy::Ed25519OrHybrid),
        Some("hybrid-required") => Ok(SuitePolicy::HybridRequired),
        Some(_) => Err(invalid("unknown package suite policy").into()),
    }
}

#[derive(Debug, GetArgs)]
pub struct TargetCommand<'a> {
    #[command(subcommand)]
    command: TargetOperation<'a>,
}

#[derive(Debug, Subcommand)]
pub enum TargetOperation<'a> {
    /// Check that a package built for one target runs on a device target,
    /// as devices do before installation; fails when it does not.
    Compatible {
        /// Target of the package, e.g. riscv32imc-unknown-none-elf.
        package: &'a str,
        /// Target of the device, e.g. riscv32imac-unknown-none-elf.
        device: &'a str,
    },
}

fn target_compatible(package: &str, device: &str) -> Result<()> {
    if !xila_package_manifest::target_compatible(package, device) {
        return Err(invalid(&format!("a package for {package} does not run on {device}")).into());
    }
    println!("A package for {package} runs on {device}");
    Ok(())
}

#[derive(Debug, GetArgs)]
pub struct PresentationCommand<'a> {
    #[command(subcommand)]
    command: PresentationOperation<'a>,
}

#[derive(Debug, Subcommand)]
pub enum PresentationOperation<'a> {
    /// Write the presentation document named by the `presentation` section
    /// of a developer manifest; never overwrites.
    Build {
        /// Developer manifest with a `presentation` section.
        manifest: &'a str,
        /// Directory that the README and icon paths are relative to.
        source_directory: &'a str,
        /// HTTPS URL of the source directory at the released commit, ending
        /// with `/`, for example
        /// `https://raw.githubusercontent.com/<owner>/<repository>/<commit>/<directory>/`.
        base_url: &'a str,
        /// New presentation document.
        output: &'a str,
    },
    /// Check that a README file is the one that a presentation document pins.
    Check {
        /// Presentation document.
        document: &'a str,
        /// README file.
        readme: &'a str,
    },
    /// Print the README URL, size, digest and the icon of a presentation document.
    Inspect {
        /// Presentation document.
        document: &'a str,
    },
}

#[derive(Debug, GetArgs)]
pub struct KeyCommand<'a> {
    #[command(subcommand)]
    command: KeyOperation<'a>,
}

#[derive(Debug, Subcommand)]
pub enum KeyOperation<'a> {
    /// Generate a signed-package or registry key pair.
    Generate {
        /// New tagged private seed file (created owner-only).
        seed: &'a str,
        /// New suite-tagged public key file.
        public_key: &'a str,
        /// Suite name. Defaults to ed25519.
        #[arg(long)]
        suite: Option<&'a str>,
    },
    /// Write the tagged public key of a private seed or an external signer.
    Public {
        /// Existing tagged private seed file or external signer file.
        seed: &'a str,
        /// New suite-tagged public key file.
        public_key: &'a str,
    },
    /// Print a public key file as `<suite>:<base64>`, the text that registry
    /// documents and `package repository add --root-key` on a device use.
    Print {
        /// Suite-tagged public key file.
        public_key: &'a str,
    },
}

#[derive(Debug, GetArgs)]
pub struct BundleCommand<'a> {
    #[command(subcommand)]
    command: BundleOperation<'a>,
}

#[derive(Debug, Subcommand)]
pub enum BundleOperation<'a> {
    /// Create the developer source layout and editable xila-package.json.
    Init {
        /// New directory to create (must not exist).
        directory: &'a str,
        /// Reverse-DNS application/package identifier, e.g. example.xila.weather.
        name: &'a str,
        /// Version string.
        version: &'a str,
        /// Target architecture (e.g. wasm32-wasip1).
        target: &'a str,
        /// Minimum Xila version (major.minor).
        #[arg(long, value_name = "major.minor")]
        xila_version: XilaVersion,
        /// Bundle-relative executable path (default executables/main.wasm, or
        /// executables/main.py for the target micropython).
        #[arg(long)]
        entrypoint: Option<&'a str>,
        /// Fallback launcher name (default package identifier).
        #[arg(long)]
        display_name: Option<&'a str>,
        /// Initialize a standalone executable package without a launcher shortcut.
        #[arg(long)]
        standalone: bool,
    },
    /// Generate the final hashed .xila manifest and unpacked bundle directory.
    Build {
        /// Directory containing editable xila-package.json and all payload files.
        directory: &'a str,
        /// New output bundle directory (must not exist).
        output: &'a str,
        /// Optional private seed or external signer file outside source.
        #[arg(long)]
        signing_key: Option<&'a str>,
    },
    /// Export domain-separated manifest bytes for external signing/HSM/CI.
    SigningPayload {
        /// Previously built, unsigned bundle.
        directory: &'a str,
        /// Tagged public key of the external signer.
        public_key: &'a str,
        /// File to create containing the exact message to sign.
        output: &'a str,
    },
    /// Verify and attach an externally produced signature to a built bundle.
    AttachSignature {
        /// Previously built, unsigned bundle.
        directory: &'a str,
        /// Suite-tagged detached signature.
        signature: &'a str,
        /// Suite-tagged public key for signature verification.
        public_key: &'a str,
    },
    /// Verify every payload hash and optionally the package signature.
    Verify {
        /// Previously built bundle directory.
        directory: &'a str,
        /// Trusted public key (required for authentication, not just integrity).
        #[arg(long)]
        public_key: Option<&'a str>,
    },
    /// Create a deterministic .xpk archive from a completed bundle directory.
    Archive {
        /// Path to the self-contained bundle directory.
        directory: &'a str,
        /// Destination .xpk archive.
        output: &'a str,
    },
}

#[derive(Debug, GetArgs)]
pub struct ManifestCommand<'a> {
    #[command(subcommand)]
    command: ManifestOperation<'a>,
}

#[derive(Debug, Subcommand)]
pub enum ManifestOperation<'a> {
    /// Generate a manifest for an application directory.
    Generate {
        /// Directory containing payload files.
        directory: &'a str,
        /// Output path for the manifest JSON file.
        manifest: &'a str,
        /// Package identifier, for example dev.xila.calculator.
        name: &'a str,
        /// Package version.
        version: &'a str,
        /// Target architecture.
        target: &'a str,
        /// Minimum Xila version (major.minor).
        #[arg(long, value_name = "major.minor")]
        xila_version: XilaVersion,
    },
    /// Export the exact canonical manifest signing payload.
    SigningPayload {
        manifest: &'a str,
        public_key: &'a str,
        output: &'a str,
    },
    /// Sign a canonical manifest with a private seed or an external signer.
    Sign {
        manifest: &'a str,
        signing_key: &'a str,
        output: &'a str,
    },
    /// Refresh file sizes and hashes in an existing manifest.
    Update {
        /// Directory containing payload files.
        directory: &'a str,
        /// Path of the manifest to update.
        manifest: &'a str,
    },
}

/// Parse `arguments` (without the program name) and run the command.
///
/// Help and version requests are printed to the standard output.
pub fn run<'a>(arguments: impl Iterator<Item = &'a str>) -> Result<()> {
    let command_line = match CommandLine::from_args(arguments) {
        Ok(command_line) => command_line,
        Err(error) if error.is_help() || error.is_version() => {
            println!("{error}");
            return Ok(());
        }
        Err(error) => return Err(invalid(&error.to_string()).into()),
    };
    execute(command_line)
}

/// Run an already parsed command line.
pub fn execute(command_line: CommandLine<'_>) -> Result<()> {
    match command_line.command {
        Command::Build {
            project_directory,
            output,
            signing_key,
            target,
            build_system,
        } => project::build(
            Path::new(project_directory),
            output.map(Path::new),
            signing_key.map(Path::new),
            target,
            build_system,
        ),
        Command::Manifest(ManifestCommand { command }) => match command {
            ManifestOperation::Generate {
                directory,
                manifest,
                name,
                version,
                target,
                xila_version,
            } => generate(
                Path::new(directory),
                Path::new(manifest),
                name,
                version,
                target,
                xila_version,
            ),
            ManifestOperation::SigningPayload {
                manifest,
                public_key,
                output,
            } => manifest_signing_payload(
                Path::new(manifest),
                Path::new(public_key),
                Path::new(output),
            ),
            ManifestOperation::Sign {
                manifest,
                signing_key,
                output,
            } => sign_manifest(
                Path::new(manifest),
                Path::new(signing_key),
                Path::new(output),
            ),
            ManifestOperation::Update {
                directory,
                manifest,
            } => update(Path::new(directory), Path::new(manifest)),
        },
        Command::Bundle(BundleCommand { command }) => match command {
            BundleOperation::Init {
                directory,
                name,
                version,
                target,
                xila_version,
                entrypoint,
                display_name,
                standalone,
            } => bundle::init(bundle::InitOptions {
                directory: Path::new(directory),
                name,
                version,
                target,
                xila_version,
                entrypoint,
                display_name,
                standalone,
            }),
            BundleOperation::Build {
                directory,
                output,
                signing_key,
            } => bundle::build(
                Path::new(directory),
                Path::new(output),
                signing_key.map(Path::new),
            ),
            BundleOperation::SigningPayload {
                directory,
                public_key,
                output,
            } => bundle::export_signing_payload(
                Path::new(directory),
                Path::new(public_key),
                Path::new(output),
            ),
            BundleOperation::AttachSignature {
                directory,
                signature,
                public_key,
            } => bundle::attach_signature(
                Path::new(directory),
                Path::new(signature),
                Path::new(public_key),
            ),
            BundleOperation::Verify {
                directory,
                public_key,
            } => {
                bundle::verify(Path::new(directory), public_key.map(Path::new))?;
                Ok(())
            }
            BundleOperation::Archive { directory, output } => {
                bundle::archive(Path::new(directory), Path::new(output))
            }
        },
        Command::Presentation(PresentationCommand { command }) => match command {
            PresentationOperation::Build {
                manifest,
                source_directory,
                base_url,
                output,
            } => presentation::build(
                Path::new(manifest),
                Path::new(source_directory),
                base_url,
                Path::new(output),
            ),
            PresentationOperation::Check { document, readme } => {
                presentation::check(Path::new(document), Path::new(readme))
            }
            PresentationOperation::Inspect { document } => {
                presentation::inspect(Path::new(document))
            }
        },
        Command::Target(TargetCommand { command }) => match command {
            TargetOperation::Compatible { package, device } => target_compatible(package, device),
        },
        Command::Key(KeyCommand { command }) => match command {
            KeyOperation::Generate {
                seed,
                public_key,
                suite,
            } => key::generate(Path::new(seed), Path::new(public_key), parse_suite(suite)?),
            KeyOperation::Public { seed, public_key } => {
                key::public(Path::new(seed), Path::new(public_key))
            }
            KeyOperation::Print { public_key } => key::print(Path::new(public_key)),
        },
        #[cfg(feature = "trust-anchors")]
        Command::Anchors(command) => anchors::execute(command),
        #[cfg(feature = "firmware-update")]
        Command::Firmware(command) => firmware::execute(command),
        #[cfg(feature = "fleet")]
        Command::Fleet(command) => fleet::execute(command),
        Command::Registry(RegistryCommand { command }) => match command {
            RegistryOperation::Entry {
                archive,
                public_key,
                url,
                output,
                generation,
            } => (|| {
                let generation = parse_number(generation, "generation")?.unwrap_or(1);
                let generation =
                    u32::try_from(generation).map_err(|_| invalid("invalid key generation"))?;
                registry::entry(
                    Path::new(archive),
                    Path::new(public_key),
                    generation,
                    url,
                    Path::new(output),
                )
            })(),
            RegistryOperation::Verify { entry, archive } => {
                registry::verify(Path::new(entry), Path::new(archive))
            }
            RegistryOperation::Rotate {
                name,
                generation,
                previous_seed,
                new_public_key,
                output,
            } => registry::rotate(
                name,
                generation,
                Path::new(previous_seed),
                Path::new(new_public_key),
                Path::new(output),
            ),
            RegistryOperation::Withdraw {
                root,
                name,
                version,
                reason,
                dry_run,
            } => registry::withdraw(Path::new(root), name, version, Some(reason), dry_run),
            RegistryOperation::Reinstate {
                root,
                name,
                version,
                dry_run,
            } => registry::withdraw(Path::new(root), name, version, None, dry_run),
            RegistryOperation::CheckRotation {
                root,
                previous,
                offered,
            } => registry::check_rotation(Path::new(root), Path::new(previous), Path::new(offered)),
            RegistryOperation::CheckOwner { entry, claim } => {
                registry::check_owner(Path::new(entry), Path::new(claim))
            }
            RegistryOperation::Check {
                root,
                archives,
                previous,
            } => registry::check(
                Path::new(root),
                archives.map(Path::new),
                previous.map(Path::new),
            ),
            RegistryOperation::Root {
                root_seed,
                root_id,
                repository_public_key,
                repository_id,
                version,
                output,
                package_policy,
                firmware_keys,
                next_root_public_key,
                next_root_id,
            } => registry::root(
                (Path::new(root_seed), root_id),
                match (next_root_public_key, next_root_id) {
                    (Some(key), Some(id)) => Some((Path::new(key), id)),
                    (None, None) => None,
                    _ => {
                        return Err(invalid(
                            "use --next-root-public-key and --next-root-id together",
                        )
                        .into());
                    }
                },
                (Path::new(repository_public_key), repository_id),
                firmware_keys.map(Path::new),
                version,
                Path::new(output),
                parse_package_policy(package_policy)?,
            ),
            RegistryOperation::Sign {
                registry: directory,
                root_public_key,
                repository_seed,
                output,
                version,
                expires_in_days,
            } => (|| {
                registry::sign(
                    Path::new(directory),
                    Path::new(root_public_key),
                    Path::new(repository_seed),
                    Path::new(output),
                    parse_number(version, "version")?,
                    parse_number(expires_in_days, "expires-in-days")?.unwrap_or(30),
                )
            })(),
            RegistryOperation::Init {
                directory,
                key_directory,
                root_id,
                repository_id,
                suite,
                package_policy,
            } => registry::init(
                Path::new(directory),
                Path::new(key_directory),
                root_id.unwrap_or("root"),
                repository_id.unwrap_or("repository"),
                parse_suite(suite)?,
                parse_package_policy(package_policy)?,
            ),
            RegistryOperation::Fingerprint { public_key } => {
                registry::fingerprint(Path::new(public_key))
            }
            RegistryOperation::Repository {
                name,
                url,
                root,
                root_public_key,
                directory,
            } => registry::repository(
                name,
                url,
                Path::new(root),
                Path::new(root_public_key),
                Path::new(directory),
            ),
            RegistryOperation::Download {
                repository,
                archive,
                output,
            } => registry::download(Path::new(repository), Path::new(archive), Path::new(output)),
            RegistryOperation::VerifySigned {
                site,
                root_public_key,
                now,
            } => (|| {
                let now = match parse_number(now, "now")? {
                    Some(0) => None,
                    Some(now) => Some(now),
                    None => Some(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_err(|_| invalid("system clock is before 1970"))?
                            .as_secs(),
                    ),
                };
                registry::verify_signed(Path::new(site), Path::new(root_public_key), now)
            })(),
        },
        Command::Verify {
            archive,
            public_key,
        } => verify_archive(Path::new(archive), Path::new(public_key)),
        Command::Pack {
            directory,
            manifest,
            output,
            signature,
        } => pack(
            Path::new(directory),
            Path::new(manifest),
            Path::new(output),
            signature.map(Path::new),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_format_or_suite_has_its_own_message() {
        use xila_package_manifest::Error;
        let message = |error| manifest_error("invalid root", error).to_string();
        assert_eq!(message(Error::InvalidRoot), "invalid root");
        assert_eq!(
            message(Error::UnsupportedVersion),
            "invalid root: unsupported format version"
        );
        assert_eq!(
            message(Error::UnsupportedSuite),
            "invalid root: unsupported signature suite of a key"
        );
    }

    #[test]
    fn run_prints_help_and_version_without_error() {
        assert!(run(["--help"].into_iter()).is_ok());
        assert!(run(["--version"].into_iter()).is_ok());
        assert!(run(["bundle", "--help"].into_iter()).is_ok());
    }

    #[test]
    fn target_compatible_reports_incompatible_targets() {
        let check = |package, device| run(["target", "compatible", package, device].into_iter());
        assert!(
            check(
                "riscv32imc-unknown-none-elf",
                "riscv32imac-unknown-none-elf"
            )
            .is_ok()
        );
        let error = check(
            "riscv32imac-unknown-none-elf",
            "riscv32imc-unknown-none-elf",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("does not run on"), "{error}");
        assert!(check("wasm32-wasip1", "riscv32imc-unknown-none-elf").is_err());
    }

    #[test]
    fn an_inventory_names_the_file_with_a_refused_path() {
        for name in ["caf\u{e9}.txt".to_string(), "a".repeat(100)] {
            let directory = tempfile::tempdir().unwrap();
            fs::write(directory.path().join(&name), b"").unwrap();
            let root = directory.path();
            let error = collect_files(root, root, &mut Vec::new(), InventoryMode::Legacy)
                .unwrap_err()
                .to_string();
            assert!(error.contains(&format!("{name:?}")), "{error}");
            assert!(error.contains("at most 99"), "{error}");
        }
    }

    #[test]
    fn run_rejects_unknown_subcommands() {
        let error = run(["unknown"].into_iter()).unwrap_err();
        assert!(error.to_string().contains("unknown"));
    }

    #[test]
    fn parsed_command_lines_can_be_executed_separately() {
        let command_line = CommandLine::from_args(["key", "public"].into_iter());
        assert!(command_line.is_err(), "missing arguments are reported");
        let directory = std::env::temp_dir().join(format!(
            "xila-package-builder-library-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let seed = directory.join("seed");
        let public_key = directory.join("public");
        let arguments = [
            "key",
            "generate",
            seed.to_str().unwrap(),
            public_key.to_str().unwrap(),
        ];
        execute(CommandLine::from_args(arguments.into_iter()).unwrap()).unwrap();
        assert_eq!(fs::read(&public_key).unwrap().len(), 33);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn executes_the_presentation_commands() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(
            root.join("xila-package.json"),
            br#"{"format_version":3,"name":"dev.xila.calculator","version":"0.6.0","target":"wasm32-wasip1","xila_version":"0.1","capabilities":[],"metadata":null,"presentation":{"readme":"README.md"}}"#,
        )
        .unwrap();
        fs::write(root.join("README.md"), b"# Calculator\n").unwrap();
        let path = |name: &str| root.join(name).to_str().unwrap().to_string();
        let (manifest, readme, output) = (
            path("xila-package.json"),
            path("README.md"),
            path("presentation/0.6.0.json"),
        );
        let base = "https://raw.githubusercontent.com/xila-project/applications/0123456789abcdef0123456789abcdef01234567/";
        let source = root.to_str().unwrap();
        for arguments in [
            vec!["presentation", "build", &manifest, source, base, &output],
            vec!["presentation", "check", &output, &readme],
            vec!["presentation", "inspect", &output],
        ] {
            execute(CommandLine::from_args(arguments.into_iter()).unwrap()).unwrap();
        }
    }
}
