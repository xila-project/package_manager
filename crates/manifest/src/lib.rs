#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

extern crate alloc;

pub mod capability;
pub mod developer;
#[cfg(feature = "fleet")]
pub mod fleet;
#[cfg(feature = "fleet-report")]
pub mod fleet_report;
mod indexed;
pub mod metadata;
pub mod namespace;
#[cfg(feature = "presentation")]
pub mod presentation;
mod public_key;
pub mod registry;
pub mod repository;
pub mod rotation;
mod target;
pub mod transaction;
pub mod trust;
mod xila_version;
use alloc::{string::String, vec::Vec};
pub use capability::{CAPABILITIES, CapabilitySet};
pub use developer::{
    DEVELOPER_FORMAT_VERSION, DEVELOPER_MANIFEST_FILENAME, DEVELOPER_SCHEMA_URL, DeveloperManifest,
    decode_developer, encode_developer,
};
#[cfg(feature = "fleet")]
pub use fleet::{
    FLEET_FORMAT_VERSION, FLEET_KEY_ROTATION_DOMAIN, FLEET_LIST_DOMAIN, FLEET_LIST_FORMAT_VERSION,
    FleetConfiguration, FleetList, FleetPackage, FleetRegistry, MAX_FLEET_LIST_BYTES,
    decode_fleet_configuration, decode_fleet_list, encode_fleet_configuration, encode_fleet_list,
    fleet_list_path, fleet_rotation_path,
};
pub use indexed::IndexedManifest;
pub use metadata::Metadata;
use miniserde::{Deserialize, Serialize};
pub use namespace::{
    NAMESPACE_FORMAT_VERSION, NAMESPACE_SCHEMA_URL, Namespace, NamespaceOwner, decode_namespace,
    encode_namespace, identifier_namespace, valid_identifier, valid_namespace,
};
#[cfg(feature = "presentation")]
pub use presentation::{
    PRESENTATION_DOMAIN, PRESENTATION_FORMAT_VERSION, PRESENTATION_SCHEMA_URL, Presentation,
    decode_presentation, encode_presentation, presentation_path,
};
pub use public_key::{Suite, SuitePublicKey, decode_public_key, encode_public_key};
pub use registry::{
    Archive, REGISTRY_ENTRY_SCHEMA_URL, REGISTRY_FORMAT_VERSION, RegistryEntry,
    decode_registry_entry, encode_registry_entry,
};
pub use repository::{
    ORIGIN_FORMAT_VERSION, ORIGIN_SCHEMA_URL, Origin, REPOSITORY_FORMAT_VERSION,
    REPOSITORY_SCHEMA_URL, Repository, SemanticVersion, decode_origin, decode_repository,
    encode_origin, encode_repository, index_packages, index_versions, index_withdrawn_versions,
};
pub use rotation::{
    MAX_ROTATION_BYTES, MAX_ROTATION_RECORDS, PackageKey, ROTATION_DOMAIN, ROTATION_FORMAT_VERSION,
    ROTATION_SCHEMA_URL, Rotation, decode_rotation, encode_rotation,
};
pub use trust::{
    ENTRY_DOMAIN, INDEX_DOMAIN, INDEX_FORMAT_VERSION, INDEX_PATH, INDEX_SCHEMA_URL, Index,
    IndexFile, MAX_DEVICE_INDEX_BYTES, MAX_INDEX_BYTES, MAX_WITHDRAWAL_REASON_BYTES, NamedKey,
    ROOT_DOMAIN, ROOT_PATH, ROOT_SCHEMA_URL, ROOTS_DIRECTORY, Root, SIGNATURE_SUFFIX, SuitePolicy,
    TRUST_FORMAT_VERSION, decode_index, decode_root, encode_index, encode_root, root_version_path,
    signed_message, valid_withdrawal_reason,
};

pub use target::{is_webassembly, target_compatible};
pub use transaction::{
    DOWNLOAD_PREFIX, Operation, PREVIOUS_PREFIX, REMOVING_PREFIX, STAGING_PREFIX,
    TRANSACTION_FORMAT_VERSION, TRANSACTION_SCHEMA_URL, Transaction, decode_transaction,
    encode_transaction, is_temporary_entry, is_temporary_name,
};
pub use xila_version::{InvalidXilaVersion, XilaVersion, compatible};

/// Current experimental manifest format version.
pub const FORMAT_VERSION: u32 = 4;
/// Editor-facing JSON Schema hosted in the package-manager repository.
/// This is a tooling hint, never a package trust anchor.
pub const SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/package-manifest.schema.json";
/// Maximum accepted manifest JSON byte length.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum number of payload files in a manifest.
pub const MAX_FILES: usize = 128;
/// Required first TAR entry holding the JSON manifest.
pub const MANIFEST_PATH: &str = ".xila/manifest.json";
/// Optional suite-tagged detached signature archive entry.
pub const SIGNATURE_PATH: &str = ".xila/manifest.sig";
/// Bundle directory holding executables, mirroring Xila's
/// `/applications/executables`. A bundle is the extracted archive itself:
/// `.xila/` metadata, `executables/`, resources and `shortcuts/`.
pub const EXECUTABLES_DIRECTORY: &str = "executables";
/// The program that runs WebAssembly executables on a device.
pub const WEBASSEMBLY_RUNNER: &str = "/applications/executables/wasm";
/// The target of a package whose program is a Python file. [`is_webassembly`] is false for
/// it, so each rule for native code applies to it.
pub const PYTHON_TARGET: &str = "micropython";
/// The program that runs the Python programs of installed packages on a device.
pub const PYTHON_RUNNER: &str = "/applications/executables/python_application";
/// Bundle directory that contains launcher shortcut descriptors.
pub const SHORTCUTS_DIRECTORY: &str = "shortcuts";
/// Maximum size in bytes of one shortcut descriptor.
pub const MAX_SHORTCUT_BYTES: u64 = 2048;
/// Domain separator proposed for signing exact manifest bytes.
pub const SIGNED_DOMAIN: &[u8] = b"XILA-PACKAGE-MANIFEST-V2\0";

/// Reasons a package manifest or path is rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    TooLarge,
    InvalidJson,
    NoncanonicalDocument,
    UnsupportedVersion,
    /// A key has a signature suite that this reader does not know or cannot use.
    /// The document can be correct for a later reader.
    UnsupportedSuite,
    InvalidIdentifier,
    InvalidPath,
    DuplicatePath,
    InvalidDigest,
    InvalidSize,
    InvalidTarget,
    InvalidFileList,
    /// A capability has a wrong form or occurs two times, or there are too many.
    InvalidCapability,
    InvalidSchema,
    InvalidMetadata,
    InvalidRegistryEntry,
    /// A registry entry disagrees with the signed manifest of its archive.
    RegistryMismatch,
    InvalidPackageKey,
    InvalidRotation,
    /// A namespace file is malformed, or its owner does not match its namespace.
    InvalidNamespace,
    /// `root.json` is malformed (version, keys or role separation).
    InvalidRoot,
    /// `index.json` is malformed (version, expiry or file list).
    InvalidIndex,
    /// A repository configuration or installed-package origin is malformed.
    InvalidRepository,
    /// An installation transaction journal is malformed.
    InvalidTransaction,
    /// A presentation document is malformed or outside its limits.
    #[cfg(feature = "presentation")]
    InvalidPresentation,
    /// A fleet list is malformed or outside its limits.
    #[cfg(feature = "fleet")]
    InvalidFleetList,
    /// The fleet file of a device is malformed.
    #[cfg(feature = "fleet")]
    InvalidFleetConfiguration,
    /// The report of a device is malformed or outside its limits.
    #[cfg(feature = "fleet-report")]
    InvalidFleetReport,
    /// The file with the destination of the reports is malformed.
    #[cfg(feature = "fleet-report")]
    InvalidFleetReportDestination,
}

/// A complete Xila archive manifest describing identity and every payload file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    /// Optional editor hint; not looked up by the Xila runtime.
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    pub name: String,
    pub version: String,
    pub target: String,
    /// Minimum compatible Xila release.
    pub xila_version: XilaVersion,
    /// Requested directories and devices. See [`capability`].
    pub capabilities: Vec<String>,
    pub files: Vec<ManifestFile>,
    /// Descriptive catalog information copied from the developer manifest.
    pub metadata: Option<Metadata>,
}

/// One payload file and the expected hash of its uncompressed bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub size: u64,
    /// Lowercase hexadecimal SHA-256 of the payload bytes.
    pub sha256: String,
}

impl Manifest {
    /// The inventory entry declared for a bundle-relative `path`, if any.
    ///
    /// The lookup is exact: callers must not normalize or alias the path.
    pub fn file(&self, path: &str) -> Option<&ManifestFile> {
        self.files.iter().find(|file| file.path == path)
    }
}

impl ManifestFile {
    /// The declared SHA-256 as raw bytes, for streaming content verification.
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        decode_sha256(&self.sha256)
    }
}

/// Fixed-width lowercase hexadecimal SHA-256 encoding.
pub fn encode_sha256(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Strict decoding of the manifest's fixed-width lowercase hexadecimal SHA-256.
pub fn decode_sha256(hexadecimal: &str) -> Result<[u8; 32], Error> {
    const fn nibble(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            _ => None,
        }
    }
    let (pairs, []) = hexadecimal.as_bytes().as_chunks::<2>() else {
        return Err(Error::InvalidDigest);
    };
    if pairs.len() != 32 {
        return Err(Error::InvalidDigest);
    }
    let mut output = [0_u8; 32];
    for (byte, pair) in output.iter_mut().zip(pairs) {
        let (Some(high), Some(low)) = (nibble(pair[0]), nibble(pair[1])) else {
            return Err(Error::InvalidDigest);
        };
        *byte = (high << 4) | low;
    }
    Ok(output)
}

/// Whether `path` names a shortcut descriptor directly inside
/// [`SHORTCUTS_DIRECTORY`].
pub fn is_bundle_shortcut(path: &str) -> bool {
    path.len() <= 99
        && path
            .strip_prefix(SHORTCUTS_DIRECTORY)
            .and_then(|name| name.strip_prefix('/'))
            .and_then(|name| name.strip_suffix(".json"))
            .is_some_and(|name| {
                name.as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
}

/// Whether `path` is a safe bundle-relative file directly inside
/// [`EXECUTABLES_DIRECTORY`], e.g. `executables/clock.wasm`.
pub fn is_bundle_executable(path: &str) -> bool {
    validate_path(path).is_ok()
        && path
            .strip_prefix(EXECUTABLES_DIRECTORY)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

/// Whether a shortcut or a service starts a program of its own bundle: directly,
/// or as the first argument of the WebAssembly or the Python runner. An option
/// before that argument could give the program more than the manifest does.
/// `bundle` is the prefix of the files of the bundle, with the final `/`.
pub fn starts_own_program(bundle: &str, program: &str, arguments: &[String]) -> bool {
    let owns = |path: &str| {
        path.strip_prefix(bundle)
            .is_some_and(|path| validate_path(path).is_ok())
    };
    owns(program)
        || (matches!(program, WEBASSEMBLY_RUNNER | PYTHON_RUNNER)
            && arguments.first().is_some_and(|argument| owns(argument)))
}

/// Maximum length of the path of a bundle file, for the name field of USTAR.
pub const MAX_PATH_BYTES: usize = 99;

/// Reject unsafe relative paths, reserved metadata names, and traversal. A path
/// has at most [`MAX_PATH_BYTES`] printable ASCII characters without `\`.
pub fn validate_path(path: &str) -> Result<(), Error> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.starts_with('/')
        || !path.bytes().all(|b| matches!(b, b' '..=b'~') && b != b'\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || path.starts_with(".xila/")
    {
        return Err(Error::InvalidPath);
    }
    Ok(())
}

/// Package versions: 1 to 64 ASCII letters, digits, `.`, `+` and `-`.
pub fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
}

pub(crate) fn validate_identity(name: &str, version: &str, target: &str) -> Result<(), Error> {
    if !valid_identifier(name) || !valid_version(version) {
        return Err(Error::InvalidIdentifier);
    }
    validate_target(target)
}

/// Rust target triples, including dotted ones such as
/// `thumbv8m.main-none-eabi`; a dot must sit between two other characters.
pub(crate) fn validate_target(target: &str) -> Result<(), Error> {
    if target.is_empty()
        || target.len() > 64
        || !target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || target.split('.').any(str::is_empty)
    {
        return Err(Error::InvalidTarget);
    }
    Ok(())
}

/// Require the `$schema` of a document that a host writes to be `url`, if it is
/// present. A device ignores this text (decision record 0041).
pub(crate) fn require_schema(schema: Option<&str>, url: &str) -> Result<(), Error> {
    if schema.is_some_and(|schema| schema != url) {
        return Err(Error::InvalidSchema);
    }
    Ok(())
}

/// Validate the fields of a manifest other than `$schema` and its file
/// inventory.
pub(crate) fn validate_head(manifest: &Manifest) -> Result<(), Error> {
    if manifest.format_version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    validate_identity(&manifest.name, &manifest.version, &manifest.target)?;
    capability::validate(&manifest.capabilities)?;
    if manifest.files.len() > MAX_FILES {
        return Err(Error::InvalidFileList);
    }
    if let Some(metadata) = &manifest.metadata {
        metadata.validate()?;
    }
    Ok(())
}

/// Validate the path and the size of one inventory entry. Return whether the
/// entry is a shortcut descriptor.
pub(crate) fn validate_entry_path(entry: &ManifestFile) -> Result<bool, Error> {
    validate_path(&entry.path)?;
    let shortcut = entry
        .path
        .split_once('/')
        .is_some_and(|(directory, _)| directory == SHORTCUTS_DIRECTORY);
    if matches!(entry.path.as_str(), SHORTCUTS_DIRECTORY | "shortcut.json")
        || (shortcut && !is_bundle_shortcut(&entry.path))
    {
        return Err(Error::InvalidPath);
    }
    if shortcut && entry.size > MAX_SHORTCUT_BYTES {
        return Err(Error::InvalidSize);
    }
    Ok(shortcut)
}

/// Whether `path` collides with the earlier entry `previous`. Shortcut paths
/// also collide when they differ only in ASCII case.
pub(crate) fn paths_collide(previous: &[u8], path: &[u8], shortcut: bool) -> bool {
    previous == path
        || (shortcut && previous.starts_with(b"shortcuts/") && previous.eq_ignore_ascii_case(path))
}

pub(crate) fn validate_entry_digest(entry: &ManifestFile) -> Result<(), Error> {
    if entry.sha256.len() != 64
        || !entry
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::InvalidDigest);
    }
    Ok(())
}

/// Add the size of one entry to the running total of the inventory.
pub(crate) fn add_entry_size(total: u64, entry: &ManifestFile) -> Result<u64, Error> {
    let total = total.checked_add(entry.size).ok_or(Error::InvalidSize)?;
    if total > 256 * 1024 * 1024 {
        return Err(Error::InvalidSize);
    }
    Ok(total)
}

/// Validate structural constraints; this does not authenticate publishers.
pub fn validate(manifest: &Manifest) -> Result<(), Error> {
    require_schema(manifest.schema.as_deref(), SCHEMA_URL)?;
    validate_head(manifest)?;
    let mut total = 0_u64;
    for (i, entry) in manifest.files.iter().enumerate() {
        let shortcut = validate_entry_path(entry)?;
        if manifest.files[..i].iter().any(|previous| {
            paths_collide(previous.path.as_bytes(), entry.path.as_bytes(), shortcut)
        }) {
            return Err(Error::DuplicatePath);
        }
        validate_entry_digest(entry)?;
        total = add_entry_size(total, entry)?;
    }
    if manifest.files.is_empty() {
        return Err(Error::InvalidFileList);
    }
    Ok(())
}

/// Reads the inventory of a manifest from the bytes that follow `"files":[`
/// and stops before the closing `]`.
pub(crate) type InventoryReader<'a, 'b> = &'a mut dyn FnMut(&mut &'b [u8]) -> Result<(), Error>;

fn consume(bytes: &mut &[u8], expected: &[u8]) -> Result<(), Error> {
    *bytes = bytes
        .strip_prefix(expected)
        .ok_or(Error::NoncanonicalDocument)?;
    Ok(())
}

/// Compare `value` with the bytes at the start of `bytes` and advance `bytes`.
/// The top-level `files` member is read by `inventory` instead, if present.
fn compare<'b>(
    value: &dyn Serialize,
    bytes: &mut &'b [u8],
    mut inventory: Option<InventoryReader<'_, 'b>>,
) -> Result<(), Error> {
    use miniserde::ser::Fragment;

    match value.begin() {
        Fragment::Map(mut map) => {
            consume(bytes, b"{")?;
            let mut separator: &[u8] = b"";
            while let Some((key, value)) = map.next() {
                consume(bytes, separator)?;
                consume(bytes, miniserde::json::to_string(key.as_ref()).as_bytes())?;
                consume(bytes, b":")?;
                match inventory.take() {
                    Some(read) if key == "files" => {
                        consume(bytes, b"[")?;
                        read(bytes)?;
                        consume(bytes, b"]")?;
                    }
                    other => {
                        inventory = other;
                        compare(value, bytes, None)?;
                    }
                }
                separator = b",";
            }
            consume(bytes, b"}")
        }
        Fragment::Seq(mut sequence) => {
            consume(bytes, b"[")?;
            let mut separator: &[u8] = b"";
            while let Some(value) = sequence.next() {
                consume(bytes, separator)?;
                compare(value, bytes, None)?;
                separator = b",";
            }
            consume(bytes, b"]")
        }
        _ => consume(bytes, miniserde::json::to_string(value).as_bytes()),
    }
}

/// Compare canonical JSON a field at a time to avoid a second document buffer.
///
/// Use it for bytes that no trusted key signed. A device accepts added members
/// in signed bytes (decision record 0041).
pub fn require_canonical(value: &impl Serialize, bytes: &[u8]) -> Result<(), Error> {
    let mut remaining = bytes;
    compare(value, &mut remaining, None)?;
    if remaining.is_empty() {
        Ok(())
    } else {
        Err(Error::NoncanonicalDocument)
    }
}

/// Like [`require_canonical`], but `inventory` consumes the elements of the
/// top-level `files` array instead of the comparison.
pub(crate) fn require_canonical_with_inventory<'b>(
    value: &impl Serialize,
    bytes: &'b [u8],
    inventory: InventoryReader<'_, 'b>,
) -> Result<(), Error> {
    let mut remaining = bytes;
    compare(value, &mut remaining, Some(inventory))?;
    if remaining.is_empty() {
        Ok(())
    } else {
        Err(Error::NoncanonicalDocument)
    }
}

/// Parse bounded Miniserde JSON using `alloc`, then validate its structure.
pub fn decode(bytes: &[u8]) -> Result<Manifest, Error> {
    let value = decode_versioned(bytes, FORMAT_VERSION)?;
    validate(&value)?;
    Ok(value)
}

/// Maximum accepted JSON nesting depth. The underlying parser keeps one heap
/// layer per open bracket or brace, including inside ignored fields, so a
/// malformed document of `[[[[…` would otherwise allocate about 40 bytes per
/// input byte (a 1 MiB `index.json` would allocate about 40 MB and abort a
/// device). Real documents nest a handful of levels.
pub(crate) const MAX_JSON_DEPTH: usize = 64;

/// Reject JSON nested deeper than [`MAX_JSON_DEPTH`] before parsing. Strings
/// and their escapes are skipped so brackets inside them do not count.
pub(crate) fn check_nesting_depth(source: &str) -> Result<(), Error> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in source.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(Error::InvalidJson);
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn decode_versioned<Document: Deserialize>(
    bytes: &[u8],
    expected_version: u32,
) -> Result<Document, Error> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Error::TooLarge);
    }
    let source = core::str::from_utf8(bytes).map_err(|_| Error::InvalidJson)?;
    check_nesting_depth(source)?;
    miniserde::json::from_str(source).map_err(|_| {
        // Older documents can lack fields required by the current format.
        // Read only the version when the full document cannot be decoded.
        #[derive(Deserialize)]
        struct FormatVersion {
            format_version: u32,
        }

        match miniserde::json::from_str::<FormatVersion>(source) {
            Ok(version) if version.format_version != expected_version => Error::UnsupportedVersion,
            _ => Error::InvalidJson,
        }
    })
}

/// Serialize a validated manifest to bounded JSON for use inside TAR.
pub fn encode(value: &Manifest) -> Result<String, Error> {
    validate(value)?;
    let json = miniserde::json::to_string(value);
    if json.len() > MAX_MANIFEST_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(json)
}

#[cfg(test)]
mod tests {
    #[test]
    fn bundle_executables_live_directly_in_executables_directory() {
        use super::is_bundle_executable;
        assert!(is_bundle_executable("executables/clock.wasm"));
        for path in [
            "bin/clock.wasm",
            "executables/",
            "executables",
            "executables/nested/clock.wasm",
            "executables/../clock.wasm",
            "/executables/clock.wasm",
            "executablesx/clock.wasm",
        ] {
            assert!(!is_bundle_executable(path), "{path}");
        }
    }

    use super::*;
    use alloc::{string::ToString, vec};

    #[test]
    fn a_shortcut_starts_only_a_program_of_its_bundle() {
        let guest = "@bundle/executables/a.wasm";
        for (expected, program, arguments) in [
            (true, WEBASSEMBLY_RUNNER, vec![guest, "--", "/any"]),
            (true, guest, vec![]),
            (true, PYTHON_RUNNER, vec!["@bundle/executables/a.py", "any"]),
            (false, PYTHON_RUNNER, vec!["/users/a/b.py"]),
            (false, WEBASSEMBLY_RUNNER, vec![]),
            (
                false,
                WEBASSEMBLY_RUNNER,
                vec!["--developer-mode", "--allow", "root", guest],
            ),
            (false, WEBASSEMBLY_RUNNER, vec!["/users/a/b.wasm"]),
            (
                false,
                WEBASSEMBLY_RUNNER,
                vec!["@bundle/../b/executables/b.wasm"],
            ),
            (false, "@bundle/../../executables/shell", vec![guest]),
            (false, "/applications/executables/shell", vec![guest]),
        ] {
            let arguments: Vec<String> = arguments.iter().map(ToString::to_string).collect();
            assert_eq!(
                starts_own_program("@bundle/", program, &arguments),
                expected,
                "{program} {arguments:?}"
            );
        }
    }

    pub fn example() -> Manifest {
        Manifest {
            schema: Some(SCHEMA_URL.to_string()),
            format_version: FORMAT_VERSION,
            name: "dev.xila.calculator".to_string(),
            version: "1.0.0".to_string(),
            target: "wasm32-wasip1".to_string(),
            xila_version: XilaVersion::new(0, 1),
            capabilities: vec![],
            files: vec![ManifestFile {
                path: "executables/calculator.wasm".to_string(),
                size: 3,
                sha256: "a".repeat(64),
            }],
            metadata: None,
        }
    }
    #[test]
    fn finds_declared_files_and_decodes_their_digest() {
        let mut manifest = example();
        manifest.files[0].sha256 = "00ff".repeat(16);
        let file = manifest.file("executables/calculator.wasm").unwrap();
        assert_eq!(file.size, 3);
        let mut expected = [0_u8; 32];
        for pair in expected.chunks_mut(2) {
            pair[1] = 0xff;
        }
        assert_eq!(file.digest(), Ok(expected));
        for alias in [
            "./executables/calculator.wasm",
            "executables//calculator.wasm",
            "/executables/calculator.wasm",
            "executables/Calculator.wasm",
        ] {
            assert!(manifest.file(alias).is_none(), "{alias}");
        }
    }
    #[test]
    fn digest_decoding_is_strict() {
        assert_eq!(decode_sha256(&"a".repeat(64)), Ok([0xaa; 32]));
        for invalid in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            alloc::format!("{} ", "a".repeat(63)),
            alloc::format!("{}é", "a".repeat(62)),
        ] {
            assert_eq!(
                decode_sha256(&invalid),
                Err(Error::InvalidDigest),
                "{invalid}"
            );
        }
    }
    #[test]
    fn round_trip() {
        let m = example();
        let json = encode(&m).unwrap();
        assert!(json.contains(r#""xila_version":"0.1""#));
        assert_eq!(decode(json.as_bytes()).unwrap(), m);
    }
    #[test]
    fn rejects_legacy_documents_with_an_unsupported_format_error() {
        let legacy = br#"{"format_version":1,"name":"dev.xila.calculator","version":"1.0.0","target":"wasm32-wasip1","minimum_xila_abi":1,"capabilities":[],"files":[{"path":"calculator.wasm","size":3,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}"#;
        assert_eq!(decode(legacy), Err(Error::UnsupportedVersion));
        assert_eq!(decode_developer(legacy), Err(Error::UnsupportedVersion));
        assert_eq!(
            decode_registry_entry(legacy),
            Err(Error::UnsupportedVersion)
        );
    }

    #[test]
    fn validates_the_schema_editor_hint() {
        let mut m = example();
        let json = encode(&m).unwrap();
        assert!(json.contains(r#""$schema":"https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/package-manifest.schema.json""#));
        assert_eq!(decode(json.as_bytes()), Ok(m.clone()));
        m.schema = Some("https://xila.example/untrusted.json".to_string());
        assert_eq!(validate(&m), Err(Error::InvalidSchema));
        m.schema = None;
        assert_eq!(validate(&m), Ok(()));
    }
    #[test]
    fn reject_unsafe_paths_and_duplicates() {
        let mut m = example();
        m.files[0].path = "../escape".to_string();
        assert_eq!(validate(&m), Err(Error::InvalidPath));
        let path = |length: usize| alloc::format!("resources/{}", "~".repeat(length - 10));
        assert_eq!(validate_path(&path(MAX_PATH_BYTES)), Ok(()));
        for refused in [
            &*path(MAX_PATH_BYTES + 1),
            "caf\u{e9}",
            "a\u{7f}",
            "a\nb",
            "a\\b",
        ] {
            assert_eq!(validate_path(refused), Err(Error::InvalidPath), "{refused}");
        }
        m = example();
        m.files.push(m.files[0].clone());
        assert_eq!(validate(&m), Err(Error::DuplicatePath));
    }
    #[test]
    fn accepts_dotted_targets_only_between_characters() {
        let mut m = example();
        m.target = "thumbv8m.main-none-eabihf".to_string();
        assert_eq!(decode(encode(&m).unwrap().as_bytes()), Ok(m.clone()));
        for target in [
            ".thumbv8m",
            "thumbv8m.",
            "thumbv8m..main",
            "riscv32/imc",
            "",
        ] {
            m.target = target.to_string();
            assert_eq!(validate(&m), Err(Error::InvalidTarget), "{target}");
        }
    }

    #[test]
    fn package_has_a_nonempty_inventory() {
        let mut m = example();
        assert_eq!(decode(encode(&m).unwrap().as_bytes()), Ok(m.clone()));
        m.files.clear();
        assert_eq!(validate(&m), Err(Error::InvalidFileList));
    }

    #[test]
    fn reject_large_input_and_validate_signed_message() {
        let json = encode(&example()).unwrap();
        let key = SuitePublicKey::from_ed25519(&[42; 32]);
        let message = signed_message(SIGNED_DOMAIN, &key, json.as_bytes()).unwrap();
        assert!(message.starts_with(SIGNED_DOMAIN));
        assert_eq!(
            &message[SIGNED_DOMAIN.len() + 33..SIGNED_DOMAIN.len() + 37],
            &(json.len() as u32).to_le_bytes()
        );
        assert_eq!(
            decode(&vec![b' '; MAX_MANIFEST_BYTES + 1]),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn rejects_deeply_nested_json_before_parsing() {
        // The parser keeps one heap layer per nesting level, even inside
        // ignored fields, so unbounded nesting would allocate about 40 bytes
        // per input byte. This is the regression test for the input found by
        // the manifest fuzz target: 65 530 open brackets behind one field.
        let deep = alloc::format!("{{\"ignored\":{}", "[".repeat(MAX_JSON_DEPTH + 1));
        assert_eq!(decode(deep.as_bytes()), Err(Error::InvalidJson));
        assert_eq!(decode_developer(deep.as_bytes()), Err(Error::InvalidJson));
        assert_eq!(
            decode_registry_entry(deep.as_bytes()),
            Err(Error::InvalidJson)
        );
        assert_eq!(decode_namespace(deep.as_bytes()), Err(Error::InvalidJson));
        // A valid manifest with an ignored field nested up to the limit still
        // decodes; one level more is rejected before parsing.
        let rotation = include_str!("../../../tests/fixtures/registry-rotation.json");
        let manifest = encode(&example()).unwrap();
        for (brackets, expected) in [
            (MAX_JSON_DEPTH - 1, Ok(())),
            (MAX_JSON_DEPTH, Err(Error::InvalidJson)),
        ] {
            let nested = |json: &str| {
                alloc::format!(
                    "{{\"ignored\":{}{},{}",
                    "[".repeat(brackets),
                    "]".repeat(brackets),
                    &json[1..]
                )
            };
            assert_eq!(
                decode(nested(&manifest).as_bytes()).map(|_| ()),
                expected,
                "{brackets}"
            );
            assert_eq!(
                decode_rotation(nested(rotation).as_bytes()).map(|_| ()),
                expected,
                "{brackets}"
            );
        }
        // Brackets inside strings do not count towards the depth, and the
        // limit itself is accepted by the depth check.
        assert_eq!(
            check_nesting_depth(&alloc::format!("\"{}\"", "[".repeat(MAX_JSON_DEPTH * 4))),
            Ok(())
        );
        assert_eq!(check_nesting_depth(&"[".repeat(MAX_JSON_DEPTH)), Ok(()));
        assert_eq!(
            check_nesting_depth(&"[".repeat(MAX_JSON_DEPTH + 1)),
            Err(Error::InvalidJson)
        );
        // An escaped quote does not end the string: brackets after it stay
        // inside the string and must not count towards the depth, so this
        // fails if escape handling breaks.
        let mut escaped = alloc::format!("{{\"a\":\"\\\"{}", "[".repeat(MAX_JSON_DEPTH + 1));
        escaped.push_str("\"}");
        assert_eq!(check_nesting_depth(&escaped), Ok(()));
    }
}
