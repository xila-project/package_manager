//! Registry trust metadata and versioned signature domains.

use alloc::{borrow::Cow, boxed::Box, string::String, vec::Vec};
use miniserde::{
    Deserialize, Serialize,
    ser::{Fragment, Map},
};

use crate::{
    Error, MAX_MANIFEST_BYTES, Suite, SuitePublicKey, public_key::read_public_key,
    registry::valid_key_identifier,
};

/// Editor-facing JSON Schemas; tooling hints, never trust anchors.
pub const ROOT_SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/registry-root.schema.json";
pub const INDEX_SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/registry-index.schema.json";
/// Current experimental format version of `root.json`.
pub const TRUST_FORMAT_VERSION: u32 = 3;
pub const INDEX_FORMAT_VERSION: u32 = 3;

/// Registry file names, relative to the registry root.
pub const ROOT_PATH: &str = "root.json";
pub const INDEX_PATH: &str = "index.json";
/// Directory of the published versions of `root.json`.
pub const ROOTS_DIRECTORY: &str = "roots";
/// Detached signatures live next to the signed file, with this suffix.
pub const SIGNATURE_SUFFIX: &str = ".sig";

/// Domain separators: a signature for one document kind never verifies as another.
pub const ROOT_DOMAIN: &[u8] = b"XILA-REGISTRY-ROOT-V3\0";
pub const INDEX_DOMAIN: &[u8] = b"XILA-REGISTRY-INDEX-V3\0";
pub const ENTRY_DOMAIN: &[u8] = b"XILA-REGISTRY-ENTRY-V5\0";

/// Maximum keys per role in `root.json`; verifiers try each, so keep it small.
pub const MAX_ROLE_KEYS: usize = 4;
/// Maximum `index.json` size and file count. Small devices can skip the index
/// and verify a single entry's own signature instead (without freshness).
pub const MAX_INDEX_BYTES: usize = 1024 * 1024;
/// Largest `index.json` that the installer of a device accepts. It is smaller
/// than the limit of the format, because a device has less memory.
pub const MAX_DEVICE_INDEX_BYTES: usize = 256 * 1024;
pub const MAX_INDEX_FILES: usize = 8192;
/// Maximum length of the reason of a withdrawal.
pub const MAX_WITHDRAWAL_REASON_BYTES: usize = 96;

/// Registry-relative path of version `version` of `root.json`. A device that
/// does not know the signer of the current root follows these files.
pub fn root_version_path(version: u64) -> String {
    alloc::format!("{ROOTS_DIRECTORY}/{version}.json")
}

/// Export the exact message for an external signer.
pub fn signed_message(domain: &[u8], key: &SuitePublicKey, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let document = key.document(domain, bytes).map_err(|_| Error::TooLarge)?;
    Ok(document.parts().concat())
}

/// The allowed suite set for a trust role, in migration order.
///
/// A new policy name, or a change of the suites that a name permits, increases
/// [`TRUST_FORMAT_VERSION`]. A reader that does not know the policy must refuse the root.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum SuitePolicy {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ed25519-or-hybrid")]
    Ed25519OrHybrid,
    #[serde(rename = "hybrid-required")]
    HybridRequired,
}

impl SuitePolicy {
    pub fn allows(self, suite: Suite) -> bool {
        match suite {
            Suite::Ed25519 => self != Self::HybridRequired,
            Suite::Ed25519SlhDsaSha2_128s => self != Self::Ed25519,
            _ => false,
        }
    }
}

/// A named, suite-tagged public key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NamedKey {
    pub id: String,
    pub public_key: String,
}

impl NamedKey {
    pub fn public_key_bytes(&self) -> Result<SuitePublicKey, Error> {
        read_public_key(&self.public_key, Error::InvalidRoot)
    }

    /// The key, or `None` when this reader does not know its suite name or
    /// has no encoding for the suite (`ml-dsa-44` and its hybrid have none).
    ///
    /// The value must be `<suite>:<payload>`, with a suite name of `a`-`z`,
    /// `0`-`9`, `+` and `-` and a payload that is not empty. A malformed value,
    /// or a key with a usable suite and a bad payload, is an error. Firmware
    /// keys use this function: a reader skips a firmware key of an unusable
    /// suite instead of refusing the whole root (workspace decision 0020).
    pub fn known_public_key(&self) -> Result<Option<SuitePublicKey>, Error> {
        match self.public_key_bytes() {
            Err(Error::UnsupportedSuite) => Ok(None),
            result => result.map(Some),
        }
    }
}

/// `root.json`: signed by a root key listed in the previously trusted root
/// (or, for the first root, by a key pinned on the device) and in itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Root {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    /// One more than the version before it. Devices refuse a lower version.
    pub version: u64,
    /// Keys allowed to sign the **next** root version (rotation and
    /// revocation). The key that signed this version is one of them.
    pub root_keys: Vec<NamedKey>,
    pub root_policy: SuitePolicy,
    /// Online keys allowed to sign the index and entries.
    pub repository_keys: Vec<NamedKey>,
    pub repository_policy: SuitePolicy,
    pub package_policy: SuitePolicy,
    /// Firmware manifest version 1 uses only tagged Ed25519 keys. A reader
    /// skips a key of another or unknown suite, so that a new suite can be
    /// delegated beside Ed25519. A list without a usable key disables firmware
    /// updates.
    pub firmware_keys: Vec<NamedKey>,
}

fn valid_keys(keys: &[NamedKey], policy: SuitePolicy) -> Result<bool, Error> {
    if keys.is_empty() || keys.len() > MAX_ROLE_KEYS {
        return Ok(false);
    }
    for (index, key) in keys.iter().enumerate() {
        if !valid_key_identifier(&key.id) {
            return Ok(false);
        }
        let public_key = key.public_key_bytes()?;
        if !policy.allows(public_key.suite())
            || keys[..index]
                .iter()
                .any(|other| other.id == key.id || other.public_key_bytes() == Ok(public_key))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Like [`valid_keys`], but a key of an unusable suite is allowed and not
/// compared, and the list may be empty.
fn valid_firmware_keys(keys: &[NamedKey]) -> Result<bool, Error> {
    if keys.len() > MAX_ROLE_KEYS {
        return Ok(false);
    }
    for (index, key) in keys.iter().enumerate() {
        if !valid_key_identifier(&key.id)
            || keys[..index]
                .iter()
                .any(|other| other.id == key.id || other.public_key == key.public_key)
        {
            return Ok(false);
        }
        if let Some(public_key) = key.known_public_key()? {
            for other in &keys[..index] {
                if other.known_public_key()? == Some(public_key) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

impl Root {
    /// Check the content. Only [`encode_root`] checks `$schema`.
    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != TRUST_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if self.version == 0
            || !valid_keys(&self.root_keys, self.root_policy)?
            || !valid_keys(&self.repository_keys, self.repository_policy)?
            || !valid_firmware_keys(&self.firmware_keys)?
        {
            return Err(Error::InvalidRoot);
        }
        // A hybrid key shares a role if either component is reused.
        for firmware in &self.firmware_keys {
            let Some(firmware) = firmware.known_public_key()? else {
                continue;
            };
            for other in self.root_keys.iter().chain(&self.repository_keys) {
                if firmware.shares_component(&other.public_key_bytes()?) {
                    return Err(Error::InvalidRoot);
                }
            }
        }
        for root in &self.root_keys {
            let root = root.public_key_bytes()?;
            for repository in &self.repository_keys {
                if root.shares_component(&repository.public_key_bytes()?) {
                    return Err(Error::InvalidRoot);
                }
            }
        }
        Ok(())
    }
}

/// One file listed in the index.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct IndexFile {
    /// Path relative to the registry root, e.g. `packages/dev/xila/clock/0.1.0.json`.
    pub path: String,
    /// Lowercase hexadecimal SHA-256 of the exact file bytes.
    pub sha256: String,
    pub size: u64,
    /// Why the registry withdrew this package version, see
    /// [`valid_withdrawal_reason`]. The canonical JSON has no `withdrawn`
    /// member when the version is not withdrawn (decision record 0035).
    pub withdrawn: Option<String>,
}

/// Like the derived implementation, but without a member for `None`.
impl Serialize for IndexFile {
    fn begin(&self) -> Fragment<'_> {
        struct Members<'a>(&'a IndexFile, u8);
        impl Map for Members<'_> {
            fn next(&mut self) -> Option<(Cow<'_, str>, &dyn Serialize)> {
                self.1 += 1;
                let (name, value): (_, &dyn Serialize) = match self.1 {
                    1 => ("path", &self.0.path),
                    2 => ("sha256", &self.0.sha256),
                    3 => ("size", &self.0.size),
                    4 => ("withdrawn", self.0.withdrawn.as_ref()?),
                    _ => return None,
                };
                Some((Cow::Borrowed(name), value))
            }
        }
        Fragment::Map(Box::new(Members(self, 0)))
    }
}

/// Whether `reason` can explain a withdrawal: 1 to
/// [`MAX_WITHDRAWAL_REASON_BYTES`] printable ASCII characters without `"` and
/// `\`, and without a space at the start or at the end. So a terminal can show
/// it without a filter, and its JSON has no escape sequences.
pub fn valid_withdrawal_reason(reason: &str) -> bool {
    (1..=MAX_WITHDRAWAL_REASON_BYTES).contains(&reason.len())
        && !reason.starts_with(' ')
        && !reason.ends_with(' ')
        && reason
            .bytes()
            .all(|byte| matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'\\'))
}

/// `index.json`: a snapshot of entries and rotations, signed by a
/// repository key. Devices keep the highest version seen (rollback) and, when
/// they have a trustworthy clock, refuse an expired index (freeze).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Index {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    /// Strictly increasing between publications (the signing time in seconds).
    pub version: u64,
    /// Expiry as Unix seconds (UTC).
    pub expires: u64,
    /// Sorted by path, without duplicates.
    pub files: Vec<IndexFile>,
}

/// Registry-relative path of an entry or a package key rotation.
pub fn valid_listed_path(path: &str) -> bool {
    let segment = |value: &str| {
        !value.is_empty()
            && value != "."
            && value != ".."
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+')
            })
    };
    path.len() <= 512
        && path.ends_with(".json")
        && (path.starts_with("packages/") || path.starts_with("rotations/"))
        && path.split('/').all(segment)
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Index {
    /// Check the content. Only [`encode_index`] checks `$schema`.
    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != INDEX_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let files = self.files.len() <= MAX_INDEX_FILES
            && self.files.iter().all(|file| {
                valid_listed_path(&file.path)
                    && valid_digest(&file.sha256)
                    && file.size > 0
                    && file.size <= MAX_MANIFEST_BYTES as u64
                    && file.withdrawn.as_deref().is_none_or(|reason| {
                        file.path.starts_with("packages/") && valid_withdrawal_reason(reason)
                    })
            })
            && self
                .files
                .windows(2)
                .all(|pair| pair[0].path.as_bytes() < pair[1].path.as_bytes());
        if self.version == 0 || self.expires <= self.version || !files {
            return Err(Error::InvalidIndex);
        }
        Ok(())
    }

    /// The listed file at `path`, if any (binary search; files are sorted).
    pub fn file(&self, path: &str) -> Option<&IndexFile> {
        self.files
            .binary_search_by(|file| file.path.as_bytes().cmp(path.as_bytes()))
            .ok()
            .map(|index| &self.files[index])
    }
}

fn decode<T: miniserde::Deserialize>(bytes: &[u8], limit: usize) -> Result<T, Error> {
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    let source = core::str::from_utf8(bytes).map_err(|_| Error::InvalidJson)?;
    crate::check_nesting_depth(source)?;
    miniserde::json::from_str(source).map_err(|_| Error::InvalidJson)
}

pub fn decode_root(bytes: &[u8]) -> Result<Root, Error> {
    let root: Root = crate::decode_versioned(bytes, TRUST_FORMAT_VERSION)?;
    root.validate()?;
    Ok(root)
}

pub fn encode_root(root: &Root) -> Result<String, Error> {
    crate::require_schema(root.schema.as_deref(), ROOT_SCHEMA_URL)?;
    root.validate()?;
    Ok(miniserde::json::to_string(root))
}

pub fn decode_index(bytes: &[u8]) -> Result<Index, Error> {
    let index: Index = decode(bytes, MAX_INDEX_BYTES)?;
    index.validate()?;
    Ok(index)
}

pub fn encode_index(index: &Index) -> Result<String, Error> {
    crate::require_schema(index.schema.as_deref(), INDEX_SCHEMA_URL)?;
    index.validate()?;
    let json = miniserde::json::to_string(index);
    if json.len() > MAX_INDEX_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const KEY_A: &str = "ed25519:6D1cvlGzCAITQrmkWjJgn97DW1s6p3zvDNe8a87pcbc=";
    // RFC 8032 test 1 public key.
    const KEY_B: &str = "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    fn root() -> Root {
        Root {
            schema: Some(ROOT_SCHEMA_URL.into()),
            format_version: TRUST_FORMAT_VERSION,
            firmware_keys: vec![],
            root_policy: crate::SuitePolicy::Ed25519,
            repository_policy: crate::SuitePolicy::Ed25519,
            package_policy: crate::SuitePolicy::Ed25519,
            version: 1,
            root_keys: vec![NamedKey {
                id: "root-2026".into(),
                public_key: KEY_A.into(),
            }],
            repository_keys: vec![NamedKey {
                id: "repository-2026".into(),
                public_key: KEY_B.into(),
            }],
        }
    }

    fn index() -> Index {
        Index {
            schema: Some(INDEX_SCHEMA_URL.into()),
            format_version: INDEX_FORMAT_VERSION,
            version: 1_800_000_000,
            expires: 1_802_592_000,
            files: vec![
                IndexFile {
                    path: "packages/dev/xila/calculator/0.1.0.json".into(),
                    sha256: "a".repeat(64),
                    size: 300,
                    withdrawn: None,
                },
                IndexFile {
                    path: "packages/dev/xila/calculator/0.2.0.json".into(),
                    sha256: "c".repeat(64),
                    size: 200,
                    withdrawn: None,
                },
                IndexFile {
                    path: "packages/dev/xila/clock/0.1.0.json".into(),
                    sha256: "b".repeat(64),
                    size: 700,
                    withdrawn: None,
                },
            ],
        }
    }

    #[test]
    fn messages_are_domain_separated_and_length_prefixed() {
        let key = crate::decode_public_key(KEY_A).unwrap();
        let message = signed_message(ENTRY_DOMAIN, &key, b"{}").unwrap();
        assert_eq!(&message[..ENTRY_DOMAIN.len()], ENTRY_DOMAIN);
        assert_eq!(
            &message[ENTRY_DOMAIN.len() + 33..ENTRY_DOMAIN.len() + 37],
            &2u32.to_le_bytes()
        );
        assert_ne!(message, signed_message(INDEX_DOMAIN, &key, b"{}").unwrap());
        // No domain is a prefix of another.
        let domains = [
            ROOT_DOMAIN,
            INDEX_DOMAIN,
            ENTRY_DOMAIN,
            crate::ROTATION_DOMAIN,
        ];
        for (i, a) in domains.iter().enumerate() {
            for b in &domains[i + 1..] {
                assert!(!a.starts_with(b) && !b.starts_with(a));
            }
        }
    }

    #[test]
    fn root_and_index_round_trip() {
        let encoded = encode_root(&root()).unwrap();
        assert_eq!(decode_root(encoded.as_bytes()).unwrap(), root());
        let encoded = encode_index(&index()).unwrap();
        let decoded = decode_index(encoded.as_bytes()).unwrap();
        assert_eq!(decoded, index());
        assert_eq!(
            decoded
                .file("packages/dev/xila/clock/0.1.0.json")
                .unwrap()
                .size,
            700
        );
        assert!(decoded.file("packages/dev/xila/clock/0.2.0.json").is_none());
    }

    #[test]
    fn rejects_invalid_withdrawal_reasons() {
        let long = "a".repeat(MAX_WITHDRAWAL_REASON_BYTES + 1);
        for reason in [
            "", " a", "a ", "a\nb", "\u{1b}[J", "a\"", "a\\", "\u{202e}", &long,
        ] {
            let mut value = index();
            value.files[0].withdrawn = Some(reason.into());
            assert_eq!(value.validate(), Err(Error::InvalidIndex), "{reason:?}");
        }
    }

    #[test]
    fn withdrawals_are_optional_members_of_an_index_file() {
        let plain = encode_index(&index()).unwrap();
        assert!(!plain.contains("withdrawn"));
        let mut withdrawn = index();
        let reason = "a".repeat(MAX_WITHDRAWAL_REASON_BYTES);
        withdrawn.files[1].withdrawn = Some(reason.clone());
        let encoded = encode_index(&withdrawn).unwrap();
        assert_eq!(
            encoded,
            plain.replace(
                "\"size\":200",
                &alloc::format!("\"size\":200,\"withdrawn\":\"{reason}\"")
            )
        );
        let decoded = decode_index(encoded.as_bytes()).unwrap();
        assert_eq!(decoded, withdrawn);
        assert_eq!(
            crate::require_canonical(&decoded, encoded.as_bytes()),
            Ok(())
        );
    }

    #[test]
    fn rejects_deeply_nested_documents_before_parsing() {
        // Regression test for the input found by the trust_index fuzz target:
        // a full-size index.json of open brackets behind an ignored field
        // made the parser allocate about 40 MB (one heap layer per level).
        let deep = alloc::format!("{{\"ignored\":{}", "[".repeat(MAX_INDEX_BYTES - 16));
        assert_eq!(decode_index(deep.as_bytes()), Err(Error::InvalidJson));
        let deep = alloc::format!("{{\"ignored\":{}", "[".repeat(MAX_MANIFEST_BYTES - 16));
        assert_eq!(decode_root(deep.as_bytes()), Err(Error::InvalidJson));
    }

    #[test]
    fn rejects_invalid_roots() {
        for change in [
            |r: &mut Root| r.version = 0,
            |r: &mut Root| r.root_keys.clear(),
            |r: &mut Root| r.repository_keys.clear(),
            |r: &mut Root| r.repository_keys[0].public_key = KEY_A.into(),
            |r: &mut Root| r.root_keys[0].public_key = "AAAA".into(),
            |r: &mut Root| r.root_keys[0].id = "Root".into(),
            |r: &mut Root| {
                let key = r.repository_keys[0].clone();
                r.repository_keys.push(key);
            },
        ] {
            let mut value = root();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidRoot));
        }
        let mut value = root();
        value.format_version = 1;
        assert_eq!(value.validate(), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn a_root_tells_an_unknown_suite_from_a_damaged_key() {
        let valid = encode_root(&root()).unwrap();
        for key in [KEY_A, KEY_B] {
            for (replacement, error) in [
                ("future-suite:AAAA", Error::UnsupportedSuite),
                ("ml-dsa-44:AAAA", Error::UnsupportedSuite),
                ("ed25519:AAAA", Error::InvalidRoot),
                ("future-suite", Error::InvalidRoot),
            ] {
                let changed = valid.replacen(key, replacement, 1);
                assert_ne!(changed, valid);
                assert_eq!(decode_root(changed.as_bytes()), Err(error));
            }
        }
    }

    #[test]
    fn the_format_of_a_root_is_checked_before_its_keys() {
        let valid = encode_root(&root()).unwrap();
        let later = valid
            .replacen("\"format_version\":3", "\"format_version\":4", 1)
            .replacen(KEY_A, "future-suite:AAAA", 1);
        assert!(later.contains("\"format_version\":4") && later.contains("future-suite"));
        assert_eq!(
            decode_root(later.as_bytes()),
            Err(Error::UnsupportedVersion)
        );
    }

    /// A root with a new policy has a later format, see [`SuitePolicy`].
    #[test]
    fn a_new_policy_needs_a_later_format() {
        let valid = encode_root(&root()).unwrap();
        for role in ["root_policy", "repository_policy", "package_policy"] {
            let member = |name: &str| alloc::format!("\"{role}\":\"{name}\"");
            let same = valid.replacen(&member("ed25519"), &member("future-required"), 1);
            assert_ne!(same, valid);
            assert_eq!(decode_root(same.as_bytes()), Err(Error::InvalidJson));
            let later = same.replacen("\"format_version\":3", "\"format_version\":4", 1);
            assert_ne!(later, same);
            assert_eq!(
                decode_root(later.as_bytes()),
                Err(Error::UnsupportedVersion)
            );
        }
    }

    #[test]
    fn rejects_invalid_indexes() {
        for change in [
            |i: &mut Index| i.version = 0,
            |i: &mut Index| i.expires = i.version,
            |i: &mut Index| i.files.reverse(),
            |i: &mut Index| {
                let file = i.files[0].clone();
                i.files.push(file);
            },
            |i: &mut Index| i.files[0].path = "packages/../root.json".into(),
            |i: &mut Index| i.files[0].path = "root.json".into(),
            |i: &mut Index| i.files[1].path = "namespaces/example/xila.json".into(),
            |i: &mut Index| i.files[1].path = "namespaces/../root.json".into(),
            |i: &mut Index| i.files[1].path = "namespaces/example.xila.txt".into(),
            |i: &mut Index| i.files[0].path = "/packages/dev/xila/clock/0.1.0.json".into(),
            |i: &mut Index| i.files[0].sha256 = "A".repeat(64),
            |i: &mut Index| i.files[0].size = 0,
            |i: &mut Index| {
                // A key rotation cannot be withdrawn.
                i.files[2].path = "rotations/dev/xila/clock/2.json".into();
                i.files[2].withdrawn = Some("leaked key".into());
            },
        ] {
            let mut value = index();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidIndex));
        }
    }
}
