//! Registry trust metadata: the root of trust and the signed index.
//!
//! Three roles, each with its own Ed25519 key:
//!
//! - the **root** key (kept offline) signs `root.json`, which names the keys
//!   allowed to sign the next root version and the online repository keys;
//! - a **repository** key signs `index.json` and every registry entry;
//!   `index.json` fixes the digest of each bucket file, a bucket file the
//!   digest of each package index and a package index the digest of each
//!   entry (`documentation/registry-split-index.md`);
//! - a **package** key signs package manifests and its own rotation record.
//!
//! Every signature is a detached raw 64-byte Ed25519 signature over
//! [`signed_message`]: a per-document domain separator, the little-endian
//! 32-bit length and the exact file bytes. Devices pin the root key and verify
//! root → repository key → entry → package key → package signature →
//! file hashes.

use alloc::{string::String, vec::Vec};
use miniserde::{Deserialize, Serialize};

use crate::{
    Error, MAX_MANIFEST_BYTES, XilaVersion, public_key::decode_key, registry::valid_key_identifier,
    valid_identifier,
};

/// Editor-facing JSON Schemas; tooling hints, never trust anchors.
pub const ROOT_SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/registry-root.schema.json";
pub const INDEX_SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/registry-index.schema.json";
/// Current experimental format version of `root.json`.
pub const TRUST_FORMAT_VERSION: u32 = 1;
pub const INDEX_FORMAT_VERSION: u32 = 3;

/// Registry file names, relative to the registry root.
pub const ROOT_PATH: &str = "root.json";
pub const INDEX_PATH: &str = "index.json";
/// Detached signatures live next to the signed file, with this suffix.
pub const SIGNATURE_SUFFIX: &str = ".sig";

/// Domain separators: a signature for one document kind never verifies as another.
pub const ROOT_DOMAIN: &[u8] = b"XILA-REGISTRY-ROOT-V1\0";
pub const INDEX_DOMAIN: &[u8] = b"XILA-REGISTRY-INDEX-V3\0";
pub const ENTRY_DOMAIN: &[u8] = b"XILA-REGISTRY-ENTRY-V3\0";

/// Maximum keys per role in `root.json`; verifiers try each, so keep it small.
pub const MAX_ROLE_KEYS: usize = 4;
/// Maximum `index.json` size: the only index file a device holds in memory.
pub const MAX_INDEX_BYTES: usize = 8192;
/// Maximum number of bucket files; the number is a power of two.
pub const MAX_INDEX_BUCKETS: usize = 64;
/// Maximum line of a bucket file or of a package index, line feed included.
pub const MAX_INDEX_LINE_BYTES: usize = 320;
/// Maximum bucket file or package index. A device reads them as a stream, so
/// this bounds a download, not a buffer.
pub const MAX_LISTING_BYTES: u64 = 1024 * 1024;
/// SHA-256 of no bytes: the digest of an empty bucket file.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Domain-separated message signed for `bytes`.
pub fn signed_message(domain: &[u8], bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let length = u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
    let mut message = Vec::with_capacity(domain.len() + 4 + bytes.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(&length.to_le_bytes());
    message.extend_from_slice(bytes);
    Ok(message)
}

/// A named Ed25519 public key in canonical base64.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NamedKey {
    pub id: String,
    pub public_key: String,
}

impl NamedKey {
    pub fn public_key_bytes(&self) -> Result<[u8; 32], Error> {
        decode_key(&self.public_key).ok_or(Error::InvalidRoot)
    }
}

/// `root.json`: signed by a root key listed in the previously trusted root
/// (or, for the first root, by a key pinned on the device).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Root {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    /// Strictly increasing; devices refuse a lower or equal version.
    pub version: u64,
    /// Keys allowed to sign the **next** root version (rotation and revocation).
    pub root_keys: Vec<NamedKey>,
    /// Online keys allowed to sign the index and entries.
    pub repository_keys: Vec<NamedKey>,
}

fn valid_keys(keys: &[NamedKey]) -> bool {
    !keys.is_empty()
        && keys.len() <= MAX_ROLE_KEYS
        && keys.iter().enumerate().all(|(index, key)| {
            valid_key_identifier(&key.id)
                && key.public_key_bytes().is_ok_and(|public_key| {
                    keys[..index].iter().all(|other| {
                        other.id != key.id && other.public_key_bytes() != Ok(public_key)
                    })
                })
        })
}

impl Root {
    pub fn validate(&self) -> Result<(), Error> {
        if self
            .schema
            .as_deref()
            .is_some_and(|url| url != ROOT_SCHEMA_URL)
        {
            return Err(Error::InvalidSchema);
        }
        if self.format_version != TRUST_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        // A key may not hold both roles: the online key must never be able to
        // sign a new root.
        let shared = self.root_keys.iter().any(|root| {
            self.repository_keys
                .iter()
                .any(|repository| repository.public_key_bytes() == root.public_key_bytes())
        });
        if self.version == 0
            || !valid_keys(&self.root_keys)
            || !valid_keys(&self.repository_keys)
            || shared
        {
            return Err(Error::InvalidRoot);
        }
        Ok(())
    }
}

/// Digest and size of one bucket file, in `index.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    /// Lowercase hexadecimal SHA-256 of the exact file bytes.
    pub sha256: String,
    pub size: u64,
}

/// `index.json`: the digests of the bucket files of one publication, signed
/// by a repository key. Devices keep the highest version seen (rollback) and,
/// when they have a trustworthy clock, refuse an expired index (freeze).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Index {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    /// Strictly increasing between publications (the signing time in seconds).
    pub version: u64,
    /// Expiry as Unix seconds (UTC).
    pub expires: u64,
    /// Bucket file `i` is `buckets[i]`; the length is a power of two.
    pub buckets: Vec<Bucket>,
}

pub(crate) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Number of the bucket file that lists a package, from the first byte of
/// the SHA-256 of its identifier. `buckets` is a power of two up to 256.
pub fn bucket_number(first_digest_byte: u8, buckets: usize) -> usize {
    match buckets.trailing_zeros() {
        0 => 0,
        bits => usize::from(first_digest_byte) >> (8 - bits.min(8)),
    }
}

/// Registry-relative path of bucket file `number`.
pub fn bucket_path(number: usize) -> String {
    alloc::format!("buckets/{number:02x}.jsonl")
}

/// Registry-relative path of the package index of `name`.
pub fn package_index_path(name: &str) -> String {
    alloc::format!("packages/{}/index.jsonl", name.replace('.', "/"))
}

impl Index {
    pub fn validate(&self) -> Result<(), Error> {
        if self
            .schema
            .as_deref()
            .is_some_and(|url| url != INDEX_SCHEMA_URL)
        {
            return Err(Error::InvalidSchema);
        }
        if self.format_version != INDEX_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let buckets = self.buckets.len().is_power_of_two()
            && self.buckets.len() <= MAX_INDEX_BUCKETS
            && self.buckets.iter().all(|bucket| {
                valid_digest(&bucket.sha256)
                    && bucket.size <= MAX_LISTING_BYTES
                    && (bucket.size > 0 || bucket.sha256 == EMPTY_SHA256)
            });
        if self.version == 0 || self.expires <= self.version || !buckets {
            return Err(Error::InvalidIndex);
        }
        Ok(())
    }
}

/// One line of a bucket file: a package and its package index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PackageLine {
    pub name: String,
    /// Lowercase hexadecimal SHA-256 of the package index.
    pub sha256: String,
    pub size: u64,
}

impl PackageLine {
    pub fn validate(&self) -> Result<(), Error> {
        if !valid_identifier(&self.name)
            || !valid_digest(&self.sha256)
            || self.size == 0
            || self.size > MAX_LISTING_BYTES
        {
            return Err(Error::InvalidIndex);
        }
        Ok(())
    }
}

/// One line of a package index: a version and its registry entry. `version`,
/// `target` and `xila_version` equal the same fields of the entry, so a
/// device selects a version before it fetches an entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VersionLine {
    pub version: String,
    pub target: String,
    pub xila_version: XilaVersion,
    /// Lowercase hexadecimal SHA-256 of the registry entry.
    pub sha256: String,
    pub size: u64,
}

impl VersionLine {
    pub fn validate(&self) -> Result<(), Error> {
        if !crate::valid_version(&self.version)
            || crate::validate_target(&self.target).is_err()
            || !valid_digest(&self.sha256)
            || self.size == 0
            || self.size > MAX_MANIFEST_BYTES as u64
        {
            return Err(Error::InvalidIndex);
        }
        Ok(())
    }
}

/// Decode one line of a bucket file, without its line feed.
pub fn decode_package_line(line: &[u8]) -> Result<PackageLine, Error> {
    let line: PackageLine = decode(line, MAX_INDEX_LINE_BYTES - 1)?;
    line.validate()?;
    Ok(line)
}

/// Decode one line of a package index, without its line feed.
pub fn decode_version_line(line: &[u8]) -> Result<VersionLine, Error> {
    let line: VersionLine = decode(line, MAX_INDEX_LINE_BYTES - 1)?;
    line.validate()?;
    Ok(line)
}

fn encode_line<T: Serialize>(line: &T) -> Result<String, Error> {
    let mut json = miniserde::json::to_string(line);
    json.push('\n');
    if json.len() > MAX_INDEX_LINE_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(json)
}

/// Canonical bytes of one bucket file line, line feed included.
pub fn encode_package_line(line: &PackageLine) -> Result<String, Error> {
    line.validate()?;
    encode_line(line)
}

/// Canonical bytes of one package index line, line feed included.
pub fn encode_version_line(line: &VersionLine) -> Result<String, Error> {
    line.validate()?;
    encode_line(line)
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
    let root: Root = decode(bytes, MAX_MANIFEST_BYTES)?;
    root.validate()?;
    Ok(root)
}

pub fn encode_root(root: &Root) -> Result<String, Error> {
    root.validate()?;
    Ok(miniserde::json::to_string(root))
}

pub fn decode_index(bytes: &[u8]) -> Result<Index, Error> {
    let index: Index = decode(bytes, MAX_INDEX_BYTES)?;
    index.validate()?;
    Ok(index)
}

pub fn encode_index(index: &Index) -> Result<String, Error> {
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

    const KEY_A: &str = "6D1cvlGzCAITQrmkWjJgn97DW1s6p3zvDNe8a87pcbc=";
    // RFC 8032 test 1 public key.
    const KEY_B: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    fn root() -> Root {
        Root {
            schema: Some(ROOT_SCHEMA_URL.into()),
            format_version: TRUST_FORMAT_VERSION,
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
            buckets: vec![
                Bucket {
                    sha256: "a".repeat(64),
                    size: 300,
                },
                Bucket {
                    sha256: EMPTY_SHA256.into(),
                    size: 0,
                },
            ],
        }
    }

    fn package_line() -> PackageLine {
        PackageLine {
            name: "dev.xila.clock".into(),
            sha256: "b".repeat(64),
            size: 153,
        }
    }

    fn version_line() -> VersionLine {
        VersionLine {
            version: "0.3.0".into(),
            target: "wasm32-wasip1".into(),
            xila_version: XilaVersion::new(0, 1),
            sha256: "c".repeat(64),
            size: 795,
        }
    }

    #[test]
    fn messages_are_domain_separated_and_length_prefixed() {
        let message = signed_message(ENTRY_DOMAIN, b"{}").unwrap();
        assert_eq!(&message[..ENTRY_DOMAIN.len()], ENTRY_DOMAIN);
        assert_eq!(
            &message[ENTRY_DOMAIN.len()..ENTRY_DOMAIN.len() + 4],
            &2u32.to_le_bytes()
        );
        assert_ne!(message, signed_message(INDEX_DOMAIN, b"{}").unwrap());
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
        assert_eq!(decode_index(encoded.as_bytes()).unwrap(), index());
    }

    #[test]
    fn index_fixture_is_canonical() {
        let fixture = include_str!("../../../tests/fixtures/registry-index.json");
        let index = decode_index(fixture.as_bytes()).unwrap();
        assert_eq!(encode_index(&index).unwrap(), fixture);
        assert_eq!(index.buckets.len(), 1);
    }

    #[test]
    fn lines_round_trip_with_a_line_feed() {
        let encoded = encode_package_line(&package_line()).unwrap();
        assert_eq!(
            encoded,
            alloc::format!(
                "{{\"name\":\"dev.xila.clock\",\"sha256\":\"{}\",\"size\":153}}\n",
                "b".repeat(64)
            )
        );
        let line = encoded.strip_suffix('\n').unwrap().as_bytes();
        assert_eq!(decode_package_line(line).unwrap(), package_line());
        let encoded = encode_version_line(&version_line()).unwrap();
        assert!(encoded.starts_with(
            r#"{"version":"0.3.0","target":"wasm32-wasip1","xila_version":"0.1","sha256":""#
        ));
        let line = encoded.strip_suffix('\n').unwrap().as_bytes();
        assert_eq!(decode_version_line(line).unwrap(), version_line());
    }

    #[test]
    fn longest_valid_lines_fit_the_line_limit() {
        let package = PackageLine {
            name: alloc::format!("{0}.{0}.{1}", "a".repeat(31), "a".repeat(32)),
            sha256: "f".repeat(64),
            size: MAX_LISTING_BYTES,
        };
        assert_eq!(package.name.len(), crate::namespace::MAX_IDENTIFIER_LENGTH);
        assert!(encode_package_line(&package).unwrap().len() <= MAX_INDEX_LINE_BYTES);
        let version = VersionLine {
            version: "1".repeat(64),
            target: "t".repeat(64),
            xila_version: XilaVersion::new(u16::MAX, u16::MAX),
            sha256: "f".repeat(64),
            size: MAX_MANIFEST_BYTES as u64,
        };
        let encoded = encode_version_line(&version).unwrap();
        assert_eq!(encoded.len(), 273);
        assert!(encoded.len() <= MAX_INDEX_LINE_BYTES);
        let long = alloc::format!("{}{}", encoded.trim_end(), " ".repeat(64));
        assert_eq!(decode_version_line(long.as_bytes()), Err(Error::TooLarge));
    }

    #[test]
    fn rejects_invalid_lines() {
        for change in [
            |l: &mut PackageLine| l.name = "clock".into(),
            |l: &mut PackageLine| l.sha256 = "B".repeat(64),
            |l: &mut PackageLine| l.size = 0,
            |l: &mut PackageLine| l.size = MAX_LISTING_BYTES + 1,
        ] {
            let mut value = package_line();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidIndex));
        }
        for change in [
            |l: &mut VersionLine| l.version = String::new(),
            |l: &mut VersionLine| l.version = "0.1.0/x".into(),
            |l: &mut VersionLine| l.target = "wasm32 wasip1".into(),
            |l: &mut VersionLine| l.sha256 = "c".repeat(63),
            |l: &mut VersionLine| l.size = 0,
            |l: &mut VersionLine| l.size = MAX_MANIFEST_BYTES as u64 + 1,
        ] {
            let mut value = version_line();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidIndex));
        }
    }

    #[test]
    fn buckets_follow_the_first_digest_bits() {
        assert_eq!(bucket_number(0xff, 1), 0);
        assert_eq!(bucket_number(0x7f, 2), 0);
        assert_eq!(bucket_number(0x80, 2), 1);
        assert_eq!(bucket_number(0xb2, 16), 0xb);
        assert_eq!(bucket_number(0xff, 64), 63);
        assert_eq!(bucket_path(0), "buckets/00.jsonl");
        assert_eq!(bucket_path(63), "buckets/3f.jsonl");
        assert_eq!(
            package_index_path("dev.xila.clock"),
            "packages/dev/xila/clock/index.jsonl"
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
        value.format_version = 2;
        assert_eq!(value.validate(), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn rejects_invalid_indexes() {
        for change in [
            |i: &mut Index| i.version = 0,
            |i: &mut Index| i.expires = i.version,
            |i: &mut Index| i.buckets.clear(),
            |i: &mut Index| {
                let bucket = i.buckets[0].clone();
                i.buckets.push(bucket);
            },
            |i: &mut Index| {
                i.buckets = vec![i.buckets[0].clone(); MAX_INDEX_BUCKETS * 2];
            },
            |i: &mut Index| i.buckets[0].sha256 = "A".repeat(64),
            |i: &mut Index| i.buckets[0].size = MAX_LISTING_BYTES + 1,
            |i: &mut Index| i.buckets[0].size = 0,
        ] {
            let mut value = index();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidIndex));
        }
        let mut value = index();
        value.buckets = vec![value.buckets[0].clone(); MAX_INDEX_BUCKETS];
        assert!(encode_index(&value).unwrap().len() <= MAX_INDEX_BYTES);
        value.format_version = 2;
        assert_eq!(value.validate(), Err(Error::UnsupportedVersion));
    }
}
