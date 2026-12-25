//! A package manifest that keeps its exact JSON bytes and decodes file
//! entries on demand.
//!
//! [`decode`](crate::decode) builds a [`Manifest`] with one `String` for each
//! path and each digest. Beside the JSON it was built from, that doubles the
//! heap use. [`IndexedManifest`] keeps only the JSON bytes, the other fields
//! and six bytes for each file. The inventory entry of a file is decoded when
//! the caller asks for it.

use alloc::{string::String, vec::Vec};
use miniserde::Deserialize;

use crate::{
    Error, FORMAT_VERSION, MAX_FILES, Manifest, ManifestFile, Metadata, SCHEMA_URL, XilaVersion,
    add_entry_size, capability::unknown_optional, decode_versioned, paths_collide,
    require_canonical, require_canonical_with_inventory, validate_entry_digest,
    validate_entry_path, validate_head,
};

/// Longest accepted JSON text of one inventory entry. A canonical entry holds
/// a path of at most 200 bytes (400 bytes when every byte needs an
/// escape), a 20-digit size and a 64-digit hexadecimal digest.
const MAX_ENTRY_BYTES: usize = 640;
/// Bytes before the path of a canonical entry: `{"path":"`.
const PATH_OFFSET: usize = 9;

/// The fields of a manifest other than its file inventory.
#[derive(Deserialize)]
struct Head {
    #[serde(rename = "$schema")]
    schema: Option<String>,
    format_version: u32,
    name: String,
    version: String,
    target: String,
    xila_version: XilaVersion,
    capabilities: Vec<String>,
    metadata: Option<Metadata>,
}

/// Position of one inventory entry in the JSON bytes.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Span {
    start: u16,
    length: u16,
    /// Length of the path as written in the JSON, with escapes.
    path_length: u16,
}

/// A validated manifest in canonical JSON, with its file inventory decoded on
/// demand.
///
/// A manifest is accepted only when its bytes equal the canonical encoding of
/// the same fields, as for [`require_canonical`]. [`bytes`](Self::bytes) is
/// therefore the exact document that a publisher signs.
#[derive(Debug, PartialEq)]
pub struct IndexedManifest {
    /// Every field except the inventory. `files` is always empty.
    head: Manifest,
    /// The `$schema` member is present. Its value is always `SCHEMA_URL`.
    schema: bool,
    bytes: Vec<u8>,
    spans: Vec<Span>,
}

impl IndexedManifest {
    /// Validate `bytes` as a canonical manifest and take ownership of them.
    ///
    /// The checks are those of [`decode`](crate::decode) and of
    /// [`require_canonical`]. The heap use is the size of `bytes`, six bytes
    /// for each file and a transient copy of the fields other than the
    /// inventory.
    pub fn decode(bytes: Vec<u8>) -> Result<Self, Error> {
        let head: Head = decode_versioned(&bytes, FORMAT_VERSION)?;
        let head = Manifest {
            schema: head.schema,
            format_version: head.format_version,
            name: head.name,
            version: head.version,
            target: head.target,
            xila_version: head.xila_version,
            capabilities: head.capabilities,
            files: Vec::new(),
            metadata: head.metadata,
        };
        validate_head(&head)?;

        // The bytes must be the canonical encoding of these fields around an
        // inventory, so that the inventory is the only part that needs a check
        // of its own.
        let length = bytes.len();
        let mut spans = Vec::new();
        let mut total = 0_u64;
        let mut read_inventory = |rest: &mut &[u8]| -> Result<(), Error> {
            if rest.first() == Some(&b']') {
                return Ok(());
            }
            loop {
                if spans.len() >= MAX_FILES {
                    return Err(Error::InvalidFileList);
                }
                let current: &[u8] = rest;
                let start = length - current.len();
                let end = object_end(&bytes, start)?;
                let entry = decode_entry(&bytes[start..end])?;
                require_canonical(&entry, &bytes[start..end])?;
                let shortcut = validate_entry_path(&entry)?;
                let path_length = escaped_length(&entry.path);
                let path = |start: usize, length: usize| {
                    &bytes[start + PATH_OFFSET..start + PATH_OFFSET + length]
                };
                if spans.iter().any(|previous: &Span| {
                    paths_collide(
                        path(
                            usize::from(previous.start),
                            usize::from(previous.path_length),
                        ),
                        path(start, path_length),
                        shortcut,
                    )
                }) {
                    return Err(Error::DuplicatePath);
                }
                validate_entry_digest(&entry)?;
                total = add_entry_size(total, &entry)?;
                spans.push(Span {
                    start: u16::try_from(start).map_err(|_| Error::TooLarge)?,
                    length: u16::try_from(end - start).map_err(|_| Error::TooLarge)?,
                    path_length: u16::try_from(path_length).map_err(|_| Error::TooLarge)?,
                });
                *rest = &current[end - start..];
                match rest.strip_prefix(b",") {
                    Some(next) => *rest = next,
                    None => return Ok(()),
                }
            }
        };
        require_canonical_with_inventory(&head, &bytes, &mut read_inventory)?;
        if spans.is_empty() {
            return Err(Error::InvalidFileList);
        }
        let schema = head.schema.is_some();
        let head = Manifest {
            schema: None,
            ..head
        };
        Ok(Self {
            head,
            schema,
            bytes,
            spans,
        })
    }

    /// The exact canonical JSON of the manifest.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The JSON of the manifest without the optional capabilities that this
    /// version does not define.
    ///
    /// An installer stores this form as the record of what the administrator
    /// approved. A later firmware that defines the name then does not find it.
    /// The result is canonical, but the publisher did not sign it.
    pub fn bytes_without_unknown_capabilities(&self) -> Vec<u8> {
        const KEY: &[u8] = b"\"capabilities\":[";
        // The text is canonical: a quote in an earlier value has an escape, and
        // the form of a capability has no bracket. Both positions exist.
        let start = self
            .bytes
            .windows(KEY.len())
            .position(|window| window == KEY)
            .map_or(0, |position| position + KEY.len());
        let end = self.bytes[start..]
            .iter()
            .position(|byte| *byte == b']')
            .map_or(start, |position| start + position);
        let mut bytes = Vec::with_capacity(self.bytes.len());
        bytes.extend_from_slice(&self.bytes[..start]);
        for entry in self.bytes[start..end].split(|byte| *byte == b',') {
            let unknown = unknown_optional(self.capabilities()).any(|name| {
                entry
                    .strip_prefix(b"\"")
                    .and_then(|entry| entry.strip_suffix(b"?\""))
                    == Some(name.as_bytes())
            });
            if !unknown {
                if bytes.len() > start {
                    bytes.push(b',');
                }
                bytes.extend_from_slice(entry);
            }
        }
        bytes.extend_from_slice(&self.bytes[end..]);
        bytes
    }

    /// The `$schema` editor hint, when the manifest carries it.
    pub fn schema(&self) -> Option<&'static str> {
        self.schema.then_some(SCHEMA_URL)
    }

    pub fn format_version(&self) -> u32 {
        self.head.format_version
    }

    pub fn name(&self) -> &str {
        &self.head.name
    }

    pub fn version(&self) -> &str {
        &self.head.version
    }

    pub fn target(&self) -> &str {
        &self.head.target
    }

    /// Minimum compatible Xila release.
    pub fn xila_version(&self) -> XilaVersion {
        self.head.xila_version
    }

    pub fn capabilities(&self) -> &[String] {
        &self.head.capabilities
    }

    pub fn metadata(&self) -> Option<&Metadata> {
        self.head.metadata.as_ref()
    }

    /// Number of files in the inventory. It is at least one.
    pub fn file_count(&self) -> usize {
        self.spans.len()
    }

    /// Decode the inventory entry at `index`, in manifest order.
    ///
    /// [`decode`](Self::decode) already decoded every entry, so an error other
    /// than an index past the end means that the stored bytes are corrupt.
    /// The error makes that visible. The caller must not treat it as an
    /// absent entry.
    pub fn file(&self, index: usize) -> Result<ManifestFile, Error> {
        let span = self.spans.get(index).ok_or(Error::InvalidFileList)?;
        let start = usize::from(span.start);
        decode_entry(&self.bytes[start..start + usize::from(span.length)])
    }

    /// Decode every inventory entry in manifest order.
    pub fn files(&self) -> impl Iterator<Item = Result<ManifestFile, Error>> + '_ {
        (0..self.spans.len()).map(|index| self.file(index))
    }

    /// Build the complete manifest. It needs as much heap as the decoded
    /// inventory, in addition to this value.
    pub fn to_manifest(&self) -> Result<Manifest, Error> {
        Ok(Manifest {
            schema: self.schema().map(String::from),
            files: self.files().collect::<Result<_, _>>()?,
            ..self.head.clone()
        })
    }
}

fn decode_entry(bytes: &[u8]) -> Result<ManifestFile, Error> {
    let source = core::str::from_utf8(bytes).map_err(|_| Error::InvalidJson)?;
    miniserde::json::from_str(source).map_err(|_| Error::InvalidJson)
}

/// Length of a path as a JSON string, without the quotes.
///
/// `validate_path` has already rejected `\` and control characters, and the
/// writer does not escape any other character except `"`. Each `"` therefore
/// takes one more byte (`\"`). The index compares the paths on these bytes.
fn escaped_length(path: &str) -> usize {
    path.len() + path.matches('"').count()
}

/// Index after the object that starts at `start`. Strings and their escapes
/// are skipped, so braces inside them do not count.
fn object_end(bytes: &[u8], start: usize) -> Result<usize, Error> {
    if bytes.get(start) != Some(&b'{') {
        return Err(Error::NoncanonicalDocument);
    }
    let limit = bytes.len().min(start + MAX_ENTRY_BYTES);
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for (index, &byte) in bytes[start..limit].iter().enumerate() {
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
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(start + index + 1);
                }
            }
            _ => {}
        }
    }
    Err(Error::InvalidFileList)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::ToString, vec};

    fn file(path: &str, size: u64, digit: char) -> ManifestFile {
        ManifestFile {
            path: path.to_string(),
            size,
            sha256: digit.to_string().repeat(64),
        }
    }

    fn example() -> Manifest {
        Manifest {
            schema: Some(crate::SCHEMA_URL.to_string()),
            format_version: FORMAT_VERSION,
            name: "dev.xila.calculator".to_string(),
            version: "1.0.0".to_string(),
            target: "wasm32-wasip1".to_string(),
            xila_version: XilaVersion::new(0, 1),
            capabilities: vec!["network".to_string()],
            files: vec![
                file("executables/calculator.wasm", 3, 'a'),
                file("resources/a \"quoted\" name.txt", 5, 'b'),
                file("shortcuts/calculator.json", 7, 'c'),
            ],
            metadata: Some(Metadata {
                summary: "A } tricky { \"files\":[] summary".to_string(),
                license: "MIT".to_string(),
                source: "https://example.com/source".to_string(),
                homepage: None,
                author: None,
            }),
        }
    }

    fn encoded(manifest: &Manifest) -> Vec<u8> {
        miniserde::json::to_string(manifest).into_bytes()
    }

    #[test]
    fn leaves_out_the_unknown_optional_capabilities_only() {
        for (entries, kept) in [
            (vec![], vec![]),
            (vec!["later?"], vec![]),
            (vec!["storage"], vec!["storage"]),
            (vec!["later?", "storage?"], vec!["storage?"]),
            (
                vec!["storage", "later?", "devices.audio?", "last?"],
                vec!["storage", "devices.audio?"],
            ),
        ] {
            let mut manifest = example();
            manifest.capabilities = entries.iter().map(ToString::to_string).collect();
            let indexed = IndexedManifest::decode(encoded(&manifest)).unwrap();
            let bytes = indexed.bytes_without_unknown_capabilities();
            manifest.capabilities = kept.iter().map(ToString::to_string).collect();
            assert_eq!(bytes, encoded(&manifest), "{entries:?}");
            assert!(IndexedManifest::decode(bytes).is_ok());
        }
    }

    #[test]
    fn matches_the_complete_decoder() {
        let manifest = example();
        let indexed = IndexedManifest::decode(encoded(&manifest)).unwrap();
        assert_eq!(indexed.to_manifest().unwrap(), manifest);
        assert_eq!(indexed.bytes(), encoded(&manifest));
        assert_eq!(indexed.file_count(), 3);
        assert_eq!(indexed.name(), "dev.xila.calculator");
        assert_eq!(indexed.capabilities(), ["network"]);
        assert_eq!(indexed.file(1), Ok(manifest.files[1].clone()));
        assert_eq!(indexed.file(3), Err(Error::InvalidFileList));
        assert!(
            indexed
                .files()
                .map(Result::unwrap)
                .eq(manifest.files.iter().cloned())
        );
    }

    #[test]
    fn accepts_the_largest_inventory() {
        let mut manifest = example();
        manifest.files = (0..MAX_FILES)
            .map(|index| file(&format!("resources/{index:03}"), index as u64, 'd'))
            .collect();
        let indexed = IndexedManifest::decode(encoded(&manifest)).unwrap();
        assert_eq!(indexed.file_count(), MAX_FILES);
        assert_eq!(indexed.to_manifest().unwrap(), manifest);

        manifest.files.push(file("resources/extra", 1, 'd'));
        assert_eq!(
            IndexedManifest::decode(encoded(&manifest)).unwrap_err(),
            Error::InvalidFileList
        );
    }

    #[test]
    fn rejects_what_the_complete_decoder_rejects() {
        let valid = example();
        let mut cases = vec![];
        let mut case = valid.clone();
        case.files.clear();
        cases.push(case);
        let mut case = valid.clone();
        case.files[1].path = case.files[0].path.clone();
        cases.push(case);
        let mut case = valid.clone();
        case.files.push(case.files[1].clone());
        cases.push(case);
        let mut case = valid.clone();
        case.files = vec![
            file("shortcuts/Calculator.json", 1, 'a'),
            file("shortcuts/calculator.json", 1, 'b'),
        ];
        cases.push(case);
        let mut case = valid.clone();
        case.files[0].path = "../escape".to_string();
        cases.push(case);
        let mut case = valid.clone();
        case.files[0].sha256 = "A".repeat(64);
        cases.push(case);
        let mut case = valid.clone();
        case.files[0].size = u64::MAX;
        case.files[1].size = 1;
        cases.push(case);
        let mut case = valid.clone();
        case.format_version += 1;
        cases.push(case);
        for case in cases {
            let bytes = encoded(&case);
            let expected = crate::decode(&bytes).unwrap_err();
            assert_eq!(IndexedManifest::decode(bytes).unwrap_err(), expected);
        }
    }

    #[test]
    fn agrees_with_the_complete_decoder_on_single_byte_changes() {
        let bytes = encoded(&example());
        let mut changed = Vec::new();
        for index in 0..bytes.len() {
            for value in [b' ', b'"', b'}', b']', b',', b'0', b'a', 0] {
                let mut replaced = bytes.clone();
                replaced[index] = value;
                changed.push(replaced);
            }
            let mut removed = bytes.clone();
            removed.remove(index);
            changed.push(removed);
            let mut inserted = bytes.clone();
            inserted.insert(index, b' ');
            changed.push(inserted);
        }
        for candidate in changed {
            let indexed = IndexedManifest::decode(candidate.clone());
            match crate::decode(&candidate) {
                Ok(parsed) if require_canonical(&parsed, &candidate).is_ok() => {
                    assert_eq!(indexed.unwrap().to_manifest().unwrap(), parsed);
                }
                _ => assert!(indexed.is_err(), "{:?}", core::str::from_utf8(&candidate)),
            }
        }
    }

    #[test]
    fn requires_canonical_bytes() {
        let bytes = encoded(&example());
        let text = core::str::from_utf8(&bytes).unwrap();
        for changed in [
            text.replacen("{\"$schema\"", "{ \"$schema\"", 1),
            text.replacen("],\"metadata\"", "] ,\"metadata\"", 1),
            text.replacen("\"size\":3", "\"size\": 3", 1),
            text.replacen("},{", "}, {", 1),
            text.replacen("\"size\":3,\"sha256\"", "\"sha256\"", 1),
            // A second inventory behind the first one.
            text.replacen("]", "],\"files\":[]", 1),
            // A trailing byte.
            format!("{text} "),
        ] {
            assert!(
                IndexedManifest::decode(changed.clone().into_bytes()).is_err(),
                "{changed}"
            );
        }
    }

    #[test]
    fn escaped_length_matches_the_writer() {
        for path in [
            "resources/plain",
            "resources/a \"quoted\" name",
            "resources/\"\"",
            "resources/caf\u{e9} \u{4e2d}\u{6587} \u{1f600}",
            "resources// ' < > & ~ {}",
        ] {
            assert_eq!(
                escaped_length(path),
                miniserde::json::to_string(path).len() - 2,
                "{path}"
            );
        }
    }

    #[test]
    fn rejects_an_oversized_entry() {
        let mut manifest = example();
        manifest.files[0].path = format!("resources/{}", "a".repeat(190));
        assert!(IndexedManifest::decode(encoded(&manifest)).is_ok());
        let bytes = encoded(&manifest);
        let text = core::str::from_utf8(&bytes).unwrap();
        let padded = text.replacen(
            "\"size\":3",
            &format!("\"x\":\"{}\",\"size\":3", "b".repeat(700)),
            1,
        );
        assert!(IndexedManifest::decode(padded.into_bytes()).is_err());
    }
}
