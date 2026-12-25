//! A package manifest that keeps its exact JSON bytes and decodes file
//! entries on demand.
//!
//! [`decode`](crate::decode) builds a [`Manifest`] with one `String` for each
//! path and each digest. Beside the JSON it was built from, that doubles the
//! heap use. [`IndexedManifest`] keeps only the JSON bytes, the other fields
//! and six bytes for each file. The inventory entry of a file is decoded when
//! the caller asks for it.

use alloc::{string::String, vec::Vec};
use core::{ops::Range, slice::from_ref};
use miniserde::Deserialize;

use crate::{
    Error, FORMAT_VERSION, MAX_FILES, Manifest, ManifestFile, Metadata, SCHEMA_URL, XilaVersion,
    add_entry_size, capability::unknown_optional, compare, consume, decode_versioned,
    paths_collide, require_canonical_with_inventory, validate_entry_digest, validate_entry_path,
    validate_head,
};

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
    /// [`path_hash`] of the path, to find a repeated path without decoding each
    /// other entry.
    path_hash: u16,
}

impl Span {
    fn range(&self) -> Range<usize> {
        let start = usize::from(self.start);
        start..start + usize::from(self.length)
    }
}

/// A validated manifest, with its file inventory decoded on demand.
///
/// [`bytes`](Self::bytes) is the exact document that a publisher signs.
#[derive(Debug, PartialEq)]
pub struct IndexedManifest {
    /// Every field except the inventory. `files` is always empty.
    head: Manifest,
    /// The `$schema` member is `SCHEMA_URL`. Another text is ignored.
    schema: bool,
    bytes: Vec<u8>,
    /// Position in `bytes` of the text between the brackets of `capabilities`.
    capabilities: Range<usize>,
    spans: Vec<Span>,
}

impl IndexedManifest {
    /// Validate `bytes` as a canonical manifest and take ownership of them.
    ///
    /// The checks are those of [`decode`](crate::decode) and of
    /// [`require_canonical`](crate::require_canonical). Use this function for
    /// bytes that no signature authenticates.
    pub fn decode(bytes: Vec<u8>) -> Result<Self, Error> {
        let mut manifest = Self::decode_signed(bytes)?;
        manifest.head.schema = manifest.schema().map(String::from);
        require_canonical_with_inventory(&manifest.head, &manifest.bytes, &mut |rest| {
            for index in 0..manifest.spans.len() {
                if index > 0 {
                    consume(rest, b",")?;
                }
                compare(&manifest.file(index)?, rest, None)?;
            }
            Ok(())
        })?;
        manifest.head.schema = None;
        Ok(manifest)
    }

    /// Validate the manifest in `bytes` and take ownership of them. Call this
    /// only for bytes that a trusted key signed: verify the signature first, or
    /// read the manifest of a bundle that was verified at its installation.
    /// Without a signature check, use only the name and the version, and only to
    /// select the registry entry that then authenticates the complete archive.
    ///
    /// A later publisher can add members, so this ignores each member that it
    /// does not know, and the text of `$schema`. When a member is repeated, the
    /// last one counts, but a repeated `files` or `capabilities` is an error, and
    /// so is an escape sequence in the name of a top-level member. A publisher
    /// refuses each repeated member before it signs (decision record 0041).
    ///
    /// The heap use is the size of `bytes`, six bytes for each file and the
    /// fields other than the inventory.
    pub fn decode_signed(bytes: Vec<u8>) -> Result<Self, Error> {
        let head: Head = decode_versioned(&bytes, FORMAT_VERSION)?;
        let schema = head.schema.as_deref() == Some(SCHEMA_URL);
        let head = Manifest {
            schema: None,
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

        let mut spans: Vec<Span> = Vec::new();
        let mut total = 0_u64;
        let capabilities = read_inventory(&bytes, |start, end| {
            if spans.len() >= MAX_FILES {
                return Err(Error::InvalidFileList);
            }
            let entry = decode_entry(&bytes[start..end])?;
            let shortcut = validate_entry_path(&entry)?;
            let path_hash = path_hash(&entry.path);
            for previous in spans.iter().filter(|span| span.path_hash == path_hash) {
                let previous = decode_entry(&bytes[previous.range()])?;
                if paths_collide(previous.path.as_bytes(), entry.path.as_bytes(), shortcut) {
                    return Err(Error::DuplicatePath);
                }
            }
            validate_entry_digest(&entry)?;
            total = add_entry_size(total, &entry)?;
            spans.push(Span {
                start: u16::try_from(start).map_err(|_| Error::TooLarge)?,
                length: u16::try_from(end - start).map_err(|_| Error::TooLarge)?,
                path_hash,
            });
            Ok(())
        })?;
        if spans.is_empty() {
            return Err(Error::InvalidFileList);
        }
        Ok(Self {
            head,
            schema,
            bytes,
            capabilities,
            spans,
        })
    }

    /// The exact JSON of the manifest.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The JSON of the manifest without the optional capabilities that this
    /// version does not define.
    ///
    /// An installer stores this form as the record of what the administrator
    /// approved. A later firmware that defines the name then does not find it.
    /// The publisher did not sign the result, which
    /// [`decode_signed`](Self::decode_signed) reads.
    pub fn bytes_without_unknown_capabilities(&self) -> Vec<u8> {
        let Range { start, end } = self.capabilities;
        let mut bytes = Vec::with_capacity(self.bytes.len());
        bytes.extend_from_slice(&self.bytes[..start]);
        for entry in self.capabilities() {
            if unknown_optional(from_ref(entry)).next().is_none() {
                if bytes.len() > start {
                    bytes.push(b',');
                }
                bytes.push(b'"');
                bytes.extend_from_slice(entry.as_bytes());
                bytes.push(b'"');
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
    /// The constructors already decoded every entry, so an error other
    /// than an index past the end means that the stored bytes are corrupt.
    /// The error makes that visible. The caller must not treat it as an
    /// absent entry.
    pub fn file(&self, index: usize) -> Result<ManifestFile, Error> {
        let span = self.spans.get(index).ok_or(Error::InvalidFileList)?;
        decode_entry(&self.bytes[span.range()])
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

/// A hash that is equal for paths that differ only in ASCII case, as
/// [`paths_collide`] needs. Paths with an equal hash are compared.
fn path_hash(path: &str) -> u16 {
    path.bytes().fold(0, |hash: u16, byte| {
        hash.wrapping_mul(31)
            .wrapping_add(u16::from(byte.to_ascii_lowercase()))
    })
}

/// Index after the string whose first byte after the quote is at `position`.
fn string_end(bytes: &[u8], mut position: usize) -> Result<usize, Error> {
    loop {
        match bytes.get(position) {
            Some(b'"') => return Ok(position + 1),
            Some(b'\\') => position += 2,
            Some(_) => position += 1,
            None => return Err(Error::InvalidJson),
        }
    }
}

/// Index after `expected`, if it is the next byte that is not white space.
fn after(bytes: &[u8], position: usize, expected: u8) -> Option<usize> {
    let space = bytes[position..]
        .iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count();
    let position = position + space;
    (bytes.get(position) == Some(&expected)).then_some(position + 1)
}

/// Call `entry` with the start and the end of each object in the top-level
/// `files` array, and return the position of the entries of `capabilities`. The
/// JSON decoder already accepted `bytes`, so their syntax is correct. A second
/// one of these members, another value in `files` and an escape sequence in a
/// top-level name, which can hide a member, are errors.
fn read_inventory(
    bytes: &[u8],
    mut entry: impl FnMut(usize, usize) -> Result<(), Error>,
) -> Result<Range<usize>, Error> {
    let mut capabilities = None;
    let (mut found, mut inside) = (false, false);
    let (mut depth, mut start, mut position) = (0_usize, 0, 0);
    while let Some(&byte) = bytes.get(position) {
        let token = position;
        position += 1;
        if byte == b'"' {
            position = string_end(bytes, position)?;
            if depth == 1
                && let Some(value) = after(bytes, position, b':')
            {
                let name = &bytes[token..position];
                let files = name == b"\"files\"";
                if name.contains(&b'\\') || files && found {
                    return Err(Error::InvalidFileList);
                }
                if files {
                    position = after(bytes, value, b'[').ok_or(Error::InvalidFileList)?;
                    (found, inside, depth) = (true, true, 2);
                    continue;
                }
                if name == b"\"capabilities\"" {
                    let start = after(bytes, value, b'[').ok_or(Error::InvalidCapability)?;
                    // A valid entry contains no bracket.
                    let length = bytes[start..].iter().position(|byte| *byte == b']');
                    let end = start + length.ok_or(Error::InvalidCapability)?;
                    if capabilities.replace(start..end).is_some() {
                        return Err(Error::InvalidCapability);
                    }
                }
            }
        }
        // Only objects can be elements of the inventory.
        if inside
            && depth == 2
            && !matches!(byte, b'{' | b',' | b']')
            && !byte.is_ascii_whitespace()
        {
            return Err(Error::InvalidFileList);
        }
        match byte {
            b'{' | b'[' => {
                depth += 1;
                if inside && depth == 3 {
                    start = token;
                }
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1).ok_or(Error::InvalidJson)?;
                if inside && depth == 2 {
                    entry(start, position)?;
                }
                inside &= depth > 1;
            }
            _ => {}
        }
    }
    capabilities.ok_or(Error::InvalidCapability)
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
    fn finds_the_capabilities_in_a_text_that_is_not_canonical() {
        let mut manifest = example();
        manifest.capabilities = vec!["devices.later?".to_string()];
        let text = String::from_utf8(encoded(&manifest)).unwrap();
        let entries = "\"capabilities\":[\"devices.later?\"]";
        assert!(text.contains(entries));
        let read = |from: &str, to: &str| {
            IndexedManifest::decode_signed(text.replacen(from, to, 1).into_bytes())
        };
        manifest.capabilities.clear();
        for (from, to) in [
            ("{", "{\"x\":{\"capabilities\":[\"storage\"]},"),
            (entries, "\"capabilities\" : [ \"devices.later?\" ]"),
            (entries, "\"capabilities\":[\"devices.\\u006cater?\"]"),
        ] {
            let bytes = read(from, to).unwrap().bytes_without_unknown_capabilities();
            let kept = IndexedManifest::decode_signed(bytes).unwrap();
            assert_eq!(kept.to_manifest(), Ok(manifest.clone()), "{to}");
        }
        let second = "\"capabilities\":[\"storage\"],\"capabilities\":[\"devices.later?\"]";
        assert_eq!(read(entries, second), Err(Error::InvalidCapability));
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
                Ok(parsed) if crate::require_canonical(&parsed, &candidate).is_ok() => {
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
    fn signed_bytes_can_have_unknown_members_and_another_schema_text() {
        let mut expected = example();
        let text = String::from_utf8(encoded(&expected)).unwrap();
        let read = |from: &str, to: &str| {
            assert!(text.contains(from), "{from}");
            let changed = text.replacen(from, to, 1).into_bytes();
            assert!(IndexedManifest::decode(changed.clone()).is_err(), "{to}");
            IndexedManifest::decode_signed(changed).and_then(|manifest| manifest.to_manifest())
        };
        let long = format!("\"size\":3,\"x\":\"{}\",", "b".repeat(700));
        for (from, to) in [
            // Text that looks like an inventory.
            ("{\"$schema\"", "{\"x\":{\"files\":[1]},\"$schema\""),
            (",\"files\":", ",\"x\":\"files\", \"files\" : "),
            ("\"size\":3,", "\"size\":3,\"x\":[{\"path\":\"}\\\"\"}],"),
            ("\"author\":null}}", "\"author\":null,\"x\":0},\"y\":[[]]}"),
            ("\"size\":3,", &long),
        ] {
            assert_eq!(read(from, to), Ok(expected.clone()), "{to}");
        }
        let files = "\"files\":[";
        for (from, to) in [
            // A second inventory, before and after the first one.
            ("{\"$schema\"", "{\"files\":[],\"$schema\""),
            ("],\"metadata\"", "],\"files\":[],\"metadata\""),
            ("],\"metadata\"", "],\"\\u0066iles\":[],\"metadata\""),
            (files, "\"files\":[1,"),
            (files, "\"files\":[\"\","),
            (files, "\"files\":[[],"),
            (files, "\"files\":{},\"x\":["),
        ] {
            assert_eq!(read(from, to), Err(Error::InvalidFileList), "{to}");
        }
        // The same path with an escape sequence.
        let escaped = "\\u0065xecutables/calculator.wasm";
        assert_eq!(
            read("shortcuts/calculator.json", escaped),
            Err(Error::DuplicatePath)
        );
        // The last repeated member counts, so this path is refused.
        let repeated = "\"size\":3,\"path\":\"../escape\"";
        assert_eq!(read("\"size\":3", repeated), Err(Error::InvalidPath));
        expected.schema = None;
        assert_eq!(read(SCHEMA_URL, "https://example.com"), Ok(expected));
    }

    #[test]
    fn finds_a_repeated_path_behind_an_equal_hash() {
        assert_eq!(path_hash("resources/a_"), path_hash("resources/b@"));
        let mut manifest = example();
        manifest.files = vec![file("resources/a_", 1, 'a'), file("resources/b@", 1, 'b')];
        assert!(IndexedManifest::decode(encoded(&manifest)).is_ok());
        manifest.files.push(file("resources/a_", 1, 'c'));
        let refused = IndexedManifest::decode(encoded(&manifest)).unwrap_err();
        assert_eq!(refused, Error::DuplicatePath);
    }
}
