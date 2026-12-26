//! Reading of the signed registry index as a stream.
//!
//! [`IndexReader`] hashes `index.json` while it arrives and keeps only the
//! records that the caller wants, so a device never holds the complete file. It
//! needs no JSON parser: the members that it knows have their canonical bytes
//! and order.
//!
//! A later publisher can add members after the known ones, in the document and
//! in each record. The reader ignores them and the value of `$schema`, without
//! a check of their syntax. It refuses a known member that is there again
//! (decision record 0041).
//!
//! Nothing read is trusted before the signature check at the end. Until then no
//! value leaves the reader: an index with a wrong signature gives only
//! [`Error::InvalidSignature`], also when its content is wrong too.

use alloc::{string::String, vec::Vec};
use core::{cmp::Ordering, mem};

use xila_package_manifest::{
    self as manifest, INDEX_DOMAIN, INDEX_FORMAT_VERSION, Index, IndexFile, MAX_INDEX_BYTES,
    MAX_MANIFEST_BYTES, MAX_WITHDRAWAL_REASON_BYTES, SemanticVersion, Suite, SuitePublicKey,
    trust::{MAX_INDEX_FILES, valid_listed_path},
    valid_withdrawal_reason,
};
use xila_package_verification::DocumentVerifier;

use crate::trust::{Error, Result, verification_error};

const MAX_PATH_BYTES: usize = 512;
const DIGEST_BYTES: usize = 64;

/// The bytes between the comma after the schema and the next value.
const AFTER_SCHEMA: &[u8] = b"\"format_version\":3,\"version\":";
const _: () = assert!(INDEX_FORMAT_VERSION == 3);

/// The members of the document and of a record that this reader knows.
const DOCUMENT_MEMBERS: &[&str] = &["$schema", "format_version", "version", "expires", "files"];
const RECORD_MEMBERS: &[&str] = &["path", "sha256", "size", "withdrawn"];
/// Longer than each known name, so the start of a long name is not one of them.
const MAX_NAME_BYTES: usize = 15;

const INVALID: Error = Error::Metadata(manifest::Error::InvalidIndex);
const NONCANONICAL: Error = Error::Metadata(manifest::Error::NoncanonicalDocument);

/// The records that an [`IndexReader`] keeps.
#[derive(Clone, Copy, Debug)]
pub enum Wanted<'a> {
    Everything,
    /// The versions and the key rotations of these packages.
    Packages(&'a [String]),
    /// For each package whose name contains this text (in any ASCII case), the
    /// newest version that is not withdrawn. A prerelease is kept only when the
    /// package has no release. An empty text selects each package.
    Search(&'a str),
}

/// The package name path of a listed file, the text between the last `/` and
/// `.json`, and whether the file is a package version.
fn parts(path: &str) -> Option<(&str, &str, bool)> {
    let (directory, file) = path.strip_suffix(".json")?.rsplit_once('/')?;
    let (kind, labels) = directory.split_once('/')?;
    Some((labels, file, kind == "packages"))
}

/// Whether a version is a release, then its order. The greatest one is wanted.
fn rank(version: &str) -> Option<(bool, SemanticVersion<'_>)> {
    let version = SemanticVersion::parse(version)?;
    Some((version.prerelease.is_none(), version))
}

fn contains(labels: &str, query: &str) -> bool {
    // The name has a dot where the path has a slash.
    let name = labels.as_bytes().windows(query.len().max(1));
    query.is_empty()
        || name.into_iter().any(|part| {
            part.iter().zip(query.as_bytes()).all(|(a, b)| {
                let a = if *a == b'/' { b'.' } else { *a };
                a.eq_ignore_ascii_case(b)
            })
        })
}

/// The bytes that one kept record needs.
fn record_bytes(path: &str, withdrawn: Option<&str>) -> usize {
    size_of::<IndexFile>() + path.len() + DIGEST_BYTES + withdrawn.map_or(0, str::len)
}

/// A copy, or an error in place of a panic when the memory is not sufficient.
pub(crate) fn copy(text: &str) -> Result<String> {
    let mut copy = String::new();
    copy.try_reserve_exact(text.len())
        .map_err(|_| Error::OutOfMemory)?;
    copy.push_str(text);
    Ok(copy)
}

/// Read one byte of a canonical decimal `u64`. Returns `Ok(true)` when `byte`
/// ends the number.
pub(crate) fn feed_digit(number: &mut u64, digits: &mut bool, byte: u8) -> Result<bool> {
    if !byte.is_ascii_digit() {
        return if *digits { Ok(true) } else { Err(NONCANONICAL) };
    }
    if *digits && *number == 0 {
        return Err(NONCANONICAL);
    }
    *digits = true;
    *number = number
        .checked_mul(10)
        .and_then(|value| value.checked_add(u64::from(byte - b'0')))
        .ok_or(NONCANONICAL)?;
    Ok(false)
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Schema,
    Version,
    Expires,
    FirstFile,
    NextFile,
    Path,
    Digest,
    Size,
    Withdrawn,
    /// The name and the value of an added member, then what follows a member.
    Name,
    Added,
    AfterMember,
    End,
}

struct Parser<'a> {
    wanted: Wanted<'a>,
    /// The bytes that the next records can use.
    available: usize,
    state: State,
    /// The exact bytes that must come before the next state.
    expected: &'static [u8],
    /// The number that is read, and whether it has a digit.
    number: u64,
    digits: bool,
    version: u64,
    expires: u64,
    /// The path of the present record. It replaces the previous one byte by
    /// byte, which is sufficient to check the order.
    path: [u8; MAX_PATH_BYTES],
    path_length: usize,
    previous_length: usize,
    order: Ordering,
    digest: [u8; DIGEST_BYTES],
    reason: [u8; MAX_WITHDRAWAL_REASON_BYTES],
    /// The length of the digest or the reason. Zero without a reason.
    length: usize,
    size: u64,
    /// The start of the name of a member of the record or the document.
    name: [u8; MAX_NAME_BYTES],
    name_length: usize,
    in_record: bool,
    /// The open brackets of an ignored value, and the state of its string.
    depth: u32,
    in_string: bool,
    escaped: bool,
    count: usize,
    files: Vec<IndexFile>,
}

impl<'a> Parser<'a> {
    fn new(wanted: Wanted<'a>, limit: usize) -> Self {
        Self {
            wanted,
            available: limit,
            state: State::Schema,
            expected: b"{\"$schema\":",
            number: 0,
            digits: false,
            version: 0,
            expires: 0,
            path: [0; MAX_PATH_BYTES],
            path_length: 0,
            previous_length: 0,
            order: Ordering::Equal,
            digest: [0; DIGEST_BYTES],
            reason: [0; MAX_WITHDRAWAL_REASON_BYTES],
            length: 0,
            size: 0,
            name: [0; MAX_NAME_BYTES],
            name_length: 0,
            in_record: false,
            depth: 0,
            in_string: false,
            escaped: false,
            count: 0,
            files: Vec::new(),
        }
    }

    fn expect(&mut self, expected: &'static [u8], state: State) {
        self.expected = expected;
        self.state = state;
    }

    /// Read a byte of a canonical number. `true` when `byte` ends it.
    fn number(&mut self, byte: u8) -> Result<bool> {
        feed_digit(&mut self.number, &mut self.digits, byte)
    }

    fn take_number(&mut self) -> u64 {
        self.digits = false;
        mem::take(&mut self.number)
    }

    fn start_file(&mut self, expected: &'static [u8]) {
        self.previous_length = mem::take(&mut self.path_length);
        self.order = Ordering::Equal;
        self.in_record = true;
        self.expect(expected, State::Path);
    }

    /// Ignore a byte of a value. `true` when `byte` comes after the value.
    fn ignore(&mut self, byte: u8) -> Result<bool> {
        if self.in_string {
            if self.escaped {
                self.escaped = false;
            } else {
                self.escaped = byte == b'\\';
                self.in_string = byte != b'"';
            }
            return Ok(false);
        }
        match byte {
            b'"' => self.in_string = true,
            b'[' | b'{' => self.depth += 1,
            b',' | b'}' if self.depth == 0 => return Ok(true),
            b']' | b'}' => self.depth = self.depth.checked_sub(1).ok_or(NONCANONICAL)?,
            _ => {}
        }
        Ok(false)
    }

    /// Read the byte after a member that can be the last one.
    fn after_member(&mut self, byte: u8) -> Result<()> {
        match byte {
            b',' => {
                self.name_length = 0;
                self.expect(b"\"", State::Name);
                Ok(())
            }
            b'}' if self.in_record => {
                self.state = State::NextFile;
                self.keep()
            }
            b'}' => {
                self.state = State::End;
                Ok(())
            }
            _ => Err(NONCANONICAL),
        }
    }

    /// Select the state for the value of the member that has just been named.
    fn named(&mut self) -> Result<()> {
        let name = self.name.get(..self.name_length).unwrap_or(&[]);
        let known = [DOCUMENT_MEMBERS, RECORD_MEMBERS][usize::from(self.in_record)];
        if self.in_record && self.length == 0 && name == b"withdrawn" {
            self.expect(b":\"", State::Withdrawn);
        } else if known.iter().any(|known| known.as_bytes() == name) {
            return Err(NONCANONICAL);
        } else {
            self.expect(b":", State::Added);
        }
        Ok(())
    }

    fn byte(&mut self, byte: u8) -> Result<()> {
        if let Some((first, rest)) = self.expected.split_first() {
            if byte != *first {
                return Err(NONCANONICAL);
            }
            self.expected = rest;
            return Ok(());
        }
        match (self.state, byte) {
            (State::Schema, _) => {
                if self.ignore(byte)? {
                    self.after_number(byte, AFTER_SCHEMA, State::Version)?;
                }
            }
            (State::Version, _) => {
                if self.number(byte)? {
                    self.version = self.take_number();
                    self.after_number(byte, b"\"expires\":", State::Expires)?;
                }
            }
            (State::Expires, _) => {
                if self.number(byte)? {
                    self.expires = self.take_number();
                    if self.version == 0 || self.expires <= self.version {
                        return Err(INVALID);
                    }
                    self.after_number(byte, b"\"files\":[", State::FirstFile)?;
                }
            }
            (State::FirstFile, b'{') => self.start_file(b"\"path\":\""),
            (State::NextFile, b',') => self.start_file(b"{\"path\":\""),
            (State::FirstFile | State::NextFile, b']') => {
                self.in_record = false;
                self.state = State::AfterMember;
            }
            (State::Path, b'"') => {
                // A path that is equal to the start of the previous one, or to
                // the complete one, is not greater.
                let path = str::from_utf8(&self.path[..self.path_length]).map_err(|_| INVALID)?;
                if self.order != Ordering::Greater || !valid_listed_path(path) {
                    return Err(INVALID);
                }
                self.length = 0;
                self.expect(b",\"sha256\":\"", State::Digest);
            }
            (State::Path, _) => {
                let index = self.path_length;
                if self.order == Ordering::Equal {
                    self.order = if index < self.previous_length {
                        byte.cmp(&self.path[index])
                    } else {
                        Ordering::Greater
                    };
                }
                *self.path.get_mut(index).ok_or(INVALID)? = byte;
                self.path_length += 1;
            }
            (State::Digest, b'"') => {
                if self.length != DIGEST_BYTES {
                    return Err(INVALID);
                }
                self.expect(b",\"size\":", State::Size);
            }
            (State::Digest, _) => {
                if !matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
                    return Err(INVALID);
                }
                *self.digest.get_mut(self.length).ok_or(INVALID)? = byte;
                self.length += 1;
            }
            (State::Size, _) => {
                if self.number(byte)? {
                    self.size = self.take_number();
                    if !(1..=MAX_MANIFEST_BYTES as u64).contains(&self.size) {
                        return Err(INVALID);
                    }
                    self.length = 0;
                    return self.after_member(byte);
                }
            }
            (State::Withdrawn, b'"') => {
                str::from_utf8(&self.reason[..self.length])
                    .ok()
                    .filter(|reason| valid_withdrawal_reason(reason))
                    .filter(|_| self.path[..self.path_length].starts_with(b"packages/"))
                    .ok_or(INVALID)?;
                self.state = State::AfterMember;
            }
            (State::Withdrawn, _) => {
                *self.reason.get_mut(self.length).ok_or(INVALID)? = byte;
                self.length += 1;
            }
            (State::Name, b'"') => self.named()?,
            // An escape sequence could hide a known name.
            (State::Name, b'\\') => return Err(NONCANONICAL),
            (State::Name, _) => {
                if let Some(output) = self.name.get_mut(self.name_length) {
                    *output = byte;
                }
                self.name_length += 1;
            }
            (State::Added, _) => {
                if self.ignore(byte)? {
                    return self.after_member(byte);
                }
            }
            (State::AfterMember, _) => return self.after_member(byte),
            _ => return Err(NONCANONICAL),
        }
        Ok(())
    }

    fn after_number(&mut self, byte: u8, expected: &'static [u8], state: State) -> Result<()> {
        if byte != b',' {
            return Err(NONCANONICAL);
        }
        self.expect(expected, state);
        Ok(())
    }

    /// Keep the present record if the caller wants it.
    fn keep(&mut self) -> Result<()> {
        self.count += 1;
        if self.count > MAX_INDEX_FILES {
            return Err(INVALID);
        }
        let path = str::from_utf8(&self.path[..self.path_length]).map_err(|_| INVALID)?;
        // `length` is the length of a reason, which is not empty.
        let withdrawn = match self.length {
            0 => None,
            length => Some(str::from_utf8(&self.reason[..length]).map_err(|_| INVALID)?),
        };
        let mut replaced = None;
        match self.wanted {
            Wanted::Everything => {}
            Wanted::Packages(names) => {
                let wanted = parts(path).is_some_and(|(labels, _, _)| {
                    names
                        .iter()
                        .any(|name| labels.split('/').eq(name.split('.')))
                });
                if !wanted {
                    return Ok(());
                }
            }
            Wanted::Search(query) => {
                let Some((labels, version, true)) = parts(path) else {
                    return Ok(());
                };
                let (Some(rank_here), None) = (rank(version), withdrawn) else {
                    return Ok(());
                };
                if !contains(labels, query) {
                    return Ok(());
                }
                // The files of one directory follow each other. Only those of a
                // package with a longer name can come between them.
                let directory = &path[..path.len() - version.len() - ".json".len()];
                for (index, file) in self.files.iter().enumerate().rev() {
                    if !file.path.starts_with(directory) {
                        break;
                    }
                    if let Some((kept, version, _)) = parts(&file.path)
                        && kept == labels
                    {
                        if rank(version) >= Some(rank_here) {
                            return Ok(());
                        }
                        replaced = Some(index);
                        break;
                    }
                }
            }
        }
        let freed = replaced.map_or(0, |index: usize| {
            let file = &self.files[index];
            record_bytes(&file.path, file.withdrawn.as_deref())
        });
        self.available = (self.available + freed)
            .checked_sub(record_bytes(path, withdrawn))
            .ok_or(Error::OutOfMemory)?;
        let file = IndexFile {
            path: copy(path)?,
            sha256: copy(str::from_utf8(&self.digest).map_err(|_| INVALID)?)?,
            size: self.size,
            withdrawn: withdrawn.map(copy).transpose()?,
        };
        if let Some(index) = replaced {
            self.files.remove(index);
        }
        self.files.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        self.files.push(file);
        Ok(())
    }

    fn finish(self) -> Result<Index> {
        if self.state != State::End || !self.expected.is_empty() {
            return Err(NONCANONICAL);
        }
        Ok(Index {
            schema: None,
            format_version: INDEX_FORMAT_VERSION,
            version: self.version,
            expires: self.expires,
            files: self.files,
        })
    }
}

/// Authenticates `index.json` while it arrives, created by
/// [`TrustedRoot::read_index`](crate::trust::TrustedRoot::read_index).
pub struct IndexReader<'a> {
    /// One for each repository key with the suite of the signature: the signed
    /// message contains the key.
    verifiers: Vec<DocumentVerifier<'a>>,
    /// The bytes that must still come. `None` after a byte too many.
    remaining: Option<usize>,
    parser: Parser<'a>,
    /// The first problem of the content. [`finish`](Self::finish) reports it only
    /// when the signature is correct.
    problem: Option<Error>,
}

impl<'a> IndexReader<'a> {
    pub(crate) fn new(
        keys: impl Iterator<Item = Result<SuitePublicKey>>,
        length: usize,
        signature: &'a [u8],
        wanted: Wanted<'a>,
        limit: usize,
    ) -> Result<Self> {
        if length > MAX_INDEX_BYTES {
            return Err(manifest::Error::TooLarge.into());
        }
        let suite = Suite::from_signature(signature).map_err(verification_error)?;
        let mut verifiers = Vec::new();
        for key in keys {
            let key = key?;
            if key.suite() != suite {
                continue;
            }
            // `TrustedRoot::from_root` refuses a key of a suite that this build
            // cannot check. A key that cannot start here is skipped. Without
            // another key, the index is refused.
            if let Ok(verifier) = key.verify_document_stream(INDEX_DOMAIN, length, signature) {
                verifiers
                    .try_reserve_exact(1)
                    .map_err(|_| Error::OutOfMemory)?;
                verifiers.push(verifier);
            }
        }
        if verifiers.is_empty() {
            return Err(Error::InvalidSignature);
        }
        Ok(Self {
            verifiers,
            remaining: Some(length),
            parser: Parser::new(wanted, limit),
            problem: None,
        })
    }

    /// Add the next bytes of the file, in a chunk of any size. A problem is
    /// reported by [`finish`](Self::finish).
    pub fn update(&mut self, chunk: &[u8]) {
        self.remaining = self
            .remaining
            .and_then(|remaining| remaining.checked_sub(chunk.len()));
        if self.remaining.is_none() {
            return;
        }
        for verifier in &mut self.verifiers {
            verifier.update(chunk);
        }
        if self.problem.is_none()
            && let Err(problem) = chunk.iter().try_for_each(|&byte| self.parser.byte(byte))
        {
            self.problem = Some(problem);
            self.parser.files = Vec::new();
        }
    }

    /// Check the signature, then the document. `minimum_version` is the highest
    /// index version already accepted (an equal version is the same
    /// publication). `now` is the current Unix time, or `None` without a
    /// trustworthy clock.
    ///
    /// The result has only the wanted records, and no `schema`.
    pub fn finish(self, minimum_version: u64, now: Option<u64>) -> Result<Index> {
        if self.remaining != Some(0)
            || !self
                .verifiers
                .into_iter()
                .any(|verifier| verifier.verify().is_ok())
        {
            return Err(Error::InvalidSignature);
        }
        if let Some(problem) = self.problem {
            return Err(problem);
        }
        let index = self.parser.finish()?;
        if index.version < minimum_version {
            return Err(Error::Rollback);
        }
        if now.is_some_and(|now| now >= index.expires) {
            return Err(Error::Expired);
        }
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};
    use xila_package_manifest::{INDEX_SCHEMA_URL, decode_index, encode_index, require_canonical};

    fn parse(bytes: &[u8]) -> Result<Index> {
        let mut parser = Parser::new(Wanted::Everything, usize::MAX);
        bytes.iter().try_for_each(|&byte| parser.byte(byte))?;
        parser.finish()
    }

    /// Whether the parser accepts the document. It must accept each canonical
    /// document that the JSON decoder accepts, and both must read the same values
    /// in each document that both accept.
    fn compare(bytes: &[u8]) -> bool {
        let text = String::from_utf8_lossy(bytes);
        let parsed = parse(bytes);
        if let Ok(mut index) = decode_index(bytes) {
            let canonical = require_canonical(&index, bytes).is_ok();
            index.schema = None;
            if canonical || parsed.is_ok() {
                assert_eq!(parsed, Ok(index), "{text}");
            }
        }
        parsed.is_ok()
    }

    fn file(path: &str, size: u64, withdrawn: Option<&str>) -> IndexFile {
        IndexFile {
            path: path.into(),
            sha256: "0123456789abcdef".repeat(4),
            size,
            withdrawn: withdrawn.map(Into::into),
        }
    }

    fn document(schema: Option<&str>, files: Vec<IndexFile>) -> Vec<u8> {
        encode_index(&Index {
            schema: schema.map(Into::into),
            format_version: INDEX_FORMAT_VERSION,
            version: 100,
            expires: 209,
            files,
        })
        .unwrap()
        .into_bytes()
    }

    fn sample() -> Vec<IndexFile> {
        vec![
            file("packages/a/b/1.0.0.json", 1, None),
            file("packages/a/b/1.0.0.jsonx.json", 65, Some("bad ~ version")),
            file("packages/a/b/1.10.0.json", MAX_MANIFEST_BYTES as u64, None),
            file("rotations/a/b/2.json", 10, None),
        ]
    }

    #[test]
    fn accepts_the_same_documents_as_the_decoder() {
        for schema in [None, Some(INDEX_SCHEMA_URL)] {
            for count in 0..=sample().len() {
                let mut files = sample();
                files.truncate(count);
                assert!(compare(&document(schema, files)));
            }
        }
        for (from, to) in [
            ("100", "0"),
            ("100", "0100"),
            ("100", "-1"),
            ("100", "1e1"),
            ("100", "209"),
            ("100", "18446744073709551616"),
            ("209", "18446744073709551615"),
            ("209", "18446744073709551616"),
            (":3,", ":2,"),
            (":3,", ":30,"),
            (":1}", ":0}"),
            (":1}", ":1,\"withdrawn\":null}"),
            (":1}", ":18446744073709551617}"),
            ("bad ~ version", ""),
            ("bad ~ version", " bad"),
            ("bad ~ version", "bad\\u0021"),
            ("bad ~ version", "b\u{e9}"),
            (
                "rotations/a/b/2.json\"",
                "rotations/a/b/2.json\",\"path\":\"\"",
            ),
            ("packages/a/b/1.0.0.json", "packages/a//1.0.0.json"),
            ("packages/a/b/1.0.0.json", "packages/../1.0.0.json"),
            ("packages/a/b/1.0.0.json", "roots/1.json"),
            ("packages/a/b/1.10.0.json", "packages/a/b/1.0.0.json"),
            ("packages/a/b/1.10.0.json", "packages/a/b/1.0.0.jsonx.json"),
            ("rotations/a/b/2.json", "packages/a/b/1.1.json"),
        ] {
            let text = String::from_utf8(document(None, sample())).unwrap();
            assert!(text.contains(from), "{from}");
            compare(text.replacen(from, to, 1).as_bytes());
        }
        // A withdrawn rotation.
        let text = String::from_utf8(document(None, sample())).unwrap();
        assert!(!compare(
            text.replace(":10}", ":10,\"withdrawn\":\"x\"}").as_bytes()
        ));
        // The limits of a size, a reason, a path and the number of files.
        let base = document(None, vec![file("packages/a/b/1.0.0.json", 7, None)]);
        let base = String::from_utf8(base).unwrap();
        for size in [MAX_MANIFEST_BYTES, MAX_MANIFEST_BYTES + 1] {
            let accepted = compare(base.replace(":7}", &format!(":{size}}}")).as_bytes());
            assert_eq!(accepted, size == MAX_MANIFEST_BYTES);
        }
        for length in [MAX_WITHDRAWAL_REASON_BYTES, MAX_WITHDRAWAL_REASON_BYTES + 1] {
            let reason = format!(":7,\"withdrawn\":\"{}\"}}", "r".repeat(length));
            let accepted = compare(base.replace(":7}", &reason).as_bytes());
            assert_eq!(accepted, length == MAX_WITHDRAWAL_REASON_BYTES);
        }
        for length in [MAX_PATH_BYTES, MAX_PATH_BYTES + 1] {
            let label = "l".repeat(length - "packages//1.0.0.json".len());
            let path = base.replace("packages/a/b/", &format!("packages/{label}/"));
            assert_eq!(compare(path.as_bytes()), length == MAX_PATH_BYTES);
        }
        for digest in ["0123456789ABCDEF", "0123456789abcde", "0123456789abcdef0"] {
            let digest = digest.repeat(4);
            let digest = base.replace(&"0123456789abcdef".repeat(4), &digest);
            assert!(!compare(digest.as_bytes()));
        }
    }

    #[test]
    fn ignores_added_members_and_the_schema() {
        let text = String::from_utf8(document(Some(INDEX_SCHEMA_URL), sample())).unwrap();
        let accepts = |from: &str, to: &str| {
            assert!(text.contains(from), "{from}");
            let changed = text.replacen(from, to, 1);
            compare(changed.as_bytes()).then(|| parse(changed.as_bytes()).unwrap().files)
        };
        let withdrawn = "\"withdrawn\":\"bad ~ version\"}";
        for (from, to) in [
            (INDEX_SCHEMA_URL, "https://example.com/\\\"},{"),
            ("]}", "],\"x\":[{\"files\":\"]}\"},\"\\\\\"],\"\":-1e3}"),
            (":1}", ":1,\"x\":null}"),
            (":1}", ":1,\"a_long_member_name\":{\"path\":[]}}"),
            // A withdrawal counts before and after an added member.
            (withdrawn, "\"withdrawn\":\"bad ~ version\",\"x\":\"y\"}"),
            (withdrawn, "\"x\":\"y\",\"withdrawn\":\"bad ~ version\"}"),
        ] {
            assert_eq!(accepts(from, to), Some(sample()), "{to}");
        }
        for (from, to) in [
            // A known member that is there again, or a hidden name.
            ("]}", "],\"version\":101}"),
            (":1}", ":1,\"size\":2}"),
            (":1}", ":1,\"x\":0,\"path\":\"packages/a/b/9.0.0.json\"}"),
            (":1}", ":1,\"\\u0077ithdrawn\":\"x\"}"),
            (withdrawn, "\"withdrawn\":\"a\",\"withdrawn\":\"b\"}"),
            // Members before the known ones, open values and a cut document.
            ("{\"path\"", "{\"x\":0,\"path\""),
            (",\"expires\"", ",\"x\":0,\"expires\""),
            ("]}", "],\"x\":[}"),
            ("]}", "],\"x\":]}"),
            ("]}", "],}"),
        ] {
            assert_eq!(accepts(from, to), None, "{to}");
        }
    }

    #[test]
    fn limits_the_number_of_files() {
        // The byte limit is reached long before this count, so only the parser
        // is asked.
        for count in [MAX_INDEX_FILES, MAX_INDEX_FILES + 1] {
            let mut parser = Parser::new(Wanted::Packages(&[]), 0);
            let mut read = |bytes: &[u8]| bytes.iter().try_for_each(|&byte| parser.byte(byte));
            read(b"{\"$schema\":null,\"format_version\":3,\"version\":1,\"expires\":2,\"files\":[")
                .unwrap();
            let digest = "0".repeat(DIGEST_BYTES);
            let result = (0..count).try_for_each(|number| {
                let comma = if number == 0 { "" } else { "," };
                read(
                    format!(
                        "{comma}{{\"path\":\"packages/a/{number:05}.json\",\"sha256\":\"{digest}\",\"size\":1}}"
                    )
                    .as_bytes(),
                )
            });
            assert_eq!(result.is_ok(), count == MAX_INDEX_FILES);
        }
    }

    #[test]
    fn agrees_with_the_decoder_after_each_small_change() {
        let bytes = document(None, sample());
        let mut accepted = 0;
        for position in 0..bytes.len() {
            accepted += usize::from(compare(&bytes[..position]));
            let mut deleted = bytes.clone();
            deleted.remove(position);
            accepted += usize::from(compare(&deleted));
            let mut doubled = bytes.clone();
            doubled.insert(position, bytes[position]);
            accepted += usize::from(compare(&doubled));
            for replacement in *b"\"\\{}[],:/.019azA- \n\x00\x80\xff" {
                let mut replaced = bytes.clone();
                replaced[position] = replacement;
                accepted += usize::from(compare(&replaced));
            }
        }
        // Some changes give another valid index, for example a digit.
        assert!(accepted > 100, "{accepted}");
    }
}
