//! Reading of the canonical registry index.
//!
//! The parser accepts the same documents as `decode_index` with
//! `require_canonical`: only the canonical bytes are possible, so it compares
//! them and needs no JSON parser.

use alloc::{string::String, vec::Vec};
use core::{cmp::Ordering, mem};

use xila_package_manifest::{
    self as manifest, INDEX_FORMAT_VERSION, INDEX_SCHEMA_URL, Index, IndexFile, MAX_MANIFEST_BYTES,
    MAX_WITHDRAWAL_REASON_BYTES,
    trust::{MAX_INDEX_FILES, valid_listed_path},
    valid_withdrawal_reason,
};

use crate::trust::{Error, Result};

const MAX_PATH_BYTES: usize = 512;
const DIGEST_BYTES: usize = 64;

/// The bytes between two values. The schema URL or `null` comes before the first.
const AFTER_SCHEMA: &[u8] = b"\",\"format_version\":3,\"version\":";
const _: () = assert!(INDEX_FORMAT_VERSION == 3);

const INVALID: Error = Error::Metadata(manifest::Error::InvalidIndex);
const NONCANONICAL: Error = Error::Metadata(manifest::Error::NoncanonicalDocument);

/// A copy, or an error in place of a panic when the memory is not sufficient.
fn copy(text: &str) -> Result<String> {
    let mut copy = String::new();
    copy.try_reserve_exact(text.len())
        .map_err(|_| Error::OutOfMemory)?;
    copy.push_str(text);
    Ok(copy)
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
    End,
}

struct Parser {
    state: State,
    /// The exact bytes that must come before the next state, in two pieces.
    expected: &'static [u8],
    then: &'static [u8],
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
    /// The length of the digest or the reason.
    length: usize,
    size: u64,
    count: usize,
    files: Vec<IndexFile>,
}

impl Parser {
    fn new() -> Self {
        Self {
            state: State::Schema,
            expected: b"{\"$schema\":",
            then: b"",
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
        if !byte.is_ascii_digit() {
            return if self.digits {
                Ok(true)
            } else {
                Err(NONCANONICAL)
            };
        }
        if self.digits && self.number == 0 {
            return Err(NONCANONICAL);
        }
        self.digits = true;
        self.number = self
            .number
            .checked_mul(10)
            .and_then(|number| number.checked_add(u64::from(byte - b'0')))
            .ok_or(NONCANONICAL)?;
        Ok(false)
    }

    fn take_number(&mut self) -> u64 {
        self.digits = false;
        mem::take(&mut self.number)
    }

    fn start_file(&mut self, expected: &'static [u8]) {
        self.previous_length = mem::take(&mut self.path_length);
        self.order = Ordering::Equal;
        self.expect(expected, State::Path);
    }

    fn byte(&mut self, byte: u8) -> Result<()> {
        if let Some((first, rest)) = self.expected.split_first() {
            if byte != *first {
                return Err(NONCANONICAL);
            }
            self.expected = if rest.is_empty() {
                mem::take(&mut self.then)
            } else {
                rest
            };
            return Ok(());
        }
        match (self.state, byte) {
            (State::Schema, b'"') => {
                self.expect(INDEX_SCHEMA_URL.as_bytes(), State::Version);
                self.then = AFTER_SCHEMA;
            }
            (State::Schema, b'n') => {
                self.expect(b"ull", State::Version);
                self.then = &AFTER_SCHEMA[1..];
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
            (State::FirstFile | State::NextFile, b']') => self.expect(b"}", State::End),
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
                    if byte == b'}' {
                        self.state = State::NextFile;
                        return self.keep(None);
                    }
                    self.length = 0;
                    self.after_number(byte, b"\"withdrawn\":\"", State::Withdrawn)?;
                }
            }
            (State::Withdrawn, b'"') => {
                let bytes = self.reason;
                let reason = str::from_utf8(&bytes[..self.length])
                    .ok()
                    .filter(|reason| valid_withdrawal_reason(reason))
                    .filter(|_| self.path[..self.path_length].starts_with(b"packages/"))
                    .ok_or(INVALID)?;
                self.expect(b"}", State::NextFile);
                return self.keep(Some(reason));
            }
            (State::Withdrawn, _) => {
                *self.reason.get_mut(self.length).ok_or(INVALID)? = byte;
                self.length += 1;
            }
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

    /// Keep the present record.
    fn keep(&mut self, withdrawn: Option<&str>) -> Result<()> {
        self.count += 1;
        if self.count > MAX_INDEX_FILES {
            return Err(INVALID);
        }
        let path = str::from_utf8(&self.path[..self.path_length]).map_err(|_| INVALID)?;
        let file = IndexFile {
            path: copy(path)?,
            sha256: copy(str::from_utf8(&self.digest).map_err(|_| INVALID)?)?,
            size: self.size,
            withdrawn: withdrawn.map(copy).transpose()?,
        };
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

/// Decode the canonical bytes of an index, without its `schema`.
pub(crate) fn parse(bytes: &[u8]) -> Result<Index> {
    let mut parser = Parser::new();
    bytes.iter().try_for_each(|&byte| parser.byte(byte))?;
    parser.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};
    use xila_package_manifest::{decode_index, encode_index, require_canonical};

    /// The parser and the JSON decoder must agree on each document.
    fn compare(bytes: &[u8]) -> bool {
        let expected = decode_index(bytes)
            .and_then(|index| require_canonical(&index, bytes).map(|()| index))
            .map(|index| Index {
                schema: None,
                ..index
            })
            .ok();
        let accepted = expected.is_some();
        assert_eq!(
            parse(bytes).ok(),
            expected,
            "{}",
            String::from_utf8_lossy(bytes)
        );
        accepted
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
    fn limits_the_number_of_files() {
        // The byte limit is reached long before this count, so only the parser
        // is asked.
        for count in [MAX_INDEX_FILES, MAX_INDEX_FILES + 1] {
            let mut parser = Parser::new();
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
