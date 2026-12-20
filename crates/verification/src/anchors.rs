//! Signed TLS trust anchor files, as Xila Core reads them from
//! `/system/trust/anchors`.
//!
//! A file holds a detached 64-byte Ed25519 signature, the bytes
//! [`DOMAIN`], and one to [`MAXIMUM_RECORDS`] records. The signature covers
//! the domain and the records, not the file name. The file name is the 64
//! lowercase hexadecimal digits of the SHA-256 of the subject of every record
//! in the file. A record holds three fields in WebPKI representation, each with
//! a 16-bit big-endian length prefix: subject, subject public key info and name
//! constraints. An empty name constraints field means that there are none.
//!
//! The format has no algorithm identifier. The domain `XILA-TLS-ANCHORS-V1`
//! fixes Ed25519, so another algorithm needs a new domain.
//!
//! Parsing and verification borrow the file and allocate nothing.

use crate::{PublicKey, Sha256Verifier};
use core::fmt;

/// Domain separation bytes that follow the signature, including the zero byte.
pub const DOMAIN: &[u8] = b"XILA-TLS-ANCHORS-V1\0";
/// Size of the detached Ed25519 signature at the start of a file.
pub const SIGNATURE_BYTES: usize = 64;
/// Largest file that a device reads.
pub const MAXIMUM_FILE_BYTES: usize = 4096;
/// Largest number of records in one file.
pub const MAXIMUM_RECORDS: usize = 8;
/// Length of a file name: two hexadecimal digits for each hash byte.
pub const FILE_NAME_BYTES: usize = 64;
/// Smallest size of one encoded record: three length prefixes.
const LENGTH_PREFIX_BYTES: usize = 2;

pub type Result<T> = core::result::Result<T, Error>;

/// Reasons that a trust anchor file is rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The file is longer than [`MAXIMUM_FILE_BYTES`] or a field is too long.
    TooLarge,
    /// The file name is not 64 lowercase hexadecimal digits.
    InvalidName,
    /// A required part is missing, a field is empty, a length is wrong, there
    /// is no record, or the subject hash differs from the file name.
    Malformed,
    /// The file holds more than [`MAXIMUM_RECORDS`] records.
    TooManyRecords,
    /// The signature check failed.
    Signature(crate::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("trust anchor file or field too large"),
            Self::InvalidName => f.write_str("trust anchor file name is not 64 hexadecimal digits"),
            Self::Malformed => f.write_str("malformed trust anchor file"),
            Self::TooManyRecords => f.write_str("too many records in a trust anchor file"),
            Self::Signature(error) => write!(f, "trust anchor signature: {error}"),
        }
    }
}

impl core::error::Error for Error {}

/// SHA-256 of a subject. It names the file that holds the anchors of that subject.
pub fn subject_hash(subject: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Verifier::new();
    hasher.update(subject).expect("a subject is short");
    hasher.finalize().expect("hashing does not fail")
}

/// Lowercase hexadecimal file name of a subject hash.
pub fn file_name(hash: &[u8; 32]) -> [u8; FILE_NAME_BYTES] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut name = [0; FILE_NAME_BYTES];
    for (pair, byte) in name.as_chunks_mut::<2>().0.iter_mut().zip(hash) {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 15)];
    }
    name
}

/// Subject hash named by a file name. Uppercase digits are refused.
pub fn hash_from_file_name(name: &[u8]) -> Result<[u8; 32]> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    if name.len() != FILE_NAME_BYTES {
        return Err(Error::InvalidName);
    }
    let mut hash = [0; 32];
    for (byte, pair) in hash.iter_mut().zip(name.as_chunks::<2>().0) {
        let high = digit(pair[0]).ok_or(Error::InvalidName)?;
        let low = digit(pair[1]).ok_or(Error::InvalidName)?;
        *byte = high << 4 | low;
    }
    Ok(hash)
}

/// One trust anchor in WebPKI representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    pub subject: &'a [u8],
    pub subject_public_key_info: &'a [u8],
    /// Empty when the anchor has no name constraints.
    pub name_constraints: &'a [u8],
}

impl Record<'_> {
    fn fields(&self) -> [&[u8]; 3] {
        [
            self.subject,
            self.subject_public_key_info,
            self.name_constraints,
        ]
    }

    /// Size of the encoded record.
    pub fn encoded_length(&self) -> usize {
        self.fields()
            .iter()
            .map(|field| LENGTH_PREFIX_BYTES + field.len())
            .sum()
    }

    /// Write the record at the start of `output` and return its size.
    ///
    /// Fails with [`Error::TooLarge`] when a field exceeds 65,535 bytes or the
    /// output is too short, and with [`Error::Malformed`] when the subject or
    /// the subject public key info is empty.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize> {
        if self.subject.is_empty() || self.subject_public_key_info.is_empty() {
            return Err(Error::Malformed);
        }
        if self
            .fields()
            .iter()
            .any(|field| field.len() > usize::from(u16::MAX))
            || output.len() < self.encoded_length()
        {
            return Err(Error::TooLarge);
        }
        let mut offset = 0;
        for field in self.fields() {
            let length = (field.len() as u16).to_be_bytes();
            output[offset..offset + LENGTH_PREFIX_BYTES].copy_from_slice(&length);
            offset += LENGTH_PREFIX_BYTES;
            output[offset..offset + field.len()].copy_from_slice(field);
            offset += field.len();
        }
        Ok(offset)
    }
}

fn read_field<'a>(fields: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = fields.split_first_chunk::<LENGTH_PREFIX_BYTES>()?;
    let (value, rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    *fields = rest;
    Some(value)
}

fn read_record<'a>(fields: &mut &'a [u8]) -> Option<Record<'a>> {
    Some(Record {
        subject: read_field(fields)?,
        subject_public_key_info: read_field(fields)?,
        name_constraints: read_field(fields)?,
    })
}

/// The records of a checked file.
#[derive(Clone, Copy, Debug)]
pub struct Records<'a>(&'a [u8]);

impl<'a> Iterator for Records<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Record<'a>> {
        if self.0.is_empty() {
            return None;
        }
        read_record(&mut self.0)
    }
}

/// A file whose structure is checked and whose signature is not.
///
/// Do not trust the records before [`File::verify`] succeeds.
#[derive(Clone, Copy, Debug)]
pub struct File<'a> {
    signature: &'a [u8; SIGNATURE_BYTES],
    records: &'a [u8],
}

impl<'a> File<'a> {
    /// Check the size, the domain and every record against the subject `hash`
    /// that the file name gives.
    pub fn parse(hash: &[u8; 32], bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAXIMUM_FILE_BYTES {
            return Err(Error::TooLarge);
        }
        let (signature, message) = bytes
            .split_first_chunk::<SIGNATURE_BYTES>()
            .ok_or(Error::Malformed)?;
        let records = message.strip_prefix(DOMAIN).ok_or(Error::Malformed)?;
        let mut rest = records;
        let mut count = 0;
        while !rest.is_empty() {
            if count == MAXIMUM_RECORDS {
                return Err(Error::TooManyRecords);
            }
            let record = read_record(&mut rest).ok_or(Error::Malformed)?;
            if record.subject.is_empty()
                || record.subject_public_key_info.is_empty()
                || subject_hash(record.subject) != *hash
            {
                return Err(Error::Malformed);
            }
            count += 1;
        }
        if count == 0 {
            return Err(Error::Malformed);
        }
        Ok(Self { signature, records })
    }

    pub fn signature(&self) -> &'a [u8; SIGNATURE_BYTES] {
        self.signature
    }

    /// The signed message in parts: [`DOMAIN`], then the encoded records.
    pub fn message(&self) -> [&'a [u8]; 2] {
        [DOMAIN, self.records]
    }

    /// The records, not yet authenticated.
    pub fn records(&self) -> Records<'a> {
        Records(self.records)
    }

    /// Check the signature of the publisher and return the records.
    pub fn verify(&self, key: &PublicKey) -> Result<Records<'a>> {
        key.verify_parts(&self.message(), self.signature)
            .map_err(Error::Signature)?;
        Ok(self.records())
    }
}
