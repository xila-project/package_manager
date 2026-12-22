#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
extern crate alloc;

mod stream;
pub use stream::{FileChunk, StreamError, StreamingVerifier, extract_streaming, inspect_streaming};

use tar_no_std::{BLOCKSIZE, PosixHeader, TarArchiveRef, TypeFlag};
use xila_package_bundle::{verify_bytes, verify_signature};
use xila_package_manifest::{MANIFEST_PATH, Manifest, SIGNATURE_PATH};
use xila_package_verification::{Suite, SuitePublicKey};

/// Reasons a TAR archive, manifest or supplied signature was rejected.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidArchive,
    UnexpectedEntry,
    InvalidManifest,
    UnsupportedManifestVersion,
    MissingSignature,
    InvalidSignature,
    UnsupportedSuite,
    InvalidDigest,
}

impl Error {
    fn from_manifest(error: xila_package_manifest::Error) -> Self {
        match error {
            xila_package_manifest::Error::UnsupportedVersion => Self::UnsupportedManifestVersion,
            _ => Self::InvalidManifest,
        }
    }
}

fn signature_encoding_error(error: xila_package_verification::Error) -> Error {
    match error {
        xila_package_verification::Error::UnsupportedSuite => Error::UnsupportedSuite,
        _ => Error::InvalidSignature,
    }
}

fn bundle_signature_error(error: xila_package_bundle::Error) -> Error {
    match error {
        xila_package_bundle::Error::UnsupportedSuite => Error::UnsupportedSuite,
        _ => Error::InvalidSignature,
    }
}

// Xila packages allow only ordinary files. In particular, contiguous files
// and headers that can override a following file's path are outside the format.
fn require_ordinary_file(header: &PosixHeader) -> Result<(), Error> {
    match header.typeflag.try_to_type_flag() {
        Ok(TypeFlag::REGTYPE | TypeFlag::AREGTYPE) => Ok(()),
        Ok(_) => Err(Error::UnexpectedEntry),
        Err(_) => Err(Error::InvalidArchive),
    }
}

fn inspect_internal(bytes: &[u8], trusted: Option<&SuitePublicKey>) -> Result<Manifest, Error> {
    let tar = TarArchiveRef::new(bytes).map_err(|_| Error::InvalidArchive)?;
    let mut end_of_entries = 0;
    for (index, header) in tar.headers() {
        require_ordinary_file(header)?;
        // Upstream skips old-style directory names even on regular headers.
        if header.filename().as_bytes().ends_with(b"/") {
            return Err(Error::UnexpectedEntry);
        }
        let payload_blocks = header
            .payload_block_count()
            .map_err(|_| Error::InvalidArchive)?;
        end_of_entries = (index + 1 + payload_blocks) * BLOCKSIZE;
    }
    if end_of_entries == 0 {
        return Err(Error::InvalidArchive);
    }
    // The TAR parser stops at the terminator. Permit only zero padding after it.
    if bytes[end_of_entries..].iter().any(|&byte| byte != 0) {
        return Err(Error::UnexpectedEntry);
    }
    let mut entries = tar.entries();
    let first = entries.next().ok_or(Error::InvalidManifest)?;
    if first
        .filename()
        .as_str()
        .map_err(|_| Error::InvalidArchive)?
        != MANIFEST_PATH
    {
        return Err(Error::InvalidManifest);
    }
    let raw_manifest = first.data();

    let mut entry = entries.next();
    let mut signature = None;
    if let Some(candidate) = entry.as_ref()
        && candidate
            .filename()
            .as_str()
            .map_err(|_| Error::InvalidArchive)?
            == SIGNATURE_PATH
    {
        let bytes = candidate.data();
        Suite::from_signature(bytes).map_err(signature_encoding_error)?;
        signature = Some(bytes);
        entry = entries.next();
    }

    if let Some(key) = trusted {
        let signature = signature.ok_or(Error::MissingSignature)?;
        verify_signature(raw_manifest, signature, key).map_err(bundle_signature_error)?;
    }
    // With a key, decode only the bytes that it signed.
    let manifest = xila_package_manifest::decode(raw_manifest).map_err(Error::from_manifest)?;
    // The streaming reader requires canonical JSON with and without a key.
    // The host must refuse the same unsigned packages as the device.
    xila_package_manifest::require_canonical(&manifest, raw_manifest)
        .map_err(Error::from_manifest)?;

    for declared in &manifest.files {
        let present = entry.ok_or(Error::UnexpectedEntry)?;
        let filename = present.filename();
        let path = filename.as_str().map_err(|_| Error::InvalidArchive)?;
        if path != declared.path || present.size() as u64 != declared.size {
            return Err(Error::UnexpectedEntry);
        }
        verify_bytes(declared, present.data()).map_err(|_| Error::InvalidDigest)?;
        entry = entries.next();
    }
    if entry.is_some() {
        return Err(Error::UnexpectedEntry);
    }
    Ok(manifest)
}

/// Inspect and verify every listed file's content without authenticating its
/// publisher. MUST NOT be used as an install-time trust check.
pub fn inspect_unsigned(bytes: &[u8]) -> Result<Manifest, Error> {
    inspect_internal(bytes, None)
}

/// Authenticate the exact manifest bytes with an externally trusted
/// public key, then verify all archive payloads against the signed inventory.
pub fn verify_signed(bytes: &[u8], key: &SuitePublicKey) -> Result<Manifest, Error> {
    inspect_internal(bytes, Some(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_archive() {
        assert_eq!(inspect_unsigned(&[]), Err(Error::InvalidArchive));
    }
    #[test]
    fn rejects_missing_trustworthy_header() {
        assert_eq!(inspect_unsigned(&[0; 1024]), Err(Error::InvalidArchive));
    }
}
