use crate::{Error, Result};

/// Signature suites and their on-disk identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Suite {
    Ed25519 = 1,
    MlDsa44 = 2,
    SlhDsaSha2_128s = 3,
    Ed25519MlDsa44 = 4,
    Ed25519SlhDsaSha2_128s = 5,
}

pub const MAX_PUBLIC_KEY_BYTES: usize = 65;
pub const MAX_SIGNATURE_BYTES: usize = 7921;
const SLH_DSA_SIGNATURE_BYTES: usize = 7856;

impl Suite {
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Ed25519),
            2 => Ok(Self::MlDsa44),
            3 => Ok(Self::SlhDsaSha2_128s),
            4 => Ok(Self::Ed25519MlDsa44),
            5 => Ok(Self::Ed25519SlhDsaSha2_128s),
            _ => Err(Error::UnsupportedSuite),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::MlDsa44 => "ml-dsa-44",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            Self::Ed25519MlDsa44 => "ed25519+ml-dsa-44",
            Self::Ed25519SlhDsaSha2_128s => "ed25519+slh-dsa-sha2-128s",
        }
    }

    pub fn from_name(name: &str) -> Result<Self> {
        (1..=5)
            .filter_map(|byte| Self::from_byte(byte).ok())
            .find(|suite| suite.name() == name)
            .ok_or(Error::UnsupportedSuite)
    }

    /// Size of a tagged public key, including the suite byte.
    pub fn public_key_bytes(self) -> Result<usize> {
        match self {
            Self::Ed25519 | Self::SlhDsaSha2_128s => Ok(33),
            Self::Ed25519SlhDsaSha2_128s => Ok(65),
            Self::MlDsa44 | Self::Ed25519MlDsa44 => Err(Error::UnsupportedSuite),
        }
    }

    /// Size of a tagged detached signature, including the suite byte.
    pub fn signature_bytes(self) -> Result<usize> {
        match self {
            Self::Ed25519 => Ok(65),
            Self::SlhDsaSha2_128s => Ok(1 + SLH_DSA_SIGNATURE_BYTES),
            Self::Ed25519SlhDsaSha2_128s => Ok(MAX_SIGNATURE_BYTES),
            Self::MlDsa44 | Self::Ed25519MlDsa44 => Err(Error::UnsupportedSuite),
        }
    }

    pub fn from_signature(bytes: &[u8]) -> Result<Self> {
        let suite = Self::from_byte(*bytes.first().ok_or(Error::InvalidEncodingLength)?)?;
        if bytes.len() != suite.signature_bytes()? {
            return Err(Error::InvalidEncodingLength);
        }
        Ok(suite)
    }

    /// Whether this suite combines two signature algorithms.
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::Ed25519MlDsa44 | Self::Ed25519SlhDsaSha2_128s)
    }

    fn has_ed25519(self) -> bool {
        matches!(self, Self::Ed25519 | Self::Ed25519SlhDsaSha2_128s)
    }

    fn has_slh_dsa(self) -> bool {
        matches!(self, Self::SlhDsaSha2_128s | Self::Ed25519SlhDsaSha2_128s)
    }
}

/// A framed public key. Parsing checks the framing. Call `validate` before
/// accepting an authorized key, and `verify_document` to check a signature.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SuitePublicKey([u8; MAX_PUBLIC_KEY_BYTES]);

impl SuitePublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let suite = Suite::from_byte(*bytes.first().ok_or(Error::InvalidEncodingLength)?)?;
        if bytes.len() != suite.public_key_bytes()? {
            return Err(Error::InvalidEncodingLength);
        }
        let mut encoded = [0; MAX_PUBLIC_KEY_BYTES];
        encoded[..bytes.len()].copy_from_slice(bytes);
        Ok(Self(encoded))
    }

    /// Frame a raw Ed25519 key from a source that already fixes the algorithm.
    pub fn from_ed25519(bytes: &[u8; 32]) -> Self {
        Self::from_payload(Suite::Ed25519, bytes).expect("fixed Ed25519 key length")
    }

    pub fn from_payload(suite: Suite, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != suite.public_key_bytes()? - 1 {
            return Err(Error::InvalidEncodingLength);
        }
        let mut encoded = [0; MAX_PUBLIC_KEY_BYTES];
        encoded[0] = suite as u8;
        encoded[1..1 + bytes.len()].copy_from_slice(bytes);
        Ok(Self(encoded))
    }

    pub fn suite(&self) -> Suite {
        Suite::from_byte(self.0[0]).expect("parsed suite")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..self.suite().public_key_bytes().expect("parsed suite")]
    }

    pub fn shares_component(&self, other: &Self) -> bool {
        let suite = self.suite();
        let other_suite = other.suite();
        (suite.has_ed25519() && other_suite.has_ed25519() && self.0[1..33] == other.0[1..33])
            || (suite.has_slh_dsa()
                && other_suite.has_slh_dsa()
                && self.as_bytes().last_chunk::<32>() == other.as_bytes().last_chunk::<32>())
    }

    pub fn validate(&self) -> Result<()> {
        let suite = self.suite();
        if suite.has_slh_dsa() && !cfg!(feature = "slh-dsa-sha2-128s") {
            return Err(Error::UnsupportedSuite);
        }
        if suite.has_ed25519() {
            #[cfg(feature = "ed25519")]
            crate::PublicKey::from_slice(&self.0[1..33])
                .map_err(|_| Error::InvalidSuitePublicKey(suite))?;
            #[cfg(not(feature = "ed25519"))]
            return Err(Error::UnsupportedSuite);
        }
        Ok(())
    }

    /// Construct the message parts for a canonical document without copying it.
    /// The caller supplies the versioned domain for the document kind.
    pub fn document<'a>(&'a self, domain: &'a [u8], bytes: &'a [u8]) -> Result<SignedDocument<'a>> {
        let length = u32::try_from(bytes.len()).map_err(|_| Error::MessageTooLong)?;
        Ok(SignedDocument {
            domain,
            key: self.as_bytes(),
            length: length.to_le_bytes(),
            bytes,
        })
    }

    /// Verify both components of a hybrid over the same pure signature message.
    pub fn verify_document(&self, domain: &[u8], document: &[u8], signature: &[u8]) -> Result<()> {
        let mut verifier = self.verify_document_stream(domain, document.len(), signature)?;
        verifier.update(document);
        verifier.verify()
    }

    /// Start the verification of a canonical document of `length` bytes that
    /// the caller gives in chunks. The length comes first in the signed message,
    /// so a document of another length does not verify.
    pub fn verify_document_stream<'a>(
        &self,
        domain: &[u8],
        length: usize,
        signature: &'a [u8],
    ) -> Result<DocumentVerifier<'a>> {
        let suite = self.suite();
        if Suite::from_signature(signature)? != suite {
            return Err(Error::SuiteMismatch);
        }
        if suite.has_ed25519() && !cfg!(feature = "ed25519")
            || suite.has_slh_dsa() && !cfg!(feature = "slh-dsa-sha2-128s")
        {
            return Err(Error::UnsupportedSuite);
        }
        let length = u32::try_from(length).map_err(|_| Error::MessageTooLong)?;
        let mut verifier = DocumentVerifier::new(*self, signature)?;
        for part in [domain, self.as_bytes(), &length.to_le_bytes()] {
            verifier.update(part);
        }
        Ok(verifier)
    }
}

/// Incremental verification of a signed document, created by
/// [`SuitePublicKey::verify_document_stream`].
///
/// It holds the hash states of the components and makes no heap allocation. Only
/// [`verify`](Self::verify) returning `Ok` proves the signature.
pub struct DocumentVerifier<'a> {
    key: SuitePublicKey,
    /// The SLH-DSA check at the end reads it.
    #[cfg_attr(not(feature = "slh-dsa-sha2-128s"), allow(dead_code))]
    signature: &'a [u8],
    #[cfg(feature = "ed25519")]
    ed25519: Option<crate::SignatureVerifier>,
    #[cfg(feature = "slh-dsa-sha2-128s")]
    slh_dsa: Option<sha2::Sha256>,
}

// Without a suite, nothing reads the arguments: `verify_document_stream` returns
// an error before it.
#[cfg_attr(not(feature = "ed25519"), allow(unused_variables))]
impl<'a> DocumentVerifier<'a> {
    /// The caller checked that `signature` has the suite of `key`, and that this
    /// build has each component of it.
    fn new(key: SuitePublicKey, signature: &'a [u8]) -> Result<Self> {
        let suite = key.suite();
        #[cfg(feature = "ed25519")]
        let ed25519 = if suite.has_ed25519() {
            let signature = signature[1..65]
                .try_into()
                .expect("checked signature length");
            Some(
                crate::PublicKey::from_slice(&key.0[1..33])
                    .map_err(|_| Error::InvalidSuitePublicKey(suite))?
                    .verify_stream(signature)?,
            )
        } else {
            None
        };
        #[cfg(feature = "slh-dsa-sha2-128s")]
        let slh_dsa = if suite.has_slh_dsa() {
            let (key, signature) = slh_dsa_parts(&key, signature);
            slh_dsa::start_message(key, signature, b"")
        } else {
            None
        };
        Ok(Self {
            key,
            signature,
            #[cfg(feature = "ed25519")]
            ed25519,
            #[cfg(feature = "slh-dsa-sha2-128s")]
            slh_dsa,
        })
    }

    /// Add the next bytes of the document.
    pub fn update(&mut self, chunk: &[u8]) {
        #[cfg(feature = "ed25519")]
        if let Some(verifier) = &mut self.ed25519 {
            verifier.update(chunk);
        }
        #[cfg(feature = "slh-dsa-sha2-128s")]
        if let Some(message) = &mut self.slh_dsa {
            sha2::Digest::update(message, chunk);
        }
    }

    /// Check each component over the complete document.
    pub fn verify(self) -> Result<()> {
        let suite = self.key.suite();
        #[cfg(feature = "ed25519")]
        if suite.has_ed25519() {
            self.ed25519.ok_or(Error::InvalidSignature)?.verify()?;
        }
        #[cfg(feature = "slh-dsa-sha2-128s")]
        if suite.has_slh_dsa() {
            let message = self.slh_dsa.ok_or(Error::InvalidSignature)?;
            let (key, signature) = slh_dsa_parts(&self.key, self.signature);
            if !slh_dsa::verify_slh_dsa(key, signature, message) {
                return Err(Error::InvalidSignature);
            }
        }
        Ok(())
    }
}

#[cfg(feature = "slh-dsa-sha2-128s")]
fn slh_dsa_parts<'a>(
    key: &'a SuitePublicKey,
    signature: &'a [u8],
) -> (&'a [u8; 32], &'a [u8; SLH_DSA_SIGNATURE_BYTES]) {
    (
        key.as_bytes()
            .last_chunk()
            .expect("checked public key length"),
        signature.last_chunk().expect("checked signature length"),
    )
}

#[cfg(feature = "slh-dsa-sha2-128s")]
mod slh_dsa;

pub struct SignedDocument<'a> {
    domain: &'a [u8],
    key: &'a [u8],
    length: [u8; 4],
    bytes: &'a [u8],
}

impl SignedDocument<'_> {
    /// Domain, suite byte, key payload, little-endian length and document.
    pub fn parts(&self) -> [&[u8]; 4] {
        [self.domain, self.key, &self.length, self.bytes]
    }
}
