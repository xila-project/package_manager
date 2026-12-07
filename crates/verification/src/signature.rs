use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, StreamVerifier, VerifyingKey};

use crate::{Error, Result};

/// A validated Ed25519 public key, not a trust or authorization decision.
///
/// The caller must establish trust independently. Parsing rejects noncanonical,
/// small-order and mixed-order keys; verification uses Dalek's strict rules.
/// Store raw keys in Flash and validate on demand if retaining expanded keys
/// would exceed the target's persistent RAM budget.
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    pub fn from_bytes(encoded: &[u8; 32]) -> Result<Self> {
        let key = VerifyingKey::from_bytes(encoded).map_err(|_| Error::InvalidPublicKey)?;
        let point = key.to_edwards();
        if point.compress().as_bytes() != encoded || key.is_weak() || !point.is_torsion_free() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(Self(key))
    }

    /// Parse an untrusted encoding of exactly 32 bytes. This does not trust it.
    pub fn from_slice(encoded: &[u8]) -> Result<Self> {
        Self::from_bytes(
            encoded
                .try_into()
                .map_err(|_| Error::InvalidEncodingLength)?,
        )
    }

    /// Start strict Ed25519 verification of a message given in parts.
    ///
    /// Ed25519 hashes the message once, after the signature's `R` and the
    /// public key, so the caller can feed it in chunks with
    /// [`SignatureVerifier::update`] instead of copying it into one buffer.
    /// The checks equal Dalek's `verify_strict`: `s` must be canonical, `R`
    /// must decompress and must not have small order, and the key is not weak
    /// (checked by [`PublicKey::from_bytes`]).
    pub fn verify_stream(&self, signature: &[u8; 64]) -> Result<SignatureVerifier> {
        let signature = Signature::from_bytes(signature);
        let r = CompressedEdwardsY(*signature.r_bytes())
            .decompress()
            .ok_or(Error::InvalidSignature)?;
        if r.is_small_order() {
            return Err(Error::InvalidSignature);
        }
        self.0
            .verify_stream(&signature)
            .map(SignatureVerifier)
            .map_err(|_| Error::InvalidSignature)
    }

    /// Verify ordinary Ed25519 over the exact supplied bytes, not Ed25519ph.
    ///
    /// The caller defines and bounds the message (for example authenticated
    /// canonical metadata). A content digest is not interchangeable with the
    /// original message. No package schema or custom signing scheme is implied.
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<()> {
        self.verify_parts(&[message], signature)
    }

    /// Verify ordinary Ed25519 over the concatenation of `parts`, without
    /// copying them into one buffer.
    pub fn verify_parts(&self, parts: &[&[u8]], signature: &[u8; 64]) -> Result<()> {
        let mut verifier = self.verify_stream(signature)?;
        for part in parts {
            verifier.update(part);
        }
        verifier.verify()
    }

    /// Verify an encoded signature of exactly 64 bytes.
    pub fn verify_slice(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        self.verify(
            message,
            signature
                .try_into()
                .map_err(|_| Error::InvalidEncodingLength)?,
        )
    }
}

/// Incremental strict Ed25519 verification, created by
/// [`PublicKey::verify_stream`].
///
/// It holds a SHA-512 state and the key on the stack and makes no heap
/// allocation. Only [`verify`](Self::verify) returning `Ok` proves the
/// signature; dropping it proves nothing.
pub struct SignatureVerifier(StreamVerifier);

impl SignatureVerifier {
    /// Hash the next bytes of the signed message.
    pub fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }

    /// Consume the verifier and check the signature over every byte fed.
    pub fn verify(self) -> Result<()> {
        self.0
            .finalize_and_verify()
            .map_err(|_| Error::InvalidSignature)
    }
}
