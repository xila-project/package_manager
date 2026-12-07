#![cfg(feature = "ed25519")]

use xila_package_verification::{Error, PublicKey};

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

// RFC 8032 section 7.1, TEST 1 and TEST 2 (public material only).
const KEY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SIG: &str = concat!(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
);

#[test]
fn rfc8032_vectors_and_modified_messages() {
    for (key, signature, message) in [
        (KEY, SIG, b"".as_slice()),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            concat!(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            ),
            b"\x72".as_slice(),
        ),
    ] {
        let key = PublicKey::from_bytes(&bytes(key)).unwrap();
        let signature = bytes(signature);
        assert_eq!(key.verify(message, &signature), Ok(()));
        assert_eq!(
            key.verify(b"modified", &signature),
            Err(Error::InvalidSignature)
        );
        for index in 0..64 {
            let mut changed = signature;
            changed[index] ^= 1;
            assert_eq!(key.verify(message, &changed), Err(Error::InvalidSignature));
        }
    }
}

#[test]
fn encodings_have_exact_lengths() {
    for length in [0, 31, 33] {
        assert!(matches!(
            PublicKey::from_slice(&[0; 33][..length]),
            Err(Error::InvalidEncodingLength)
        ));
    }
    let key = PublicKey::from_slice(&bytes::<32>(KEY)).unwrap();
    for length in [0, 63, 65] {
        assert_eq!(
            key.verify_slice(b"", &[0; 65][..length]),
            Err(Error::InvalidEncodingLength)
        );
    }
    assert_eq!(key.verify_slice(b"", &bytes::<64>(SIG)), Ok(()));
}

#[test]
fn weak_noncanonical_and_mixed_order_keys_are_rejected() {
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut noncanonical_identity = [0xff; 32];
    noncanonical_identity[0] = 0xee; // p + 1
    noncanonical_identity[31] = 0x7f;
    let mut negative_zero_identity = identity;
    negative_zero_identity[31] = 0x80;
    for encoded in [
        [0; 32],
        identity,
        noncanonical_identity,
        negative_zero_identity,
    ] {
        assert!(matches!(
            PublicKey::from_bytes(&encoded),
            Err(Error::InvalidPublicKey)
        ));
    }
    let prime = ed25519_dalek::VerifyingKey::from_bytes(&bytes(KEY))
        .unwrap()
        .to_edwards();
    let torsion = ed25519_dalek::VerifyingKey::from_bytes(&[0; 32])
        .unwrap()
        .to_edwards();
    let mixed = (prime + torsion).compress().to_bytes();
    assert!(matches!(
        PublicKey::from_bytes(&mixed),
        Err(Error::InvalidPublicKey)
    ));
}

#[test]
fn wrong_key_and_malleable_scalar_fail() {
    let key = PublicKey::from_bytes(&bytes(KEY)).unwrap();
    let other_key = PublicKey::from_bytes(&bytes(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    ))
    .unwrap();
    assert_eq!(
        other_key.verify(b"", &bytes(SIG)),
        Err(Error::InvalidSignature)
    );
    let mut scalar = bytes::<64>(SIG);
    // S + group order L, preserving the algebraic scalar but not its encoding.
    let order = bytes::<32>("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    let mut carry = 0u16;
    for (s, l) in scalar[32..].iter_mut().zip(order) {
        let sum = u16::from(*s) + u16::from(l) + carry;
        *s = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(key.verify(b"", &scalar), Err(Error::InvalidSignature));
}

#[test]
fn rejects_identity_commitment_even_when_the_signature_equation_holds() {
    use curve25519_dalek::scalar::Scalar;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha512};

    let signer = SigningKey::from_bytes(&[7; 32]);
    let public_key = signer.verifying_key().to_bytes();
    let message = b"small-order commitment";
    let mut signature = [0; 64];
    signature[0] = 1; // Compressed Edwards identity.

    // With R equal to the identity, the signature equation holds for s = H(R || A || M) * a.
    let digest = Sha512::new()
        .chain_update(&signature[..32])
        .chain_update(public_key)
        .chain_update(message)
        .finalize();
    let challenge = Scalar::from_bytes_mod_order_wide(&digest.into());
    let response = challenge * signer.to_scalar();
    signature[32..].copy_from_slice(&response.to_bytes());

    let key = PublicKey::from_bytes(&public_key).unwrap();
    assert_eq!(
        key.verify(message, &signature),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn message_parts_and_chunks_verify_like_one_message() {
    use ed25519_dalek::{Signer, SigningKey};
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = PublicKey::from_bytes(&signer.verifying_key().to_bytes()).unwrap();
    let message = b"DOMAIN\0\x05\0\0\0hello";
    let signature = signer.sign(message).to_bytes();
    for split in 0..=message.len() {
        let (head, tail) = message.split_at(split);
        assert_eq!(key.verify_parts(&[head, tail], &signature), Ok(()));
        let mut verifier = key.verify_stream(&signature).unwrap();
        verifier.update(head);
        verifier.update(&[]);
        verifier.update(tail);
        assert_eq!(verifier.verify(), Ok(()));
    }
    assert_eq!(
        key.verify_parts(&[&message[..4], &message[5..]], &signature),
        Err(Error::InvalidSignature)
    );
    // The incremental path agrees with Dalek's strict verifier on every
    // single-bit change of the signature.
    let dalek = signer.verifying_key();
    for index in 0..64 * 8 {
        let mut changed = signature;
        changed[index / 8] ^= 1 << (index % 8);
        let strict = dalek
            .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&changed))
            .is_ok();
        assert_eq!(key.verify(message, &changed).is_ok(), strict);
    }
}
