use xila_package_verification::{Error, Suite, SuitePublicKey};

#[test]
fn rejects_wrong_lengths_and_reserved_suites() {
    assert_eq!(
        SuitePublicKey::from_bytes(&[1; 32]),
        Err(Error::InvalidEncodingLength)
    );
    assert_eq!(
        SuitePublicKey::from_bytes(&[1; 34]),
        Err(Error::InvalidEncodingLength)
    );
    assert_eq!(
        Suite::from_signature(&[1; 64]),
        Err(Error::InvalidEncodingLength)
    );
    assert_eq!(
        Suite::from_signature(&[1; 66]),
        Err(Error::InvalidEncodingLength)
    );
    for identifier in [0, 2, 4, 6, 255] {
        assert_eq!(
            SuitePublicKey::from_bytes(&[identifier]),
            Err(Error::UnsupportedSuite)
        );
        assert_eq!(
            Suite::from_signature(&[identifier]),
            Err(Error::UnsupportedSuite)
        );
    }
}

#[cfg(not(feature = "slh-dsa-sha2-128s"))]
#[test]
fn hybrid_verification_is_unsupported_without_the_feature() {
    let key = SuitePublicKey::from_payload(Suite::Ed25519SlhDsaSha2_128s, &[0; 64]).unwrap();
    let mut signature = [0; 7921];
    signature[0] = Suite::Ed25519SlhDsaSha2_128s as u8;
    assert_eq!(key.validate(), Err(Error::UnsupportedSuite));
    assert_eq!(
        key.verify_document(b"domain", b"document", &signature),
        Err(Error::UnsupportedSuite)
    );
}

#[cfg(feature = "slh-dsa-sha2-128s")]
#[test]
fn verifies_nist_slh_dsa_sha2_128s_vector() {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};

    // NIST ACVP SLH-DSA-sigVer-FIPS205, group 19, test 258 (pure with context).
    // Only the public key, signature, message and context are included.
    // https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json
    let vector = include_bytes!("fixtures/slh-dsa-sha2-128s-nist.bin");
    let (key, vector) = vector.split_at(32);
    let (signature, vector) = vector.split_at(7856);
    let (message, context) = vector.split_at(762);
    let key = VerifyingKey::<Sha2_128s>::try_from(key).unwrap();
    let signature = Signature::<Sha2_128s>::try_from(signature).unwrap();

    assert!(
        key.try_verify_with_context(message, context, &signature)
            .is_ok()
    );
    assert!(
        key.try_verify_with_context(message, b"", &signature)
            .is_err()
    );
}

#[cfg(feature = "slh-dsa-sha2-128s")]
#[test]
fn rejects_hybrid_with_small_order_ed25519_component() {
    let mut payload = [0; 64];
    payload[0] = 1; // Compressed Edwards identity.
    let suite = Suite::Ed25519SlhDsaSha2_128s;
    let key = SuitePublicKey::from_payload(suite, &payload).unwrap();
    let error = Error::InvalidSuitePublicKey(suite);
    assert_eq!(
        error.to_string(),
        "invalid ed25519+slh-dsa-sha2-128s public key"
    );
    let mut signature = [0; 7921];
    signature[0] = Suite::Ed25519SlhDsaSha2_128s as u8;
    assert_eq!(key.validate(), Err(error));
    assert_eq!(
        key.verify_document(b"domain", b"document", &signature),
        Err(error)
    );
}

#[cfg(feature = "slh-dsa-sha2-128s")]
#[test]
fn verifies_pure_slh_dsa_document_vector() {
    // OpenSSL 3.5.10 pkeyutl -sign -rawin, SLH-DSA-SHA2-128s, empty context.
    // The input is the domain, tagged key, u32 little-endian length and {}.
    let vector = include_bytes!("fixtures/slh-dsa-sha2-128s-document.bin");
    let (key, signature) = vector.split_at(33);
    let key = SuitePublicKey::from_bytes(key).unwrap();
    let domain = b"XILA-REGISTRY-INDEX-V3\0";
    assert!(key.verify_document(domain, b"{}", signature).is_ok());
    let stream = |length, chunks: &[&[u8]]| {
        let mut verifier = key.verify_document_stream(domain, length, signature)?;
        chunks.iter().for_each(|chunk| verifier.update(chunk));
        verifier.verify()
    };
    assert_eq!(stream(2, &[b"{", b"", b"}"]), Ok(()));
    let wrong: [(usize, &[&[u8]]); 4] = [
        (2, &[b"{"]),
        (2, &[b"{", b"}", b"}"]),
        (3, &[b"{", b"}"]),
        (2, &[]),
    ];
    for (length, chunks) in wrong {
        assert_eq!(stream(length, chunks), Err(Error::InvalidSignature));
    }
    assert_eq!(
        key.verify_document(domain, b"[]", signature),
        Err(Error::InvalidSignature)
    );
}
