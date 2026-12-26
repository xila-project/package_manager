use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use xila_firmware_manifest::{
    BODY_LENGTH, Error, MANIFEST_LENGTH, Manifest, Requirements, SIGNATURE_DOMAIN,
    SIGNED_MESSAGE_LENGTH, Version, signed_message, verify,
};
use xila_package_verification::SuitePublicKey;

const BOARD: &str = "wt32-sc01-plus";
const IMAGE: &[u8] = b"synthetic firmware image for the manifest tests";
const LAYOUT_SHA256: [u8; 32] = [0x33; 32];
const SLOT: u64 = 0x60_0000;

// Test-only seeds. No production key exists in this repository.
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn manifest() -> Manifest {
    Manifest::new(
        BOARD,
        LAYOUT_SHA256,
        7,
        Version {
            major: 0,
            minor: 1,
            patch: 3,
        },
        IMAGE.len() as u64,
        Sha256::digest(IMAGE).into(),
    )
    .unwrap()
}

fn sign(body: &[u8; BODY_LENGTH], key: &SigningKey) -> [u8; MANIFEST_LENGTH] {
    let mut signed = [0; MANIFEST_LENGTH];
    signed[..BODY_LENGTH].copy_from_slice(body);
    let message = signed_message(&public(key), body);
    signed[BODY_LENGTH..].copy_from_slice(&key.sign(&message).to_bytes());
    signed
}

fn requirements() -> Requirements<'static> {
    Requirements {
        board: BOARD,
        layout_sha256: LAYOUT_SHA256,
        minimum_security_version: 7,
        maximum_image_size: SLOT,
    }
}

/// Encode fields at explicit offsets, sign, and expect `error` from `verify`.
fn refused(change: impl FnOnce(&mut [u8; BODY_LENGTH]), error: Error) {
    let mut body = manifest().encode();
    change(&mut body);
    let key = key(1);
    assert_eq!(
        verify(&sign(&body, &key), &[public(&key)], &requirements()),
        Err(error)
    );
}

#[test]
fn body_layout_is_fixed() {
    let body = manifest().encode();
    assert_eq!(&body[..8], b"XILAFWUP");
    assert_eq!(body[8..12], [2, 0, 0, 1]);
    assert_eq!(body[12..16], 7u32.to_le_bytes());
    assert_eq!(&body[16..30], BOARD.as_bytes());
    assert!(body[30..48].iter().all(|byte| *byte == 0));
    assert_eq!(body[48..54], [0, 0, 1, 0, 3, 0]);
    assert_eq!(body[54..56], [1, 0]);
    assert_eq!(body[56..64], (IMAGE.len() as u64).to_le_bytes());
    assert_eq!(body[64..96], Sha256::digest(IMAGE)[..]);
    assert_eq!(body[96..128], LAYOUT_SHA256);
    assert_eq!(Manifest::parse(&body), Ok(manifest()));
}

#[test]
fn signed_message_has_domain_key_length_and_body() {
    let body = manifest().encode();
    let public = public(&key(1));
    let message = signed_message(&public, &body);
    assert_eq!(SIGNED_MESSAGE_LENGTH, 191);
    assert_eq!(&message[..26], b"XILA-FIRMWARE-MANIFEST-V2\0");
    assert_eq!(message[26], 1);
    assert_eq!(message[27..59], public);
    assert_eq!(message[59..63], 128u32.to_le_bytes());
    assert_eq!(message[63..], body);
    // The framing of the registry documents, decision record 0022.
    let key = SuitePublicKey::from_ed25519(&public);
    let document = key.document(&SIGNATURE_DOMAIN, &body).unwrap();
    assert_eq!(document.parts().concat(), message);
}

#[test]
fn accepts_a_signed_manifest() {
    let key = key(1);
    let signed = sign(&manifest().encode(), &key);
    let verified = verify(&signed, &[public(&key)], &requirements()).unwrap();
    assert_eq!(verified, manifest());
    assert_eq!(verified.board(), BOARD);
    assert_eq!(verified.version.minor, 1);
}

#[test]
fn accepts_any_listed_key_and_refuses_an_unlisted_key() {
    let signer = key(2);
    let signed = sign(&manifest().encode(), &signer);
    let listed = [public(&key(1)), public(&signer)];
    assert!(verify(&signed, &listed, &requirements()).is_ok());
    assert_eq!(
        verify(&signed, &[public(&key(1))], &requirements()),
        Err(Error::Signature)
    );
}

#[test]
fn skips_an_invalid_public_key() {
    let signer = key(1);
    let signed = sign(&manifest().encode(), &signer);
    // The all-zero encoding is a small-order point, which key loading refuses.
    assert!(verify(&signed, &[[0; 32], public(&signer)], &requirements()).is_ok());
    assert_eq!(
        verify(&signed, &[[0; 32]], &requirements()),
        Err(Error::Signature)
    );
}

#[test]
fn refuses_a_wrong_number_of_keys() {
    let signer = key(1);
    let signed = sign(&manifest().encode(), &signer);
    assert_eq!(verify(&signed, &[], &requirements()), Err(Error::KeyCount));
    assert_eq!(
        verify(&signed, &[public(&signer); 5], &requirements()),
        Err(Error::KeyCount)
    );
}

#[test]
fn refuses_a_change_in_any_byte() {
    let key = key(1);
    let signed = sign(&manifest().encode(), &key);
    // One bit in each byte, at a bit position that changes with the byte.
    for index in 0..MANIFEST_LENGTH {
        let mut changed = signed;
        changed[index] ^= 1 << (index % 8);
        assert!(
            verify(&changed, &[public(&key)], &requirements()).is_err(),
            "byte {index}"
        );
    }
}

#[test]
fn refuses_a_wrong_length() {
    let key = key(1);
    let signed = sign(&manifest().encode(), &key);
    for length in [0, BODY_LENGTH - 1, BODY_LENGTH, MANIFEST_LENGTH - 1] {
        assert_eq!(
            verify(&signed[..length], &[public(&key)], &requirements()),
            Err(Error::Length)
        );
    }
    let mut longer = [0; MANIFEST_LENGTH + 1];
    longer[..MANIFEST_LENGTH].copy_from_slice(&signed);
    assert_eq!(
        verify(&longer, &[public(&key)], &requirements()),
        Err(Error::Length)
    );
}

#[test]
fn refuses_a_signature_without_the_domain() {
    let key = key(1);
    let body = manifest().encode();
    let mut signed = [0; MANIFEST_LENGTH];
    signed[..BODY_LENGTH].copy_from_slice(&body);
    signed[BODY_LENGTH..].copy_from_slice(&key.sign(&body).to_bytes());
    assert_eq!(
        verify(&signed, &[public(&key)], &requirements()),
        Err(Error::Signature)
    );
}

#[test]
fn refuses_a_signature_that_names_another_key() {
    let (signer, other) = (key(1), key(2));
    let body = manifest().encode();
    let mut signed = sign(&body, &signer);
    let message = signed_message(&public(&other), &body);
    signed[BODY_LENGTH..].copy_from_slice(&signer.sign(&message).to_bytes());
    let listed = [public(&signer), public(&other)];
    assert_eq!(
        verify(&signed, &listed, &requirements()),
        Err(Error::Signature)
    );
}

#[test]
fn refuses_a_malformed_body_even_when_signed() {
    refused(|body| body[0] = b'x', Error::Magic);
    refused(|body| body[8] = 1, Error::UnsupportedFormat);
    refused(|body| body[10] = 1, Error::UnsupportedImageKind);
    for algorithm in [11, 54] {
        for other in [0, 2, 5] {
            refused(|body| body[algorithm] = other, Error::UnsupportedAlgorithm);
        }
    }
    refused(|body| body[55] = 1, Error::Reserved);
    refused(|body| body[56..64].fill(0), Error::EmptyImage);
    // Empty, upper case, a byte after the padding, and a non-ASCII byte.
    refused(|body| body[16..48].fill(0), Error::InvalidBoard);
    refused(|body| body[16] = b'W', Error::InvalidBoard);
    refused(|body| body[47] = b'a', Error::InvalidBoard);
    refused(|body| body[16] = 0xC3, Error::InvalidBoard);
}

#[test]
fn refuses_a_manifest_that_does_not_meet_the_requirements() {
    let key = key(1);
    let signed = sign(&manifest().encode(), &key);
    let check = |requirements: Requirements<'_>| verify(&signed, &[public(&key)], &requirements);

    assert_eq!(
        check(Requirements {
            board: "wt32-sc01",
            ..requirements()
        }),
        Err(Error::Board)
    );
    assert_eq!(
        check(Requirements {
            layout_sha256: [0x44; 32],
            ..requirements()
        }),
        Err(Error::Layout)
    );
    assert_eq!(
        check(Requirements {
            minimum_security_version: 8,
            ..requirements()
        }),
        Err(Error::SecurityVersion)
    );
    // An older floor accepts a newer security version.
    assert!(
        check(Requirements {
            minimum_security_version: 6,
            ..requirements()
        })
        .is_ok()
    );
    assert_eq!(
        check(Requirements {
            maximum_image_size: IMAGE.len() as u64 - 1,
            ..requirements()
        }),
        Err(Error::ImageTooLarge)
    );
    assert!(
        check(Requirements {
            maximum_image_size: IMAGE.len() as u64,
            ..requirements()
        })
        .is_ok()
    );
}

#[test]
fn accepts_a_board_identifier_of_the_maximum_length() {
    let board = "a".repeat(32);
    let manifest = Manifest::new(&board, LAYOUT_SHA256, 0, manifest().version, 1, [0; 32]).unwrap();
    assert_eq!(manifest.board(), board);
    assert_eq!(Manifest::parse(&manifest.encode()), Ok(manifest));
}

#[test]
fn new_refuses_invalid_fields() {
    let version = manifest().version;
    for board in [
        "",
        "WT32",
        "wt32_sc01",
        "wt32 sc01",
        "wt32\0",
        "wt32\0sc01",
        &"a".repeat(33),
    ] {
        assert_eq!(
            Manifest::new(board, LAYOUT_SHA256, 0, version, 1, [0; 32]),
            Err(Error::InvalidBoard)
        );
    }
    assert_eq!(
        Manifest::new(BOARD, LAYOUT_SHA256, 0, version, 0, [0; 32]),
        Err(Error::EmptyImage)
    );
}

#[test]
fn image_verifier_checks_the_image() {
    let manifest = manifest();

    let mut verifier = manifest.image_verifier().unwrap();
    for chunk in IMAGE.chunks(7) {
        verifier.update(chunk).unwrap();
    }
    assert!(verifier.verify().is_ok());

    let mut changed = IMAGE.to_vec();
    changed[3] ^= 1;
    let mut verifier = manifest.image_verifier().unwrap();
    verifier.update(&changed).unwrap();
    assert!(verifier.verify().is_err());

    let mut verifier = manifest.image_verifier().unwrap();
    verifier.update(&IMAGE[..IMAGE.len() - 1]).unwrap();
    assert!(verifier.verify().is_err());
}

#[test]
fn refusals_have_distinct_diagnostics() {
    use Error::*;
    let messages = [
        Length,
        Magic,
        UnsupportedFormat,
        UnsupportedImageKind,
        UnsupportedAlgorithm,
        Reserved,
        InvalidBoard,
        EmptyImage,
        KeyCount,
        Signature,
        Board,
        Layout,
        SecurityVersion,
        ImageTooLarge,
    ]
    .map(|error| error.to_string());
    for (index, message) in messages.iter().enumerate() {
        assert!(!message.is_empty());
        assert!(!messages[..index].contains(message));
    }
}
