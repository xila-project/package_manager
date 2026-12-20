#![cfg(feature = "trust-anchors")]

use ed25519_dalek::{Signer, SigningKey};
use xila_package_verification::PublicKey;
use xila_package_verification::anchors::{
    DOMAIN, Error, File, MAXIMUM_FILE_BYTES, Record, file_name, hash_from_file_name, subject_hash,
};

const SUBJECT: &[u8] = b"subject of the first anchor";
const KEY_INFORMATION: &[u8] = b"public key information";

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn public_key(signer: &SigningKey) -> PublicKey {
    PublicKey::from_bytes(signer.verifying_key().as_bytes()).unwrap()
}

fn record<'a>(constraints: &'a [u8]) -> Record<'a> {
    Record {
        subject: SUBJECT,
        subject_public_key_info: KEY_INFORMATION,
        name_constraints: constraints,
    }
}

fn file(records: &[Record<'_>], signer: &SigningKey) -> Vec<u8> {
    let mut message = DOMAIN.to_vec();
    for record in records {
        let start = message.len();
        message.resize(start + record.encoded_length(), 0);
        record.encode(&mut message[start..]).unwrap();
    }
    let mut bytes = signer.sign(&message).to_bytes().to_vec();
    bytes.extend_from_slice(&message);
    bytes
}

#[test]
fn verified_file_returns_its_records() {
    let signer = signer();
    let bytes = file(&[record(b""), record(b"constraints")], &signer);
    let hash = subject_hash(SUBJECT);
    let records: Vec<_> = File::parse(&hash, &bytes)
        .unwrap()
        .verify(&public_key(&signer))
        .unwrap()
        .collect();
    assert_eq!(records, [record(b""), record(b"constraints")]);
}

#[test]
fn file_names_round_trip_and_refuse_uppercase() {
    let hash = subject_hash(SUBJECT);
    let name = file_name(&hash);
    assert!(
        name.iter()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    assert_eq!(hash_from_file_name(&name), Ok(hash));
    assert_eq!(hash_from_file_name(&name[1..]), Err(Error::InvalidName));
    let mut upper = name;
    upper.make_ascii_uppercase();
    if upper != name {
        assert_eq!(hash_from_file_name(&upper), Err(Error::InvalidName));
    }
}

#[test]
fn any_changed_byte_is_refused() {
    let signer = signer();
    let key = public_key(&signer);
    let hash = subject_hash(SUBJECT);
    let bytes = file(&[record(b"")], &signer);
    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        let accepted = File::parse(&hash, &changed).and_then(|file| file.verify(&key));
        assert!(accepted.is_err(), "byte {index} changed");
    }
}

#[test]
fn another_publisher_key_is_refused() {
    let bytes = file(&[record(b"")], &signer());
    let other = public_key(&SigningKey::from_bytes(&[8; 32]));
    let result = File::parse(&subject_hash(SUBJECT), &bytes)
        .unwrap()
        .verify(&other);
    assert_eq!(
        result.unwrap_err(),
        Error::Signature(xila_package_verification::Error::InvalidSignature)
    );
}

#[test]
fn structure_errors_are_refused() {
    let signer = signer();
    let hash = subject_hash(SUBJECT);
    let valid = file(&[record(b"")], &signer);

    assert_eq!(
        File::parse(&hash, &valid[..40]).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        File::parse(&hash, &valid[..valid.len() - 1]).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        File::parse(&hash, &valid[..64 + DOMAIN.len()]).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        File::parse(&subject_hash(b"other"), &valid).unwrap_err(),
        Error::Malformed
    );

    let eight = [record(b""); 8];
    assert!(File::parse(&hash, &file(&eight, &signer)).is_ok());
    let nine = [record(b""); 9];
    assert_eq!(
        File::parse(&hash, &file(&nine, &signer)).unwrap_err(),
        Error::TooManyRecords
    );

    let mut oversized = valid.clone();
    oversized.resize(MAXIMUM_FILE_BYTES + 1, 0);
    assert_eq!(File::parse(&hash, &oversized).unwrap_err(), Error::TooLarge);
}

#[test]
fn empty_required_fields_are_refused() {
    let mut output = [0; 64];
    let empty_subject = Record {
        subject: b"",
        ..record(b"")
    };
    assert_eq!(empty_subject.encode(&mut output), Err(Error::Malformed));
    let empty_key = Record {
        subject_public_key_info: b"",
        ..record(b"")
    };
    assert_eq!(empty_key.encode(&mut output), Err(Error::Malformed));

    // A hand-built file with an empty key field must also fail to parse.
    let mut message = DOMAIN.to_vec();
    for field in [SUBJECT, b"".as_slice(), b"".as_slice()] {
        message.extend_from_slice(&(field.len() as u16).to_be_bytes());
        message.extend_from_slice(field);
    }
    let mut bytes = vec![0; 64];
    bytes.extend_from_slice(&message);
    assert_eq!(
        File::parse(&subject_hash(SUBJECT), &bytes).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn encoding_checks_the_output_and_field_lengths() {
    let mut short = [0; 8];
    assert_eq!(record(b"").encode(&mut short), Err(Error::TooLarge));
    let long = vec![1; usize::from(u16::MAX) + 1];
    let oversized = Record {
        subject_public_key_info: &long,
        ..record(b"")
    };
    let mut output = vec![0; long.len() + 100];
    assert_eq!(oversized.encode(&mut output), Err(Error::TooLarge));
}

#[test]
fn errors_describe_the_failure() {
    use xila_package_verification::Error as SignatureError;
    let messages = [
        (Error::TooLarge, "too large"),
        (Error::InvalidName, "file name"),
        (Error::Malformed, "malformed"),
        (Error::TooManyRecords, "too many"),
        (
            Error::Signature(SignatureError::InvalidSignature),
            "invalid signature",
        ),
    ];
    for (error, expected) in messages {
        let text = error.to_string();
        assert!(text.contains(expected), "{text}");
        let boxed: Box<dyn std::error::Error> = Box::new(error);
        assert_eq!(boxed.to_string(), text);
    }
}

#[test]
fn parsing_exposes_the_signature_and_the_signed_message() {
    let signer = signer();
    let bytes = file(&[record(b"")], &signer);
    let parsed = File::parse(&subject_hash(SUBJECT), &bytes).unwrap();
    assert_eq!(parsed.signature()[..], bytes[..64]);
    let [domain, records] = parsed.message();
    assert_eq!(domain, DOMAIN);
    assert_eq!(records, &bytes[64 + DOMAIN.len()..]);
    assert_eq!(parsed.records().count(), 1);
}

#[test]
fn truncation_at_every_length_is_refused() {
    let signer = signer();
    let hash = subject_hash(SUBJECT);
    // One record: every shorter prefix cuts the signature, the domain or a field.
    let valid = file(&[record(b"constraints")], &signer);
    assert!(File::parse(&hash, &valid).is_ok());
    for length in 0..valid.len() {
        assert_eq!(
            File::parse(&hash, &valid[..length]).unwrap_err(),
            Error::Malformed,
            "length {length}"
        );
    }
}

#[test]
fn a_length_field_past_the_end_of_the_file_is_refused() {
    let signer = signer();
    let hash = subject_hash(SUBJECT);
    let valid = file(&[record(b"constraints")], &signer);
    let constraints_length = valid.len() - b"constraints".len() - 2;
    let key_information_length = constraints_length - KEY_INFORMATION.len() - 2;
    let subject_length = key_information_length - SUBJECT.len() - 2;
    assert_eq!(subject_length, 64 + DOMAIN.len());
    // Each field in turn claims one byte more than the file holds.
    for offset in [subject_length, key_information_length, constraints_length] {
        let mut bytes = valid.clone();
        let claimed = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let remaining = bytes.len() - offset - 2;
        assert!(usize::from(claimed) <= remaining);
        let past_the_end = u16::try_from(remaining + 1).unwrap();
        bytes[offset..offset + 2].copy_from_slice(&past_the_end.to_be_bytes());
        assert_eq!(
            File::parse(&hash, &bytes).unwrap_err(),
            Error::Malformed,
            "offset {offset}"
        );
    }
    // The largest possible claim.
    let mut bytes = valid;
    bytes[subject_length..subject_length + 2].copy_from_slice(&u16::MAX.to_be_bytes());
    assert_eq!(File::parse(&hash, &bytes).unwrap_err(), Error::Malformed);
}
