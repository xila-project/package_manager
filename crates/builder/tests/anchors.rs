//! Trust anchor files: build, sign and verify, checked against the reader
//! of Xila Core (`subsystems/network/src/tls/anchors.rs`).
#![cfg(feature = "trust-anchors")]

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
use xila_package_builder::run;

const DOMAIN: &[u8] = b"XILA-TLS-ANCHORS-V1\0";
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/trust-anchors");
/// Fixed test seed. It signs only the files in `tests/fixtures`.
const TEST_SEED: [u8; 32] = [7; 32];

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&TEST_SEED)
}

fn write_seed(directory: &Path) -> std::path::PathBuf {
    let mut bytes = b"XILA-TLS-ANCHOR-SEED-V1\0\x01".to_vec();
    bytes.extend_from_slice(&TEST_SEED);
    let seed = directory.join("publisher.seed");
    fs::write(&seed, bytes).unwrap();
    seed
}

fn write_public_key(directory: &Path, key: &VerifyingKey) -> std::path::PathBuf {
    let digits: String = key
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let file = directory.join("publisher.pub");
    fs::write(&file, format!("{digits}\n")).unwrap();
    file
}

/// Core's `verify_bucket`, with the file name check of `read_bucket` reduced to
/// the hash of the subject: the same steps in the same order.
fn core_verify_bucket(
    key: &VerifyingKey,
    hash: &[u8; 32],
    bytes: &[u8],
) -> Result<usize, &'static str> {
    if bytes.len() > 4096 {
        return Err("too large");
    }
    let (signature, message) = bytes.split_first_chunk::<64>().ok_or("short")?;
    let records = message.strip_prefix(DOMAIN).ok_or("domain")?;
    key.verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| "signature")?;
    let mut count = 0;
    let mut fields = records;
    while !fields.is_empty() {
        if count == 8 {
            return Err("too many");
        }
        let mut read = || {
            let (length, rest) = fields.split_first_chunk::<2>().ok_or("length")?;
            let (value, rest) = rest
                .split_at_checked(usize::from(u16::from_be_bytes(*length)))
                .ok_or("field")?;
            fields = rest;
            Ok::<_, &str>(value)
        };
        let (subject, key_information, _constraints) = (read()?, read()?, read()?);
        if subject.is_empty()
            || key_information.is_empty()
            || Sha256::digest(subject)[..] != hash[..]
        {
            return Err("record");
        }
        count += 1;
    }
    if count == 0 { Err("empty") } else { Ok(count) }
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Build and sign the fixture certificates in `directory`. Returns the signed directory.
fn build_and_sign(directory: &Path, certificates: &str) -> std::path::PathBuf {
    let seed = write_seed(directory);
    let (unsigned, signed) = (directory.join("unsigned"), directory.join("signed"));
    run(["anchors", "build", certificates, path(&unsigned)].into_iter()).unwrap();
    run([
        "anchors",
        "sign",
        path(&unsigned),
        path(&signed),
        "--signing-key",
        path(&seed),
    ]
    .into_iter())
    .unwrap();
    signed
}

#[test]
fn files_pass_the_reader_checks_of_core() {
    let directory = tempfile::tempdir().unwrap();
    let signed = build_and_sign(directory.path(), &format!("{FIXTURES}/certificates"));
    let key = test_key().verifying_key();

    let mut names = Vec::new();
    let mut anchors = 0;
    for entry in fs::read_dir(&signed).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let hash: [u8; 32] = hex_decode(&name);
        assert_eq!(hexadecimal(&hash), name, "lowercase digits");
        anchors += core_verify_bucket(&key, &hash, &fs::read(entry.path()).unwrap()).unwrap();
        names.push(name);
    }
    // Two certificates share a subject: one file holds both. A third has its own.
    assert_eq!(names.len(), 2);
    assert_eq!(anchors, 3);

    let public_key = write_public_key(directory.path(), &key);
    run([
        "anchors",
        "verify",
        path(&signed),
        "--public-key",
        path(&public_key),
    ]
    .into_iter())
    .unwrap();
}

fn hex_decode(text: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    bytes
}

/// The test fixture of Platforms (`drivers/shared/tests/https.rs`,
/// `install_test_anchor`) assembles a file from the anchor of a certificate:
/// the domain, then the subject, the subject public key info and an empty
/// constraints field with 16-bit big-endian lengths, signed as a whole, with
/// the signature written first. The same steps must give the same bytes.
#[test]
fn bytes_equal_the_file_that_the_platforms_fixture_writes() {
    let directory = tempfile::tempdir().unwrap();
    let certificates = directory.path().join("certificates");
    fs::create_dir(&certificates).unwrap();
    fs::copy(
        format!("{FIXTURES}/certificates/other-authority.der"),
        certificates.join("other-authority.der"),
    )
    .unwrap();
    let signed = build_and_sign(directory.path(), path(&certificates));

    let certificate = fs::read(certificates.join("other-authority.der")).unwrap();
    let certificate = rustls_pki_types::CertificateDer::from(certificate);
    let anchor = webpki::anchor_from_trusted_cert(&certificate).unwrap();
    let mut data = DOMAIN.to_vec();
    for field in [
        anchor.subject.as_ref(),
        anchor.subject_public_key_info.as_ref(),
        &[],
    ] {
        data.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        data.extend_from_slice(field);
    }
    let mut expected = test_key().sign(&data).to_bytes().to_vec();
    expected.extend_from_slice(&data);

    let name = hexadecimal(&Sha256::digest(&anchor.subject));
    assert_eq!(fs::read(signed.join(name)).unwrap(), expected);
}

/// Pinned signed files for the fixed test seed. A change in the output of
/// `build` or `sign` fails here before it reaches a device.
#[test]
fn signed_files_equal_the_pinned_vectors() {
    let directory = tempfile::tempdir().unwrap();
    let signed = build_and_sign(directory.path(), &format!("{FIXTURES}/certificates"));
    let mut count = 0;
    for entry in fs::read_dir(format!("{FIXTURES}/signed")).unwrap() {
        let entry = entry.unwrap();
        assert_eq!(
            fs::read(signed.join(entry.file_name())).unwrap(),
            fs::read(entry.path()).unwrap(),
            "{:?}",
            entry.file_name()
        );
        count += 1;
    }
    assert_eq!(count, fs::read_dir(&signed).unwrap().count());
    assert_eq!(count, 2);
}

#[test]
fn verification_refuses_a_wrong_key_and_a_changed_file() {
    let directory = tempfile::tempdir().unwrap();
    let signed = build_and_sign(directory.path(), &format!("{FIXTURES}/certificates"));
    let other = write_public_key(
        directory.path(),
        &SigningKey::from_bytes(&[8; 32]).verifying_key(),
    );
    let verify = |key: &Path| {
        run([
            "anchors",
            "verify",
            path(&signed),
            "--public-key",
            path(key),
        ]
        .into_iter())
    };
    assert!(verify(&other).is_err());

    let key = write_public_key(directory.path(), &test_key().verifying_key());
    assert!(verify(&key).is_ok());
    let file = fs::read_dir(&signed)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = fs::read(&file).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&file, bytes).unwrap();
    assert!(verify(&key).is_err());
}

#[test]
fn signing_refuses_signed_files_and_other_keys() {
    let directory = tempfile::tempdir().unwrap();
    let signed = build_and_sign(directory.path(), &format!("{FIXTURES}/certificates"));
    let seed = directory.path().join("publisher.seed");
    let again = directory.path().join("again");
    let error = run([
        "anchors",
        "sign",
        path(&signed),
        path(&again),
        "--signing-key",
        path(&seed),
    ]
    .into_iter())
    .unwrap_err()
    .to_string();
    assert!(error.contains("already signed"), "{error}");
    assert!(!again.exists(), "nothing is written after a failure");

    // A hybrid key is not an Ed25519 key.
    let hybrid = directory.path().join("hybrid.seed");
    let hybrid_public = directory.path().join("hybrid.pub");
    run([
        "key",
        "generate",
        path(&hybrid),
        path(&hybrid_public),
        "--suite",
        "ed25519+slh-dsa-sha2-128s",
    ]
    .into_iter())
    .unwrap();
    let unsigned = directory.path().join("unsigned");
    let output = directory.path().join("hybrid-output");
    assert!(
        run([
            "anchors",
            "sign",
            path(&unsigned),
            path(&output),
            "--signing-key",
            path(&hybrid)
        ]
        .into_iter())
        .is_err()
    );
}

#[test]
fn build_refuses_missing_certificates_and_existing_output() {
    let directory = tempfile::tempdir().unwrap();
    let empty = directory.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let output = directory.path().join("output");
    assert!(run(["anchors", "build", path(&empty), path(&output)].into_iter()).is_err());
    fs::write(empty.join("broken.der"), b"not a certificate").unwrap();
    assert!(run(["anchors", "build", path(&empty), path(&output)].into_iter()).is_err());
    assert!(!output.exists());
    let certificates = format!("{FIXTURES}/certificates");
    fs::create_dir(&output).unwrap();
    assert!(run(["anchors", "build", &certificates, path(&output)].into_iter()).is_err());
}

#[test]
fn key_generation_writes_a_private_seed_and_a_usable_public_key() {
    let directory = tempfile::tempdir().unwrap();
    let (seed, public_key) = (
        directory.path().join("seed"),
        directory.path().join("public"),
    );
    run(["anchors", "key", "generate", path(&seed), path(&public_key)].into_iter()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&seed).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let text = fs::read_to_string(&public_key).unwrap();
    assert_eq!(text.len(), 65);
    assert!(
        text.ends_with('\n')
            && text[..64]
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );

    // The generated key signs and verifies a directory.
    let certificates = format!("{FIXTURES}/certificates");
    let (unsigned, signed) = (
        directory.path().join("unsigned"),
        directory.path().join("signed"),
    );
    run(["anchors", "build", &certificates, path(&unsigned)].into_iter()).unwrap();
    run([
        "anchors",
        "sign",
        path(&unsigned),
        path(&signed),
        "--signing-key",
        path(&seed),
    ]
    .into_iter())
    .unwrap();
    run([
        "anchors",
        "verify",
        path(&signed),
        "--public-key",
        path(&public_key),
    ]
    .into_iter())
    .unwrap();
    assert!(
        run(["anchors", "key", "generate", path(&seed), path(&public_key)].into_iter()).is_err(),
        "no overwrite"
    );
}

#[test]
fn build_stores_identical_anchors_once_and_skips_other_files() {
    let directory = tempfile::tempdir().unwrap();
    let certificates = directory.path().join("certificates");
    fs::create_dir(&certificates).unwrap();
    let source = format!("{FIXTURES}/certificates/other-authority.der");
    fs::copy(&source, certificates.join("first.der")).unwrap();
    fs::copy(&source, certificates.join("second.der")).unwrap();
    fs::write(certificates.join("notes.txt"), b"not a certificate").unwrap();
    let signed = build_and_sign(directory.path(), path(&certificates));
    let files: Vec<_> = fs::read_dir(&signed).unwrap().collect();
    assert_eq!(files.len(), 1);
    let size = fs::metadata(files[0].as_ref().unwrap().path())
        .unwrap()
        .len();
    let one_record = fs::read(format!(
        "{FIXTURES}/signed/4b89d7c4f545f23be4f8d1d29839f590608d8e4e9f13a6e59a1a2b31330a5424"
    ))
    .unwrap()
    .len();
    assert_eq!(size as usize, one_record);
}

#[test]
fn build_refuses_more_than_eight_anchors_for_one_subject() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("output");
    let certificates = format!("{FIXTURES}/same-subject");
    let error = run(["anchors", "build", &certificates, path(&output)].into_iter())
        .unwrap_err()
        .to_string();
    assert!(error.contains("more than 8 anchors"), "{error}");
    assert!(!output.exists());
}

#[test]
fn directories_with_unexpected_content_are_refused() {
    let directory = tempfile::tempdir().unwrap();
    let key = write_public_key(directory.path(), &test_key().verifying_key());
    let signed = build_and_sign(directory.path(), &format!("{FIXTURES}/certificates"));
    let verify = |input: &Path| {
        run(["anchors", "verify", path(input), "--public-key", path(&key)].into_iter())
    };

    let empty = directory.path().join("empty");
    fs::create_dir(&empty).unwrap();
    assert!(
        verify(&empty)
            .unwrap_err()
            .to_string()
            .contains("no anchor files")
    );

    let misnamed = directory.path().join("misnamed");
    fs::create_dir(&misnamed).unwrap();
    fs::write(misnamed.join("anchor.bin"), b"x").unwrap();
    assert!(verify(&misnamed).is_err());

    fs::create_dir(signed.join("subdirectory")).unwrap();
    assert!(
        verify(&signed)
            .unwrap_err()
            .to_string()
            .contains("regular file")
    );
}

#[test]
fn public_key_files_must_hold_64_lowercase_hexadecimal_digits() {
    let directory = tempfile::tempdir().unwrap();
    let signed = build_and_sign(directory.path(), &format!("{FIXTURES}/certificates"));
    let key = directory.path().join("bad.pub");
    for content in [
        &b"\xff\xfe"[..],
        b"abcd\n",
        b"ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789\n",
    ] {
        fs::write(&key, content).unwrap();
        assert!(
            run([
                "anchors",
                "verify",
                path(&signed),
                "--public-key",
                path(&key)
            ]
            .into_iter())
            .is_err()
        );
    }
}

#[test]
fn build_refuses_a_file_above_4096_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("output");
    let certificates = format!("{FIXTURES}/large-subject");
    let error = run(["anchors", "build", &certificates, path(&output)].into_iter())
        .unwrap_err()
        .to_string();
    assert!(error.contains("exceed the limit of 4096"), "{error}");
    assert!(!output.exists());
}

#[test]
fn only_the_anchor_role_seed_signs_anchor_files() {
    let directory = tempfile::tempdir().unwrap();
    let certificates = format!("{FIXTURES}/certificates");
    let unsigned = directory.path().join("unsigned");
    run(["anchors", "build", &certificates, path(&unsigned)].into_iter()).unwrap();

    // A seed of another role has the same key bytes under the generic header.
    let generic = directory.path().join("generic.seed");
    let mut bytes = b"XILA-SEED-V1\0\x01".to_vec();
    bytes.extend_from_slice(&TEST_SEED);
    fs::write(&generic, bytes).unwrap();
    let output = directory.path().join("output");
    let error = run([
        "anchors",
        "sign",
        path(&unsigned),
        path(&output),
        "--signing-key",
        path(&generic),
    ]
    .into_iter())
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("expected XILA-TLS-ANCHOR-SEED-V1"),
        "{error}"
    );
    assert!(!output.exists());

    // A seed that `anchors key generate` wrote is refused by the other roles.
    let (seed, public_key) = (
        directory.path().join("anchors.seed"),
        directory.path().join("anchors.pub"),
    );
    run(["anchors", "key", "generate", path(&seed), path(&public_key)].into_iter()).unwrap();
    assert!(
        fs::read(&seed)
            .unwrap()
            .starts_with(b"XILA-TLS-ANCHOR-SEED-V1\0\x01")
    );
    let derived = directory.path().join("derived.pub");
    let error = run(["key", "public", path(&seed), path(&derived)].into_iter())
        .unwrap_err()
        .to_string();
    assert!(error.contains("expected XILA-SEED-V1"), "{error}");
    assert!(!derived.exists());
}

#[test]
fn output_directories_appear_complete_and_leave_no_partial_directory() {
    let directory = tempfile::tempdir().unwrap();
    build_and_sign(directory.path(), &format!("{FIXTURES}/certificates"));
    let mut names: Vec<_> = fs::read_dir(directory.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["publisher.seed", "signed", "unsigned"]);
}
