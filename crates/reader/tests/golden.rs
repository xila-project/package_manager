//! Golden fixture from `tests/fixtures/golden/clock.xpk`: the streaming
//! verifier (the exact code the on-device installer runs) must accept the
//! host-signed archive under the pinned package key and reject any change.

use xila_package_manifest::{FORMAT_VERSION, IndexedManifest, MANIFEST_PATH, SIGNATURE_PATH};
use xila_package_reader::{Error, StreamingVerifier};
use xila_package_verification::SuitePublicKey;

const ARCHIVE: &[u8] = include_bytes!("../../../tests/fixtures/golden/clock.xpk");
const PACKAGE_KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-package.pub");
const MANIFEST: &[u8] = include_bytes!("../../../tests/fixtures/golden/manifest.json");

fn key() -> SuitePublicKey {
    let key = SuitePublicKey::from_bytes(PACKAGE_KEY).unwrap();
    key.validate().unwrap();
    key
}

fn verify(archive: &[u8]) -> Result<IndexedManifest, Error> {
    assert_eq!(archive.len() % 512, 0);
    let key = key();
    let mut verifier = StreamingVerifier::new(Some(&key));
    for block in archive.chunks(512) {
        verifier.push(block.try_into().unwrap()).unwrap();
    }
    verifier.finish()
}

fn rejected(archive: &[u8]) -> bool {
    let key = key();
    let mut verifier = StreamingVerifier::new(Some(&key));
    for block in archive.chunks(512) {
        if verifier.push(block.try_into().unwrap()).is_err() {
            return true;
        }
    }
    verifier.finish().is_err()
}

#[test]
fn golden_archive_verifies_in_512_byte_blocks() {
    let manifest = verify(ARCHIVE).unwrap();
    assert_eq!(manifest.format_version(), FORMAT_VERSION);
    assert_eq!(manifest.name(), "dev.xila.clock");
    assert_eq!(manifest.file_count(), 1);
    assert_eq!(manifest.file(0).unwrap().path, "executables/clock.wasm");
    // The manifest entry of the archive is the checked-in signed manifest.
    assert_eq!(manifest.bytes(), MANIFEST);
    assert!(ARCHIVE.windows(MANIFEST.len()).any(|w| w == MANIFEST));
    assert!(
        ARCHIVE
            .windows(MANIFEST_PATH.len())
            .any(|w| w == MANIFEST_PATH.as_bytes())
    );
    assert!(
        ARCHIVE
            .windows(SIGNATURE_PATH.len())
            .any(|w| w == SIGNATURE_PATH.as_bytes())
    );
}

#[test]
fn one_byte_change_in_the_archive_is_rejected() {
    // Inside the manifest: the signature check fails.
    let mut changed = ARCHIVE.to_vec();
    let offset = changed
        .windows(MANIFEST.len())
        .position(|w| w == MANIFEST)
        .unwrap();
    changed[offset + MANIFEST.len() / 2] ^= 1;
    assert!(rejected(&changed), "a changed manifest byte was accepted");

    // Inside the payload: the file hash check fails.
    let mut changed = ARCHIVE.to_vec();
    let last = changed.len() - 512;
    changed[last] ^= 1;
    assert!(rejected(&changed), "a changed payload byte was accepted");
}
