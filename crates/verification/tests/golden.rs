//! Golden fixtures from `tests/fixtures/golden/`: the `no_std` verifier must
//! accept the host-signed bytes and reject any one-byte change.
//!
//! The domain constants are spelled out here on purpose: this crate cannot
//! depend on `xila-package-manifest`, so the literals double as an independent
//! check of the domains documented in `documentation/signed-data.md`.

#![cfg(feature = "ed25519")]

use xila_package_verification::{Error, SuitePublicKey};

const ROOT_DOMAIN: &[u8] = b"XILA-REGISTRY-ROOT-V3\0";
const INDEX_DOMAIN: &[u8] = b"XILA-REGISTRY-INDEX-V3\0";
const ENTRY_DOMAIN: &[u8] = b"XILA-REGISTRY-ENTRY-V5\0";
const FLEET_LIST_DOMAIN: &[u8] = b"XILA-FLEET-LIST-V1\0";
const ROTATION_DOMAIN: &[u8] = b"XILA-PACKAGE-KEY-ROTATION-V2\0";
const SIGNED_DOMAIN: &[u8] = b"XILA-PACKAGE-MANIFEST-V2\0";

const ROOT: &[u8] = include_bytes!("../../../tests/fixtures/golden/root.json");
const ROOT_SIGNATURE: &[u8] = include_bytes!("../../../tests/fixtures/golden/root.json.sig");
const INDEX: &[u8] = include_bytes!("../../../tests/fixtures/golden/index.json");
const INDEX_SIGNATURE: &[u8] = include_bytes!("../../../tests/fixtures/golden/index.json.sig");
const ENTRY: &[u8] =
    include_bytes!("../../../tests/fixtures/golden/packages/dev/xila/clock/0.1.0.json");
const ENTRY_SIGNATURE: &[u8] =
    include_bytes!("../../../tests/fixtures/golden/packages/dev/xila/clock/0.1.0.json.sig");
const ROTATION: &[u8] =
    include_bytes!("../../../tests/fixtures/golden/rotations/dev/xila/clock/2.json");
const ROTATION_SIGNATURE: &[u8] =
    include_bytes!("../../../tests/fixtures/golden/rotations/dev/xila/clock/2.json.sig");
/// The signature comes first in the file of a fleet list.
const FLEET_LIST: (&[u8], &[u8]) =
    include_bytes!("../../../tests/fixtures/golden/fleet/1/north.list").split_at(65);
const MANIFEST: &[u8] = include_bytes!("../../../tests/fixtures/golden/manifest.json");
const MANIFEST_SIGNATURE: &[u8] = include_bytes!("../../../tests/fixtures/golden/manifest.sig");

const ROOT_KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-root.pub");
const REPOSITORY_KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-repository.pub");
const FLEET_KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-fleet.pub");
const PACKAGE_KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-package.pub");

/// (domain, document, public key, signature) of one golden fixture.
type Case = (&'static [u8], &'static [u8], &'static [u8], &'static [u8]);

fn load_key(bytes: &[u8]) -> SuitePublicKey {
    let key = SuitePublicKey::from_bytes(bytes).unwrap();
    key.validate().unwrap();
    key
}

#[test]
fn signed_message_is_domain_key_length_and_document() {
    let key = load_key(PACKAGE_KEY);
    let document = key.document(SIGNED_DOMAIN, MANIFEST).unwrap();
    let parts = document.parts();
    assert_eq!(parts[0], SIGNED_DOMAIN);
    assert_eq!(parts[1], key.as_bytes());
    assert_eq!(parts[2], (MANIFEST.len() as u32).to_le_bytes());
    assert_eq!(parts[3], MANIFEST);
}

#[test]
fn golden_documents_verify_under_their_key_and_domain() {
    let cases: [Case; 6] = [
        (ROOT_DOMAIN, ROOT, ROOT_KEY, ROOT_SIGNATURE),
        (INDEX_DOMAIN, INDEX, REPOSITORY_KEY, INDEX_SIGNATURE),
        (ENTRY_DOMAIN, ENTRY, REPOSITORY_KEY, ENTRY_SIGNATURE),
        (FLEET_LIST_DOMAIN, FLEET_LIST.1, FLEET_KEY, FLEET_LIST.0),
        (ROTATION_DOMAIN, ROTATION, PACKAGE_KEY, ROTATION_SIGNATURE),
        (SIGNED_DOMAIN, MANIFEST, PACKAGE_KEY, MANIFEST_SIGNATURE),
    ];
    for (domain, document, key, signature) in cases {
        load_key(key)
            .verify_document(domain, document, signature)
            .unwrap();
        // A signature for one kind never verifies as another.
        for (other_domain, _, _, _) in cases {
            if other_domain != domain {
                assert!(
                    load_key(key)
                        .verify_document(other_domain, document, signature)
                        .is_err()
                );
            }
        }
    }
}

#[test]
fn one_byte_change_in_document_or_signature_is_rejected() {
    let cases: [Case; 6] = [
        (ROOT_DOMAIN, ROOT, ROOT_KEY, ROOT_SIGNATURE),
        (INDEX_DOMAIN, INDEX, REPOSITORY_KEY, INDEX_SIGNATURE),
        (ENTRY_DOMAIN, ENTRY, REPOSITORY_KEY, ENTRY_SIGNATURE),
        (FLEET_LIST_DOMAIN, FLEET_LIST.1, FLEET_KEY, FLEET_LIST.0),
        (ROTATION_DOMAIN, ROTATION, PACKAGE_KEY, ROTATION_SIGNATURE),
        (SIGNED_DOMAIN, MANIFEST, PACKAGE_KEY, MANIFEST_SIGNATURE),
    ];
    for (domain, document, key, signature) in cases {
        let key = load_key(key);
        for offset in [0, document.len() / 2, document.len() - 1] {
            let mut changed = document.to_vec();
            changed[offset] ^= 1;
            assert_eq!(
                key.verify_document(domain, &changed, signature),
                Err(Error::InvalidSignature),
                "document byte {offset}"
            );
        }
        for offset in [1, 32, signature.len() - 1] {
            let mut changed = signature.to_vec();
            changed[offset] ^= 1;
            assert!(
                key.verify_document(domain, document, &changed).is_err(),
                "signature byte {offset}"
            );
        }
    }
}
