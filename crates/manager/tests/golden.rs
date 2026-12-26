//! Golden fixtures from `tests/fixtures/golden/`: run the whole device trust
//! chain (root, index, entry, package key, manifest signature, file inventory,
//! rotation) over the host-signed bytes, then reject one-byte changes.

use core::assert_matches;
use xila_package_manager::trust::{
    self, PolicyFloor, SignedRotation, TrustedRoot, check_listed, package_key, verify_rotation,
};
use xila_package_manifest::{
    ENTRY_DOMAIN, INDEX_DOMAIN, ROOT_DOMAIN, ROTATION_DOMAIN, SIGNED_DOMAIN, decode, decode_sha256,
};
use xila_package_verification::{ContentVerifier, SuitePublicKey};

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
const MANIFEST: &[u8] = include_bytes!("../../../tests/fixtures/golden/manifest.json");
const MANIFEST_SIGNATURE: &[u8] = include_bytes!("../../../tests/fixtures/golden/manifest.sig");
const PAYLOAD: &[u8] = include_bytes!("../../../tests/fixtures/golden/executables/clock.wasm");
const ARCHIVE: &[u8] = include_bytes!("../../../tests/fixtures/golden/clock.xpk");

const ROOT_PIN: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-root.pub");
const PACKAGE_KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-package.pub");
const NEXT_KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-next.pub");

const ENTRY_PATH: &str = "packages/dev/xila/clock/0.1.0.json";
const ROTATION_PATH: &str = "rotations/dev/xila/clock/2.json";
/// A time between the index version and its expiry.
const NOW: u64 = 1_801_000_000;

fn public_key(bytes: &[u8]) -> SuitePublicKey {
    let key = SuitePublicKey::from_bytes(bytes).unwrap();
    key.validate().unwrap();
    key
}

#[test]
fn golden_trust_chain_verifies_end_to_end() {
    // Root: the pinned key signs root.json, which lists the repository key.
    let pin = public_key(ROOT_PIN);
    let trusted =
        TrustedRoot::bootstrap(ROOT, ROOT_SIGNATURE, &[pin], 0, PolicyFloor::default()).unwrap();

    // Index: a repository key signs index.json; it is not expired at NOW.
    let index = trusted
        .verify_index(INDEX, INDEX_SIGNATURE, 0, Some(NOW))
        .unwrap();

    // Entry and rotation: listed in the index with their exact hash and size,
    // then signed by a repository key.
    check_listed(&index, ENTRY_PATH, ENTRY).unwrap();
    check_listed(&index, ROTATION_PATH, ROTATION).unwrap();
    let entry = trusted.verify_entry(ENTRY, ENTRY_SIGNATURE).unwrap();
    assert_eq!(entry.name, "dev.xila.clock");
    assert_eq!(entry.version, "0.1.0");

    // The entry pins the archive and the package key that must sign it.
    assert_eq!(entry.archive.size, ARCHIVE.len() as u64);
    let mut hasher = xila_package_verification::Sha256Verifier::new();
    hasher.update(ARCHIVE).unwrap();
    assert_eq!(
        decode_sha256(&entry.archive.sha256).unwrap(),
        hasher.finalize().unwrap()
    );
    let key = package_key(&entry).unwrap();
    assert_eq!(key, public_key(PACKAGE_KEY));

    // Package manifest: the pinned package key signs the exact manifest bytes,
    // and the signed inventory covers every payload file.
    key.verify_document(SIGNED_DOMAIN, MANIFEST, MANIFEST_SIGNATURE)
        .unwrap();
    let manifest = decode(MANIFEST).unwrap();
    entry.check_manifest(&manifest).unwrap();
    assert_eq!(manifest.files.len(), 1);
    let file = &manifest.files[0];
    assert_eq!(file.path, "executables/clock.wasm");
    let mut verifier =
        ContentVerifier::new(file.size, decode_sha256(&file.sha256).unwrap()).unwrap();
    verifier.update(PAYLOAD).unwrap();
    verifier.verify().unwrap();

    // Rotation: the previous package key signs the record to generation 2.
    let installed = entry.package_key.clone();
    let signed = SignedRotation {
        bytes: ROTATION,
        signature: ROTATION_SIGNATURE,
    };
    let next = verify_rotation("dev.xila.clock", &installed, signed).unwrap();
    assert_eq!(next.generation, 2);
    assert_eq!(next.public_key_bytes().unwrap(), public_key(NEXT_KEY));
    trusted
        .verify_key_continuity("dev.xila.clock", &installed, &next, &[signed])
        .unwrap();
}

#[cfg(feature = "fleet")]
#[test]
fn golden_fleet_list_verifies_and_pins_the_archive() {
    const LIST: &[u8] = include_bytes!("../../../tests/fixtures/golden/fleet/1/north.list");
    const KEY: &[u8] = include_bytes!("../../../tests/fixtures/golden/test-fleet.pub");
    let key = xila_package_manifest::PackageKey::new(1, &public_key(KEY)).unwrap();
    let fleet = xila_package_manager::fleet::Fleet {
        name: "com.example.greenhouses",
        group: "north",
        key: &key,
    };
    let list = fleet.verify_list(LIST, None).unwrap();
    let entry = xila_package_manifest::decode_registry_entry(ENTRY).unwrap();
    let package = list.packages().next().unwrap();
    assert_eq!(package.name, entry.name);
    assert_eq!(package.version, entry.version);
    assert_eq!(package.archive_sha256, entry.archive.sha256);
}

#[test]
fn one_byte_change_breaks_the_chain() {
    let pin = public_key(ROOT_PIN);
    let mut changed = ROOT.to_vec();
    let last = changed.len() - 2;
    changed[last] ^= 1;
    assert!(matches!(
        TrustedRoot::bootstrap(&changed, ROOT_SIGNATURE, &[pin], 0, PolicyFloor::default()),
        Err(trust::Error::InvalidSignature)
    ));

    let trusted =
        TrustedRoot::bootstrap(ROOT, ROOT_SIGNATURE, &[pin], 0, PolicyFloor::default()).unwrap();

    let mut changed = INDEX.to_vec();
    changed[10] ^= 1;
    assert_matches!(
        trusted.verify_index(&changed, INDEX_SIGNATURE, 0, Some(NOW)),
        Err(trust::Error::InvalidSignature)
    );

    let mut changed = ENTRY.to_vec();
    changed[20] ^= 1;
    assert_matches!(
        trusted.verify_entry(&changed, ENTRY_SIGNATURE),
        Err(trust::Error::InvalidSignature)
    );

    let key = public_key(PACKAGE_KEY);
    let mut changed = MANIFEST.to_vec();
    let last = changed.len() - 2;
    changed[last] ^= 1;
    assert!(
        key.verify_document(SIGNED_DOMAIN, &changed, MANIFEST_SIGNATURE)
            .is_err()
    );

    let mut changed = ROTATION.to_vec();
    changed[15] ^= 1;
    assert_matches!(
        verify_rotation(
            "dev.xila.clock",
            &xila_package_manifest::PackageKey::new(1, &key).unwrap(),
            SignedRotation {
                bytes: &changed,
                signature: ROTATION_SIGNATURE,
            }
        ),
        Err(trust::Error::InvalidSignature)
    );

    // A changed payload no longer matches the signed inventory.
    let manifest = decode(MANIFEST).unwrap();
    let file = &manifest.files[0];
    let mut payload = PAYLOAD.to_vec();
    payload[3] ^= 1;
    let mut verifier =
        ContentVerifier::new(file.size, decode_sha256(&file.sha256).unwrap()).unwrap();
    assert!(verifier.update(&payload).is_ok());
    assert!(verifier.verify().is_err());
}

#[test]
fn domains_match_the_manifest_constants() {
    // The manager verifies with the manifest crate's domains; pin them here so
    // a change to a domain constant fails loudly instead of passing silently.
    assert_eq!(ROOT_DOMAIN, b"XILA-REGISTRY-ROOT-V3\0");
    assert_eq!(INDEX_DOMAIN, b"XILA-REGISTRY-INDEX-V3\0");
    assert_eq!(ENTRY_DOMAIN, b"XILA-REGISTRY-ENTRY-V5\0");
    assert_eq!(ROTATION_DOMAIN, b"XILA-PACKAGE-KEY-ROTATION-V2\0");
    assert_eq!(SIGNED_DOMAIN, b"XILA-PACKAGE-MANIFEST-V2\0");
    #[cfg(feature = "fleet")]
    assert_eq!(
        xila_package_manifest::FLEET_LIST_DOMAIN,
        b"XILA-FLEET-LIST-V1\0"
    );
    #[cfg(feature = "fleet")]
    assert_eq!(
        xila_package_manifest::FLEET_KEY_ROTATION_DOMAIN,
        b"XILA-FLEET-KEY-ROTATION-V1\0"
    );
}
