#![no_main]

use std::sync::LazyLock;

use ed25519_dalek::{Signer, SigningKey};
use libfuzzer_sys::fuzz_target;
use xila_package_manager::index::Wanted;
use xila_package_manager::trust::{PolicyFloor, TrustedRoot};
use xila_package_manifest as manifest;
use xila_package_manifest::trust::valid_listed_path;
use xila_package_manifest::{
    decode_index, index_packages, index_versions, index_withdrawn_versions,
};

fn key(seed: u8) -> (SigningKey, manifest::SuitePublicKey) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let public = manifest::SuitePublicKey::from_ed25519(&key.verifying_key().to_bytes());
    (key, public)
}

fn sign(seed: u8, domain: &[u8], bytes: &[u8]) -> Vec<u8> {
    let (key, public) = key(seed);
    let message = manifest::signed_message(domain, &public, bytes).unwrap();
    [&[1][..], &key.sign(&message).to_bytes()].concat()
}

/// A root whose repository key is the throwaway key 2.
static TRUSTED: LazyLock<TrustedRoot> = LazyLock::new(|| {
    let named = |id: &str, seed| manifest::NamedKey {
        id: id.into(),
        public_key: manifest::encode_public_key(&key(seed).1),
    };
    let root = manifest::encode_root(&manifest::Root {
        schema: None,
        format_version: manifest::TRUST_FORMAT_VERSION,
        firmware_keys: vec![],
        root_policy: manifest::SuitePolicy::Ed25519,
        repository_policy: manifest::SuitePolicy::Ed25519,
        package_policy: manifest::SuitePolicy::Ed25519,
        version: 1,
        root_keys: vec![named("root", 1)],
        repository_keys: vec![named("repository", 2)],
    })
    .unwrap();
    let signature = sign(1, manifest::ROOT_DOMAIN, root.as_bytes());
    let floor = PolicyFloor::default();
    TrustedRoot::bootstrap(root.as_bytes(), &signature, &[key(1).1], 0, floor).unwrap()
});

/// The reader of a stream accepts each canonical valid document. It can accept
/// more, but it must read the same values as the JSON decoder.
fn compare_stream(data: &[u8]) {
    let signature = sign(2, manifest::INDEX_DOMAIN, data);
    let (start, end) = data.split_at(
        data.first()
            .map_or(0, |&byte| data.len() * usize::from(byte) / 256),
    );
    let mut reader = TRUSTED
        .read_index(data.len(), &signature, Wanted::Everything, usize::MAX)
        .unwrap();
    reader.update(start);
    reader.update(end);
    let read = reader.finish(0, None).ok();
    if let Ok(mut index) = decode_index(data) {
        assert!(read.is_some() || manifest::require_canonical(&index, data).is_err());
        if read.is_some() {
            index.schema = None;
            assert_eq!(read, Some(index));
        }
    }
}

// index.json parsing and its round-trip, plus the lookups run on a decoded
// index (binary search, listed-path validation, package and version listing).
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = valid_listed_path(text);
    }
    if data.len() <= manifest::MAX_INDEX_BYTES {
        compare_stream(data);
    }
    if let Ok(index) = decode_index(data) {
        if let Ok(encoded) = manifest::encode_index(&index) {
            assert_eq!(
                decode_index(encoded.as_bytes()).as_ref(),
                Ok(&index),
                "index round-trip mismatch"
            );
        }
        for file in &index.files {
            assert_eq!(index.file(&file.path), Some(file));
            assert!(valid_listed_path(&file.path));
            if let Some(reason) = &file.withdrawn {
                assert!(manifest::valid_withdrawal_reason(reason));
            }
        }
        assert!(index.file("root.json").is_none());
        let _ = index_packages(&index);
        let _ = index_withdrawn_versions(&index, "dev.xila.clock").count();
        let _ = index_versions(&index, "dev.xila.clock", true);
        let _ = index_versions(&index, "dev.xila.clock", false);
    }
});
