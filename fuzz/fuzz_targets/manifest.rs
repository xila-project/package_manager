#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_package_manifest as manifest;

// Manifest parsing: decode (bounded miniserde JSON plus structural
// validation), the encode -> decode round-trip, and the indexed manifest,
// which must accept exactly the canonical documents that decode accepts.
fuzz_target!(|data: &[u8]| {
    let indexed = manifest::IndexedManifest::decode(data.to_vec());
    match manifest::decode(data) {
        Ok(parsed) if manifest::require_canonical(&parsed, data).is_ok() => {
            let indexed = indexed.expect("indexed manifest rejects a canonical manifest");
            assert_eq!(indexed.to_manifest(), Ok(parsed));
            assert_eq!(indexed.bytes(), data);
        }
        _ => assert!(indexed.is_err(), "indexed manifest accepts a rejected manifest"),
    }
    if let Ok(parsed) = manifest::decode(data) {
        // A decoded manifest re-encodes and decodes to the same value.
        if let Ok(encoded) = manifest::encode(&parsed) {
            assert_eq!(
                manifest::decode(encoded.as_bytes()).as_ref(),
                Ok(&parsed),
                "manifest round-trip mismatch"
            );
        }
        // Building the signed message from the exact stored bytes never
        // fails on input that decoded successfully.
        let key = manifest::SuitePublicKey::from_ed25519(&[42; 32]);
        assert!(key.document(manifest::SIGNED_DOMAIN, data).is_ok());
    }
});
