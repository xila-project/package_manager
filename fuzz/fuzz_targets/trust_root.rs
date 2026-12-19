#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_package_manifest as manifest;
use xila_package_manifest::decode_root;

// root.json parsing and its round-trip, including the base64 key decoding of
// every listed key.
fuzz_target!(|data: &[u8]| {
    if let Ok(root) = decode_root(data) {
        if let Ok(encoded) = manifest::encode_root(&root) {
            assert_eq!(
                decode_root(encoded.as_bytes()).as_ref(),
                Ok(&root),
                "root round-trip mismatch"
            );
        }
        for key in root
            .root_keys
            .iter()
            .chain(&root.repository_keys)
            .chain(&root.firmware_keys)
        {
            if let Ok(bytes) = key.public_key_bytes() {
                let _ = bytes.validate();
                assert!(bytes.document(manifest::ROOT_DOMAIN, data).is_ok());
            }
        }
    }
});
