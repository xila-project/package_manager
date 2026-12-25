#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_package_manager::fleet::{Fleet, first_list};
use xila_package_manifest::{PackageKey, SuitePublicKey, decode_fleet_list, encode_fleet_list};

// The complete input is a document for the decoder, and a file (signature, then
// document) for the verifier. The key is the one of the `make_seeds` example.
fuzz_target!(|data: &[u8]| {
    if let Ok(list) = decode_fleet_list(data) {
        let encoded = encode_fleet_list(&list).unwrap();
        assert_eq!(encoded.as_bytes(), data);
    }
    let signing = ed25519_dalek::SigningKey::from_bytes(&[5_u8; 32]);
    let public_key = SuitePublicKey::from_ed25519(signing.verifying_key().as_bytes());
    let key = PackageKey::new(1, &public_key).unwrap();
    let fleet = Fleet {
        name: "example.xila.seeds",
        group: "north",
        key: &key,
    };
    let _ = first_list(fleet.name, fleet.group, &public_key, data);
    if let Ok(list) = fleet.verify_list(data, None) {
        // A list is always at its own floor.
        let floor = fleet.floor(data.to_vec()).unwrap();
        assert_eq!(fleet.verify_list(data, Some(&floor)).as_ref(), Ok(&list));
    }
});
