#![no_main]

use ed25519_dalek::{Signer, SigningKey};
use libfuzzer_sys::fuzz_target;
use xila_package_manager::{
    fleet::{Fleet, first_list},
    trust::SignedRotation,
};
use xila_package_manifest::{
    FLEET_LIST_DOMAIN, PackageKey, SuitePublicKey, decode_fleet_list, encode_fleet_list,
    signed_message,
};

/// The parser of the device accepts exactly the documents of the decoder. The
/// signature is made here, because each change of a signed file breaks it.
fn compare_parser(signing: &SigningKey, public_key: &SuitePublicKey, fleet: &Fleet, data: &[u8]) {
    let message = signed_message(FLEET_LIST_DOMAIN, public_key, data).unwrap();
    let file = [&[1][..], &signing.sign(&message).to_bytes(), data].concat();
    let expected = decode_fleet_list(data).ok().filter(|list| {
        list.fleet == fleet.name
            && list.group == fleet.group
            && list.key_generation == fleet.key.generation
    });
    // `floor` makes the same checks without a decoded list.
    assert_eq!(fleet.floor(file.clone()).is_ok(), expected.is_some());
    assert_eq!(fleet.verify_list(&file, None).ok(), expected);
}

// The complete input is a document for the two decoders, a file (signature, then
// document) for the verifier, and a signed record for the change of the key. The
// key is the one of the `make_seeds` example.
fuzz_target!(|data: &[u8]| {
    if let Ok(list) = decode_fleet_list(data) {
        let encoded = encode_fleet_list(&list).unwrap();
        assert_eq!(encoded.as_bytes(), data);
    }
    let signing = SigningKey::from_bytes(&[5_u8; 32]);
    let public_key = SuitePublicKey::from_ed25519(signing.verifying_key().as_bytes());
    let key = PackageKey::new(1, &public_key).unwrap();
    let fleet = Fleet {
        name: "example.xila.seeds",
        group: "north",
        key: &key,
    };
    compare_parser(&signing, &public_key, &fleet, data);
    if let Some((signature, bytes)) = data.split_at_checked(65) {
        let _ = fleet.next_key(SignedRotation { bytes, signature });
    }
    let _ = first_list(fleet.name, fleet.group, &public_key, data);
    if let Ok(list) = fleet.verify_list(data, None) {
        // A list is always at its own floor.
        let floor = fleet.floor(data.to_vec()).unwrap();
        assert_eq!(fleet.verify_list(data, Some(&floor)).as_ref(), Ok(&list));
    }
});
