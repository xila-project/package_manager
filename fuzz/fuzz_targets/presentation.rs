#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_package_manifest::{decode_presentation, encode_presentation};

fuzz_target!(|data: &[u8]| {
    if let Ok(presentation) = decode_presentation(data) {
        let encoded = encode_presentation(&presentation).unwrap();
        assert_eq!(encoded.as_bytes(), data);
    }
});
