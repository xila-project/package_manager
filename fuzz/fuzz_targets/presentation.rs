#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_package_manifest::{decode_presentation, encode_presentation};

fuzz_target!(|data: &[u8]| {
    if let Ok(presentation) = decode_presentation(data) {
        let Ok(encoded) = encode_presentation(&presentation) else {
            return;
        };
        assert_eq!(
            decode_presentation(encoded.as_bytes()).as_ref(),
            Ok(&presentation)
        );
    }
});
