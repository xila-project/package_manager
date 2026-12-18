#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_firmware_manifest::{BODY_LENGTH, Manifest};

fuzz_target!(|bytes: &[u8]| {
    let Some(body) = bytes.first_chunk::<BODY_LENGTH>() else {
        return;
    };
    if let Ok(manifest) = Manifest::parse(body) {
        assert_eq!(&manifest.encode(), body);
        let rebuilt = Manifest::new(
            manifest.board(),
            manifest.layout_revision,
            manifest.security_version,
            manifest.version,
            manifest.image_size,
            manifest.image_sha256,
        );
        assert_eq!(rebuilt, Ok(manifest));
    }
});
