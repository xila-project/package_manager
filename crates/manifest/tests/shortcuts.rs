use xila_package_manifest::{
    Error, FORMAT_VERSION, Manifest, ManifestFile, XilaVersion, decode, encode,
};

fn manifest(shortcuts: &[(&str, u64)]) -> Manifest {
    let file = |path: &str, size| ManifestFile {
        path: path.into(),
        size,
        sha256: "a".repeat(64),
    };
    Manifest {
        schema: None,
        format_version: FORMAT_VERSION,
        name: "example.xila.clock".into(),
        version: "1.0.0".into(),
        target: "wasm32-wasip1".into(),
        xila_version: XilaVersion::new(0, 1),
        capabilities: vec![],
        files: core::iter::once(file("executables/clock.wasm", 1))
            .chain(shortcuts.iter().map(|&(path, size)| file(path, size)))
            .collect(),
        metadata: None,
    }
}

#[test]
fn accepts_zero_or_several_shortcuts() {
    for files in [
        &[][..],
        &[
            ("shortcuts/Main.json", 2048),
            ("shortcuts/clock-24h.json", 1),
        ],
    ] {
        let manifest = manifest(files);
        let encoded = encode(&manifest).unwrap();
        assert_eq!(decode(encoded.as_bytes()), Ok(manifest));
    }
}

#[test]
fn rejects_invalid_shortcut_inventory() {
    let long_path = format!("shortcuts/{}.json", "a".repeat(85));
    for (files, expected) in [
        (&[("shortcut.json", 1)][..], Error::InvalidPath),
        (&[("shortcuts", 1)][..], Error::InvalidPath),
        (&[("shortcuts/.hidden.json", 1)][..], Error::InvalidPath),
        (&[("shortcuts/clock.JSON", 1)][..], Error::InvalidPath),
        (
            &[("shortcuts/nested/clock.json", 1)][..],
            Error::InvalidPath,
        ),
        (&[(long_path.as_str(), 1)][..], Error::InvalidPath),
        (
            &[("shortcuts/Main.json", 1), ("shortcuts/main.json", 1)][..],
            Error::DuplicatePath,
        ),
        (&[("shortcuts/main.json", 2049)][..], Error::InvalidSize),
    ] {
        let manifest = manifest(files);
        let encoded = miniserde::json::to_string(&manifest);
        assert_eq!(
            decode(encoded.as_bytes()),
            Err(expected.clone()),
            "{files:?}"
        );
        assert_eq!(encode(&manifest), Err(expected), "{files:?}");
    }
}
