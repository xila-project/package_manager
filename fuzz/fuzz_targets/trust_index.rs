#![no_main]

use libfuzzer_sys::fuzz_target;
use xila_package_manager::index::{
    BucketReader, PackageIndexReader, Wanted, bucket, read_bucket, read_package_index,
};
use xila_package_manifest::{
    self as manifest, Bucket, PackageLine, XilaVersion, decode_index, decode_package_line,
    decode_version_line,
};
use xila_package_verification::Sha256Verifier;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256Verifier::new();
    hasher.update(bytes).unwrap();
    hasher
        .finalize()
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// index.json parsing and its round-trip, the line decoders, and the stream
// readers of bucket files and package indexes. The readers get the real
// digest of the input, so the fuzzer reaches the line handling behind the
// digest check.
fuzz_target!(|data: &[u8]| {
    if let Ok(index) = decode_index(data) {
        if let Ok(encoded) = manifest::encode_index(&index) {
            assert_eq!(
                decode_index(encoded.as_bytes()).as_ref(),
                Ok(&index),
                "index round-trip mismatch"
            );
        }
        let (number, _) = bucket(&index, "dev.xila.clock").unwrap();
        assert!(number < index.buckets.len());
    }
    for line in data.split(|&byte| byte == b'\n') {
        if let Ok(package) = decode_package_line(line) {
            if let Ok(encoded) = manifest::encode_package_line(&package) {
                let line = encoded.strip_suffix('\n').unwrap().as_bytes();
                assert_eq!(decode_package_line(line), Ok(package));
            }
        }
        if let Ok(version) = decode_version_line(line) {
            if let Ok(encoded) = manifest::encode_version_line(&version) {
                let line = encoded.strip_suffix('\n').unwrap().as_bytes();
                assert_eq!(decode_version_line(line), Ok(version));
            }
        }
    }

    let listed = Bucket {
        sha256: sha256_hex(data),
        size: data.len() as u64,
    };
    let mut reader = BucketReader::new(&listed, "dev.xila.clock").unwrap();
    let streamed = data
        .chunks(7)
        .try_for_each(|chunk| reader.update(chunk))
        .and_then(|()| reader.finish());
    if let Ok(packages) = read_bucket(&listed, data) {
        let expected = packages
            .into_iter()
            .find(|package| package.name == "dev.xila.clock");
        assert_eq!(streamed, Ok(expected), "stream and host readers differ");
    }

    let package = PackageLine {
        name: "dev.xila.clock".into(),
        sha256: listed.sha256,
        size: listed.size,
    };
    let _ = read_package_index(&package, data);
    for wanted in [
        Wanted::Version("0.1.0"),
        Wanted::Newest {
            target: "wasm32-wasip1",
            running: XilaVersion::new(0, 1),
        },
    ] {
        let mut reader = PackageIndexReader::new(&package, wanted).unwrap();
        let _ = data
            .chunks(7)
            .try_for_each(|chunk| reader.update(chunk))
            .and_then(|()| reader.finish());
    }
});
