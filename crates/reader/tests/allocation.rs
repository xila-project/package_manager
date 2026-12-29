use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use ed25519_dalek::{Signer, SigningKey};
use xila_package_bundle::{FileHasher, signing_message};
use xila_package_manifest::{
    FORMAT_VERSION, IndexedManifest, MAX_FILES, Manifest, SCHEMA_URL, XilaVersion,
};
use xila_package_reader::{Error, StreamingVerifier};
use xila_package_verification::SuitePublicKey;
use xila_package_writer::{SourceFile, write_package};

thread_local! {
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static LIVE_BYTES: Cell<isize> = const { Cell::new(0) };
    static PEAK_BYTES: Cell<usize> = const { Cell::new(0) };
}

struct TrackingAllocator;

fn record_alloc(size: usize) {
    TRACKING.with(|active| {
        if active.get() {
            LIVE_BYTES.with(|live| {
                let next = live.get() + size as isize;
                live.set(next);
                if next > 0 {
                    PEAK_BYTES.with(|peak| {
                        let next_unsigned = next as usize;
                        if next_unsigned > peak.get() {
                            peak.set(next_unsigned);
                        }
                    });
                }
            });
        }
    });
}

fn record_dealloc(size: usize) {
    TRACKING.with(|active| {
        if active.get() {
            LIVE_BYTES.with(|live| {
                live.set(live.get() - size as isize);
            });
        }
    });
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            record_alloc(layout.size());
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            record_alloc(layout.size());
        }
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let next = unsafe { System.realloc(pointer, layout, new_size) };
        if !next.is_null() {
            record_dealloc(layout.size());
            record_alloc(new_size);
        }
        next
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        record_dealloc(layout.size());
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

struct HeapMeasurement {
    before_authentication_bytes: usize,
    payload_phase_bytes: usize,
    peak_bytes: usize,
    end_bytes: usize,
}

fn live_bytes() -> usize {
    LIVE_BYTES.with(|live| live.get().max(0) as usize)
}

fn large_manifest_archive(sign: bool) -> (Vec<u8>, SuitePublicKey, usize, usize) {
    let payload_bytes = vec![0x5a_u8; 4096];
    let mut paths = Vec::with_capacity(MAX_FILES);
    let mut files = Vec::with_capacity(MAX_FILES);

    let file_padding = "a".repeat(78);
    for index in 0..MAX_FILES {
        let path = if index == 0 {
            "executables/application.wasm".to_string()
        } else {
            format!("resources/{file_padding}_{index:03}.bin")
        };
        assert!(path.len() <= 99);
        let mut hasher = FileHasher::new(&path).unwrap();
        hasher.update(&payload_bytes).unwrap();
        files.push(hasher.finish().unwrap());
        paths.push(path);
    }

    let manifest = Manifest {
        schema: Some(SCHEMA_URL.to_string()),
        format_version: FORMAT_VERSION,
        name: "example.xila.large-manifest-benchmark".into(),
        version: "1.0.0".into(),
        target: "wasm32-wasip1".into(),
        xila_version: XilaVersion::new(0, 1),
        capabilities: vec![],
        files,
        metadata: None,
    };

    let private = SigningKey::from_bytes(&[9_u8; 32]);
    let public =
        xila_package_manifest::SuitePublicKey::from_ed25519(&private.verifying_key().to_bytes());
    let json = xila_package_manifest::encode(&manifest).unwrap();
    let manifest_length = json.len();
    let signature = [
        &[1][..],
        &private
            .sign(&signing_message(json.as_bytes(), &public).unwrap())
            .to_bytes(),
    ]
    .concat();

    let sources: Vec<SourceFile<'_>> = paths
        .iter()
        .map(|path| SourceFile {
            path: path.as_str(),
            bytes: payload_bytes.as_slice(),
        })
        .collect();

    let mut archive = Vec::new();
    write_package(
        &mut archive,
        &manifest,
        &sources,
        sign.then_some(signature.as_slice()),
    )
    .unwrap();

    let manifest_blocks = 1 + json.len().div_ceil(512);
    let signature_blocks = if sign { 2 } else { 0 };
    let first_payload_block = manifest_blocks + signature_blocks;

    (archive, public, manifest_length, first_payload_block)
}

fn measure_streaming(
    archive: &[u8],
    trusted: Option<&SuitePublicKey>,
    first_payload_block: usize,
) -> (HeapMeasurement, IndexedManifest) {
    LIVE_BYTES.with(|live| live.set(0));
    PEAK_BYTES.with(|peak| peak.set(0));
    TRACKING.with(|active| active.set(true));

    let mut verifier = StreamingVerifier::new(trusted);
    let mut before_authentication_bytes = 0;
    let mut payload_phase_bytes = 0;

    for (block_index, chunk) in archive.as_chunks::<512>().0.iter().enumerate() {
        if block_index == first_payload_block {
            before_authentication_bytes = live_bytes();
        }
        verifier.push(chunk).unwrap();
        if block_index == first_payload_block {
            payload_phase_bytes = live_bytes();
        }
    }

    let end_bytes = live_bytes();
    let peak_bytes = PEAK_BYTES.with(Cell::get);
    let manifest = verifier.finish().unwrap();

    TRACKING.with(|active| active.set(false));

    (
        HeapMeasurement {
            before_authentication_bytes,
            payload_phase_bytes,
            peak_bytes,
            end_bytes,
        },
        manifest,
    )
}

/// Heap that the verifier may hold beyond the manifest bytes: the fields
/// other than the inventory, one decoded inventory entry and six bytes for
/// each file. Measured: 1297 bytes for 128 files on `i686-unknown-linux-gnu`.
const OVERHEAD_BYTES: usize = 1024 + 8 * MAX_FILES;

/// Before the manifest was indexed over its bytes, the verifier held the
/// manifest bytes and a decoded copy of the inventory. For the 128-file
/// fixture (25312 bytes of manifest) the peak was 50299 bytes and the payload
/// phase held 24667 bytes (`i686-unknown-linux-gnu`).
#[test]
fn streaming_verifier_holds_one_copy_of_the_signed_manifest() {
    let (archive, public, manifest_length, first_payload_block) = large_manifest_archive(true);
    let (measurement, manifest) = measure_streaming(&archive, Some(&public), first_payload_block);

    assert_eq!(manifest.file_count(), MAX_FILES);
    assert_eq!(manifest.bytes().len(), manifest_length);

    let limit = manifest_length + OVERHEAD_BYTES;
    assert!(
        measurement.peak_bytes <= limit,
        "peak heap {} exceeds the manifest ({manifest_length}) plus {OVERHEAD_BYTES} bytes",
        measurement.peak_bytes,
    );
    assert!(measurement.before_authentication_bytes <= limit);
    assert!(measurement.payload_phase_bytes <= limit);
    assert!(measurement.end_bytes <= limit);
}

#[test]
fn streaming_verifier_holds_one_copy_of_the_unsigned_manifest() {
    let (archive, _, manifest_length, first_payload_block) = large_manifest_archive(false);
    let (measurement, manifest) = measure_streaming(&archive, None, first_payload_block);

    assert_eq!(manifest.file_count(), MAX_FILES);
    assert_eq!(manifest.bytes().len(), manifest_length);
    assert!(
        measurement.peak_bytes <= manifest_length + OVERHEAD_BYTES,
        "peak heap {} exceeds the manifest ({manifest_length}) plus {OVERHEAD_BYTES} bytes",
        measurement.peak_bytes,
    );
    assert!(measurement.payload_phase_bytes <= manifest_length + OVERHEAD_BYTES);
}

#[test]
fn an_invalid_signature_poisons_the_verifier() {
    let (archive, public, _, first_payload_block) = large_manifest_archive(true);
    let mut tampered = archive.clone();
    // Flip a byte in the signature block (immediately before first_payload_block).
    tampered[(first_payload_block - 1) * 512 + 1] ^= 1;
    let mut verifier = StreamingVerifier::new(Some(&public));
    let mut error = None;
    for chunk in tampered.as_chunks::<512>().0 {
        if let Err(err) = verifier.push(chunk) {
            error = Some(err);
            break;
        }
    }
    assert_eq!(error, Some(Error::InvalidSignature));
    assert_eq!(verifier.push(&[0; 512]), Err(Error::InvalidArchive));
}

/// The size of the signature entry is not authenticated.
#[test]
fn a_refused_signature_reserves_no_memory() {
    let (archive, public, manifest_length, first_payload_block) = large_manifest_archive(true);
    let header = (first_payload_block - 2) * 512;
    for (suite, size) in [
        // A known suite with another size.
        (1, 60_000),
        // A correct size for a suite that is not the one of the trusted key.
        (3, 7857),
        (5, 7921),
        (9, 60_000),
    ] {
        let mut changed = archive.clone();
        changed[header + 124..header + 136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        changed[header + 148..header + 156].fill(b' ');
        let checksum: u32 = changed[header..header + 512]
            .iter()
            .copied()
            .map(u32::from)
            .sum();
        changed[header + 148..header + 156]
            .copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        changed[header + 512] = suite;

        LIVE_BYTES.with(|live| live.set(0));
        PEAK_BYTES.with(|peak| peak.set(0));
        TRACKING.with(|active| active.set(true));
        let mut verifier = StreamingVerifier::new(Some(&public));
        let mut blocks = changed.as_chunks::<512>().0.iter();
        let error = blocks.find_map(|block| verifier.push(block).err());
        TRACKING.with(|active| active.set(false));

        let expected = if suite == 9 {
            Error::UnsupportedSuite
        } else {
            Error::InvalidSignature
        };
        assert_eq!(error, Some(expected), "{suite}");
        // The refusal comes with the first block of the signature.
        assert_eq!(changed.len() / 512 - blocks.len(), first_payload_block);
        let peak = PEAK_BYTES.with(Cell::get);
        assert!(peak <= manifest_length + OVERHEAD_BYTES, "{suite}: {peak}");
    }
}
