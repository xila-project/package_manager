//! Only one decoded fleet list is in memory at a time. The check of a new list
//! against the saved one does not need more memory than the check without it.
//!
//! The test prints the heap use. For the values of a 32-bit device, build it
//! for `wasm32-wasip1`.
#![cfg(feature = "fleet")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use ed25519_dalek::{Signer, SigningKey};
use xila_package_manager::fleet::{Fleet, MAX_LIST_FILE_BYTES};
use xila_package_manifest::{
    FLEET_LIST_DOMAIN, FLEET_LIST_FORMAT_VERSION, FleetList, FleetPackage, FleetRegistry,
    PackageKey, SuitePublicKey, encode_fleet_list, signed_message,
};

thread_local! {
    /// The live and the highest number of heap bytes of this thread.
    static HEAP: Cell<(isize, isize)> = const { Cell::new((0, 0)) };
}

struct MeasuringAllocator;

fn change(size: isize) {
    let _ = HEAP.try_with(|heap| {
        let (live, peak) = heap.get();
        heap.set((live + size, peak.max(live + size)));
    });
}

unsafe impl GlobalAlloc for MeasuringAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        change(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        change(-(layout.size() as isize));
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: MeasuringAllocator = MeasuringAllocator;

/// Run `f` and return its result, the live bytes after it and the peak, both
/// relative to the live bytes before it.
fn measure<T>(f: impl FnOnce() -> T) -> (T, isize, isize) {
    let (before, _) = HEAP.get();
    HEAP.set((before, before));
    let value = f();
    let (live, peak) = HEAP.get();
    (value, live - before, peak - before)
}

fn file(signing: &SigningKey, key: &SuitePublicKey, version: u64, packages: usize) -> Vec<u8> {
    let document = encode_fleet_list(&FleetList {
        format_version: FLEET_LIST_FORMAT_VERSION,
        fleet: "com.example.greenhouses".into(),
        group: "north".into(),
        key_generation: 1,
        version,
        registries: vec![FleetRegistry {
            url: "https://registry.example.com".into(),
            packages: (0..packages)
                .map(|index| FleetPackage {
                    name: format!("com.example.package-{index:04}"),
                    version: "1.4.0".into(),
                    archive_sha256: "a".repeat(64),
                })
                .collect(),
        }],
        remove: vec![],
    })
    .unwrap();
    let message = signed_message(FLEET_LIST_DOMAIN, key, document.as_bytes()).unwrap();
    [
        &[1][..],
        &signing.sign(&message).to_bytes(),
        document.as_bytes(),
    ]
    .concat()
}

#[test]
fn only_one_decoded_list_is_in_memory() {
    let signing = SigningKey::from_bytes(&[7; 32]);
    let public_key = SuitePublicKey::from_ed25519(&signing.verifying_key().to_bytes());
    let key = PackageKey::new(1, &public_key).unwrap();
    let fleet = Fleet {
        name: "com.example.greenhouses",
        group: "north",
        key: &key,
    };
    for packages in [10, 28] {
        let saved = file(&signing, &public_key, 12, packages);
        let length = saved.len() as isize;
        assert!(saved.len() <= MAX_LIST_FILE_BYTES);
        let (floor, live, floor_peak) = measure(|| fleet.floor(saved).unwrap());
        // The function releases the decoded list and the file of the caller.
        assert_eq!(live, -length);

        let next = file(&signing, &public_key, 13, packages);
        let (list, decoded, peak) = measure(|| fleet.verify_list(&next, Some(&floor)).unwrap());
        drop(list);
        let (_, _, without_floor) = measure(|| fleet.verify_list(&next, None).unwrap());
        assert_eq!(peak, without_floor);
        println!(
            "{packages} packages: file {length}, decoded {decoded}, highest heap use above the \
             file {peak} for the new list and {floor_peak} for the saved list"
        );
    }
}
