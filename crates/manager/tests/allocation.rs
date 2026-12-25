//! The registry signature checks make no heap allocation: each document is
//! fed to Ed25519 in parts, and trusted keys are expanded on the stack.
//! Only decoding an authenticated document allocates. The index is the
//! exception: its reader keeps the hash state and the wanted records.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use ed25519_dalek::{Signer, SigningKey};
use xila_package_manager::index::Wanted;
use xila_package_manager::trust::{self, PolicyFloor, SignedRotation, TrustedRoot};
use xila_package_manifest::{
    self as manifest, ENTRY_DOMAIN, INDEX_DOMAIN, INDEX_FORMAT_VERSION, INDEX_SCHEMA_URL, Index,
    IndexFile, NamedKey, PackageKey, ROOT_DOMAIN, ROOT_SCHEMA_URL, Root, TRUST_FORMAT_VERSION,
    encode_public_key, signed_message,
};

thread_local! {
    static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
}

struct CountingAllocator;

fn count() {
    let _ = ALLOCATIONS.try_with(|counter| {
        if let Some(value) = counter.get() {
            counter.set(Some(value + 1));
        }
    });
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(pointer, layout, size) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn allocations(f: impl FnOnce()) -> usize {
    ALLOCATIONS.with(|counter| counter.set(Some(0)));
    f();
    ALLOCATIONS.with(|counter| counter.take()).unwrap()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn named(id: &str, key: &SigningKey) -> NamedKey {
    NamedKey {
        id: id.into(),
        public_key: encode_public_key(&xila_package_manifest::SuitePublicKey::from_ed25519(
            &key.verifying_key().to_bytes(),
        )),
    }
}

fn sign(key: &SigningKey, domain: &[u8], bytes: &[u8]) -> Vec<u8> {
    [
        &[1][..],
        &key.sign(
            &signed_message(
                domain,
                &xila_package_manifest::SuitePublicKey::from_ed25519(
                    &key.verifying_key().to_bytes(),
                ),
                bytes,
            )
            .unwrap(),
        )
        .to_bytes(),
    ]
    .concat()
}

fn pin(generation: u32, seed: u8) -> PackageKey {
    PackageKey::new(
        generation,
        &xila_package_manifest::SuitePublicKey::from_ed25519(&key(seed).verifying_key().to_bytes()),
    )
    .unwrap()
}

#[test]
fn signature_checks_do_not_allocate() {
    let root = manifest::encode_root(&Root {
        schema: Some(ROOT_SCHEMA_URL.into()),
        format_version: TRUST_FORMAT_VERSION,
        firmware_keys: vec![],
        root_policy: xila_package_manifest::SuitePolicy::Ed25519,
        repository_policy: xila_package_manifest::SuitePolicy::Ed25519,
        package_policy: xila_package_manifest::SuitePolicy::Ed25519,
        version: 1,
        root_keys: vec![named("root", &key(1))],
        repository_keys: vec![named("repository", &key(2))],
    })
    .unwrap();
    let pinned = [xila_package_manifest::SuitePublicKey::from_ed25519(
        &key(1).verifying_key().to_bytes(),
    )];
    let trusted = TrustedRoot::bootstrap(
        root.as_bytes(),
        &sign(&key(1), ROOT_DOMAIN, root.as_bytes()),
        &pinned,
        0,
        PolicyFloor::default(),
    )
    .unwrap();
    let index = manifest::encode_index(&Index {
        schema: Some(INDEX_SCHEMA_URL.into()),
        format_version: INDEX_FORMAT_VERSION,
        version: 1,
        expires: 2,
        files: vec![IndexFile {
            path: "packages/dev/xila/clock/1.0.0.json".into(),
            sha256: "a".repeat(64),
            size: 1,
            withdrawn: None,
        }],
    })
    .unwrap();
    let rotation = manifest::encode_rotation(&manifest::Rotation {
        schema: None,
        format_version: manifest::ROTATION_FORMAT_VERSION,
        name: "dev.xila.clock".into(),
        generation: 2,
        previous_key: pin(1, 3).public_key,
        new_key: pin(2, 4).public_key,
    })
    .unwrap();
    // Valid signatures made for another document kind: every check runs the
    // complete Ed25519 verification and then rejects the document.
    let index_signature = sign(&key(2), ENTRY_DOMAIN, index.as_bytes());
    let entry_signature = sign(&key(2), INDEX_DOMAIN, index.as_bytes());
    let root_signature = sign(&key(1), INDEX_DOMAIN, root.as_bytes());
    // Signed by the current key, but for the entry domain, not the rotation one.
    let rotation_signature = sign(&key(3), ENTRY_DOMAIN, rotation.as_bytes());
    let current = pin(1, 3);
    let decoded = manifest::decode_index(index.as_bytes()).unwrap();

    let count = allocations(|| {
        assert!(
            TrustedRoot::bootstrap(
                root.as_bytes(),
                &root_signature,
                &pinned,
                0,
                PolicyFloor::default()
            )
            .is_err()
        );
        assert!(trusted.update(root.as_bytes(), &root_signature).is_err());
        assert!(
            trusted
                .verify_entry(index.as_bytes(), &entry_signature)
                .is_err()
        );
        assert!(
            trust::verify_rotation(
                "dev.xila.clock",
                &current,
                SignedRotation {
                    bytes: rotation.as_bytes(),
                    signature: &rotation_signature,
                },
            )
            .is_err()
        );
        assert!(trust::check_listed(&decoded, "packages/dev/xila/clock/1.0.0.json", b"x").is_err());
    });
    assert_eq!(count, 0);

    // One allocation for the hash state. A record that nobody wants adds none.
    let count = allocations(|| {
        let mut reader = trusted
            .read_index(index.len(), &index_signature, Wanted::Packages(&[]), 0)
            .unwrap();
        reader.update(index.as_bytes());
        assert!(reader.finish(0, None).is_err());
    });
    assert_eq!(count, 1);
}
