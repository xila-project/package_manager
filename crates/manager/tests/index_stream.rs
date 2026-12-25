//! Reading of the registry index, with throwaway keys.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::LazyLock,
};

use ed25519_dalek::{Signer, SigningKey};
use xila_package_manager::trust::{Error, PolicyFloor, TrustedRoot};
use xila_package_manifest::{
    INDEX_DOMAIN, INDEX_FORMAT_VERSION, INDEX_SCHEMA_URL, Index, IndexFile, NamedKey, ROOT_DOMAIN,
    Root, SuitePolicy, SuitePublicKey, TRUST_FORMAT_VERSION, encode_index, encode_public_key,
    encode_root, signed_message,
};

thread_local! {
    /// The allocations that still succeed on this thread, without a limit if `None`.
    static ALLOWED: Cell<Option<usize>> = const { Cell::new(None) };
}

/// Fails on request, as an allocator does when the memory is used up.
struct LimitedAllocator;

fn refuse() -> bool {
    ALLOWED
        .try_with(|allowed| match allowed.get() {
            Some(0) => true,
            Some(count) => {
                allowed.set(Some(count - 1));
                false
            }
            None => false,
        })
        .unwrap_or(false)
}

unsafe impl GlobalAlloc for LimitedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refuse() {
            return core::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if refuse() {
            return core::ptr::null_mut();
        }
        unsafe { System.realloc(pointer, layout, size) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: LimitedAllocator = LimitedAllocator;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public_key(seed: u8) -> SuitePublicKey {
    SuitePublicKey::from_ed25519(&key(seed).verifying_key().to_bytes())
}

fn named(id: &str, seed: u8) -> NamedKey {
    NamedKey {
        id: id.into(),
        public_key: encode_public_key(&public_key(seed)),
    }
}

fn sign(seed: u8, domain: &[u8], bytes: &[u8]) -> Vec<u8> {
    let message = signed_message(domain, &public_key(seed), bytes).unwrap();
    [&[1][..], &key(seed).sign(&message).to_bytes()].concat()
}

/// A root with the repository keys of the given seeds.
fn trusted(repository_keys: &[u8]) -> TrustedRoot {
    let root = encode_root(&Root {
        schema: None,
        format_version: TRUST_FORMAT_VERSION,
        firmware_keys: vec![],
        root_policy: SuitePolicy::Ed25519,
        repository_policy: SuitePolicy::Ed25519,
        package_policy: SuitePolicy::Ed25519,
        version: 1,
        root_keys: vec![named("root", 1)],
        repository_keys: repository_keys
            .iter()
            .map(|&seed| named(&format!("repository-{seed}"), seed))
            .collect(),
    })
    .unwrap();
    TrustedRoot::bootstrap(
        root.as_bytes(),
        &sign(1, ROOT_DOMAIN, root.as_bytes()),
        &[public_key(1)],
        0,
        PolicyFloor::default(),
    )
    .unwrap()
}

fn file(path: &str, withdrawn: Option<&str>) -> IndexFile {
    IndexFile {
        path: path.into(),
        sha256: "a".repeat(64),
        size: 10,
        withdrawn: withdrawn.map(Into::into),
    }
}

fn index() -> Index {
    let mut files = vec![
        file("packages/dev/xila/clock/0.9.0.json", None),
        file("packages/dev/xila/clock/0.10.0.json", None),
        file("packages/dev/xila/clock/0.11.0.json", Some("unsafe parser")),
        file("packages/dev/xila/clock/1.0.0-rc.1.json", None),
        file("packages/dev/xila/clock/face/2.0.0.json", None),
        file("packages/dev/xila/clocks/1.0.0+a.json", None),
        file("packages/dev/xila/clocks/1.0.0+b.json", None),
        file("packages/dev/xila/early/0.1.0-alpha.1.json", None),
        file("packages/dev/xila/early/0.1.0-alpha.2.json", None),
        file("packages/dev/xila/gone/1.0.0.json", Some("removed")),
        file("rotations/dev/xila/clock/2.json", None),
        file("rotations/dev/xila/notes/2.json", None),
    ];
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Index {
        schema: Some(INDEX_SCHEMA_URL.into()),
        format_version: INDEX_FORMAT_VERSION,
        version: 100,
        expires: 200,
        files,
    }
}

/// The index and its signature by the key 2.
fn signed() -> (Vec<u8>, Vec<u8>) {
    let bytes = encode_index(&index()).unwrap().into_bytes();
    let signature = sign(2, INDEX_DOMAIN, &bytes);
    (bytes, signature)
}

/// The root with the repository key 2. It is slow to check, so once is enough.
static TRUSTED: LazyLock<TrustedRoot> = LazyLock::new(|| trusted(&[2]));

#[test]
fn a_full_memory_is_an_error() {
    let (bytes, signature) = signed();
    let trusted = &*TRUSTED;
    let run = |allowed| {
        ALLOWED.set(Some(allowed));
        let result = trusted.verify_index(&bytes, &signature, 0, None);
        ALLOWED.set(None);
        result
    };
    // Each allocation fails one time, and none of them stops the program.
    let sufficient = (0..1000).find(|&allowed| match run(allowed) {
        Ok(_) => true,
        Err(error) => {
            assert_eq!(error, Error::OutOfMemory);
            false
        }
    });
    assert!(sufficient.unwrap() > index().files.len());
}
