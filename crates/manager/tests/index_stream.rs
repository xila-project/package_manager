//! Reading of the registry index as a stream, with throwaway keys.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::LazyLock,
};

use ed25519_dalek::{Signer, SigningKey};
use xila_package_manager::{
    index::Wanted,
    trust::{Error, PolicyFloor, TrustedRoot},
};
use xila_package_manifest::{
    self as manifest, INDEX_DOMAIN, INDEX_FORMAT_VERSION, INDEX_SCHEMA_URL, Index, IndexFile,
    MAX_INDEX_BYTES, NamedKey, ROOT_DOMAIN, Root, SuitePolicy, SuitePublicKey,
    TRUST_FORMAT_VERSION, encode_index, encode_public_key, encode_root, index_packages,
    index_versions, signed_message,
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

fn read(bytes: &[u8], signature: &[u8], wanted: Wanted, chunk: usize) -> Result<Index, Error> {
    let mut reader = TRUSTED.read_index(bytes.len(), signature, wanted, usize::MAX)?;
    bytes.chunks(chunk).for_each(|chunk| reader.update(chunk));
    reader.finish(0, None)
}

#[test]
fn reads_chunks_of_each_size() {
    let mut expected = index();
    expected.files.drain(1..10);
    let bytes = encode_index(&expected).unwrap().into_bytes();
    let signature = sign(2, INDEX_DOMAIN, &bytes);
    expected.schema = None;
    for chunk in 1..=bytes.len() {
        let read = read(&bytes, &signature, Wanted::Everything, chunk);
        assert_eq!(read.as_ref(), Ok(&expected), "chunk of {chunk} bytes");
    }
    // Empty chunks change nothing.
    let mut reader = TRUSTED
        .read_index(bytes.len(), &signature, Wanted::Everything, usize::MAX)
        .unwrap();
    for byte in &bytes {
        reader.update(&[]);
        reader.update(&[*byte]);
    }
    assert_eq!(reader.finish(0, None), Ok(expected));
}

#[test]
fn refuses_another_length() {
    let (bytes, signature) = signed();
    let read = |length: usize, sent: &[u8]| {
        let mut reader = TRUSTED
            .read_index(length, &signature, Wanted::Everything, usize::MAX)
            .unwrap();
        sent.chunks(7).for_each(|chunk| reader.update(chunk));
        reader.finish(0, None).err()
    };
    let refused = Some(Error::InvalidSignature);
    // A stream that stops, at each position.
    for length in 0..bytes.len() {
        assert_eq!(read(bytes.len(), &bytes[..length]), refused);
    }
    // More bytes than announced, also when the first ones are the document.
    let longer = [&bytes[..], b"\n"].concat();
    assert_eq!(read(bytes.len(), &longer), refused);
    assert_eq!(read(bytes.len(), &bytes.repeat(2)), refused);
    // Another announced length, with and without the bytes for it.
    assert_eq!(read(bytes.len() + 1, &bytes), refused);
    assert_eq!(read(bytes.len() + 1, &longer), refused);
    assert_eq!(read(bytes.len() - 1, &bytes[..bytes.len() - 1]), refused);
    assert_eq!(read(0, b""), refused);
    assert_eq!(read(bytes.len(), &bytes), None);
}

#[test]
fn refuses_an_index_above_the_limit_before_the_download() {
    let (_, signature) = signed();
    let start = |length| {
        TRUSTED
            .read_index(length, &signature, Wanted::Everything, usize::MAX)
            .err()
    };
    assert_eq!(start(MAX_INDEX_BYTES), None);
    let too_large = Some(Error::Metadata(manifest::Error::TooLarge));
    assert_eq!(start(MAX_INDEX_BYTES + 1), too_large);
    assert_eq!(start(usize::MAX), too_large);
}

#[test]
fn checks_the_signature_before_the_content() {
    let (bytes, signature) = signed();
    let everything = Wanted::Everything;
    // Each wrong document gives the same error as a wrong signature alone.
    for position in (0..bytes.len()).step_by(17) {
        let mut altered = bytes.clone();
        altered[position] ^= 1;
        assert_eq!(
            read(&altered, &signature, everything, 64),
            Err(Error::InvalidSignature)
        );
    }
    for wrong in [
        sign(3, INDEX_DOMAIN, &bytes),
        sign(2, manifest::ENTRY_DOMAIN, &bytes),
    ] {
        assert_eq!(
            read(&bytes, &wrong, everything, 64),
            Err(Error::InvalidSignature)
        );
    }
    // The version and the expiry of a document that is not authentic say nothing.
    let mut reader = trusted(&[3])
        .read_index(bytes.len(), &signature, everything, usize::MAX)
        .unwrap();
    reader.update(&bytes);
    assert_eq!(
        reader.finish(101, Some(200)).err(),
        Some(Error::InvalidSignature)
    );

    // Signed, but wrong: the content error is visible.
    let text = String::from_utf8(bytes).unwrap();
    let clock = "packages/dev/xila/clock/0.9.0.json";
    for (from, to, error) in [
        // Wrong order, and the same path two times.
        (clock, "packages/dev/xila/clock/0.1.0.json", "order"),
        (clock, "packages/dev/xila/clock/0.10.0.json", "order"),
        ("\"version\":100", "\"version\":200", "order"),
        ("\"format_version\":3", "\"format_version\":2", "form"),
        ("\"files\":[", "\"files\":[ ", "form"),
    ] {
        assert!(text.contains(from));
        let text = text.replacen(from, to, 1);
        let signature = sign(2, INDEX_DOMAIN, text.as_bytes());
        let error = match error {
            "order" => manifest::Error::InvalidIndex,
            _ => manifest::Error::NoncanonicalDocument,
        };
        assert_eq!(
            read(text.as_bytes(), &signature, everything, 64),
            Err(Error::Metadata(error)),
            "{to}"
        );
        assert!(
            TRUSTED
                .verify_index(text.as_bytes(), &signature, 0, None)
                .is_err()
        );
    }
    // Signed with extra bytes, and signed but cut.
    for text in [format!("{text}\n"), text[..text.len() - 1].into()] {
        let signature = sign(2, INDEX_DOMAIN, text.as_bytes());
        assert_eq!(
            read(text.as_bytes(), &signature, everything, 64),
            Err(Error::Metadata(manifest::Error::NoncanonicalDocument))
        );
    }
}

#[test]
fn refuses_signatures_of_other_suites() {
    let (bytes, signature) = signed();
    let start = |signature: &[u8]| {
        TRUSTED
            .read_index(bytes.len(), signature, Wanted::Everything, usize::MAX)
            .err()
    };
    let mut unknown = signature.clone();
    for suite in [0, 2, 4, 6, 255] {
        unknown[0] = suite;
        assert_eq!(start(&unknown), Some(Error::UnsupportedSuite), "{suite}");
    }
    // A known suite that no repository key has.
    let mut hybrid = vec![5];
    hybrid.resize(1 + 64 + 7856, 0);
    assert_eq!(start(&hybrid), Some(Error::InvalidSignature));
    let longer = [&signature[..], b"x"].concat();
    for wrong in [&[], &signature[..64], &longer[..]] {
        assert!(start(wrong).is_some());
    }
    // A scalar that is above the order of the curve.
    let mut wrong = signature.clone();
    wrong[33..].fill(255);
    assert_eq!(start(&wrong), Some(Error::InvalidSignature));
    assert_eq!(start(&signature), None);
}

#[test]
fn accepts_each_repository_key() {
    let (bytes, _) = signed();
    for seed in [2, 3, 4] {
        let signature = sign(seed, INDEX_DOMAIN, &bytes);
        let trusted = trusted(&[2, 3]);
        let mut reader = trusted
            .read_index(bytes.len(), &signature, Wanted::Everything, usize::MAX)
            .unwrap();
        reader.update(&bytes);
        assert_eq!(reader.finish(0, None).is_ok(), seed != 4);
    }
}

#[test]
fn refuses_a_rollback_and_an_expired_index() {
    let (bytes, signature) = signed();
    let read = |minimum_version, now| {
        let mut reader = TRUSTED
            .read_index(bytes.len(), &signature, Wanted::Packages(&[]), usize::MAX)
            .unwrap();
        reader.update(&bytes);
        reader.finish(minimum_version, now)
    };
    assert_eq!(read(100, Some(199)).map(|index| index.version), Ok(100));
    assert_eq!(read(101, None), Err(Error::Rollback));
    assert_eq!(read(101, Some(200)), Err(Error::Rollback));
    assert_eq!(read(100, Some(200)), Err(Error::Expired));
}

#[test]
fn keeps_only_the_wanted_packages() {
    let (bytes, signature) = signed();
    let paths = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|&name| name.into()).collect();
        let index = read(&bytes, &signature, Wanted::Packages(&names), 64).unwrap();
        assert_eq!((index.version, index.expires), (100, 200));
        let paths: Vec<String> = index.files.into_iter().map(|file| file.path).collect();
        paths
    };
    // Withdrawn versions, prereleases and rotations are kept. A longer name,
    // or a name below this one, is another package.
    assert_eq!(
        paths(&["dev.xila.clock"]),
        [
            "packages/dev/xila/clock/0.10.0.json",
            "packages/dev/xila/clock/0.11.0.json",
            "packages/dev/xila/clock/0.9.0.json",
            "packages/dev/xila/clock/1.0.0-rc.1.json",
            "rotations/dev/xila/clock/2.json",
        ]
    );
    assert_eq!(
        paths(&["dev.xila.gone", "dev.xila.notes"]),
        [
            "packages/dev/xila/gone/1.0.0.json",
            "rotations/dev/xila/notes/2.json",
        ]
    );
    let others: [&[&str]; 4] = [&[], &["dev.xila"], &["dev/xila/clock"], &[""]];
    for none in others {
        assert!(paths(none).is_empty(), "{none:?}");
    }
}

/// The newest version of each package, from an index with all records.
fn newest(index: &Index, query: &str) -> Vec<(String, String)> {
    let query = query.to_ascii_lowercase();
    index_packages(index)
        .into_iter()
        .filter(|name| name.to_ascii_lowercase().contains(&query))
        .map(|name| {
            let releases = index_versions(index, &name, false);
            let all = index_versions(index, &name, true);
            let version = releases.first().or(all.first()).unwrap().to_string();
            (name, version)
        })
        .collect()
}

#[test]
fn a_search_keeps_the_newest_versions() {
    let (bytes, signature) = signed();
    for query in [
        "", "clock", "CLOCK", "xila.c", "k.f", "early", "gone", "dev/x", "zz",
    ] {
        let index = read(&bytes, &signature, Wanted::Search(query), 64).unwrap();
        let expected = newest(&self::index(), query);
        assert_eq!(index.files.len(), expected.len(), "{query}");
        assert_eq!(newest(&index, query), expected, "{query}");
    }
    let versions = newest(&self::index(), "");
    assert_eq!(
        versions
            .iter()
            .map(|(_, version)| version.as_str())
            .collect::<Vec<_>>(),
        ["0.10.0", "2.0.0", "1.0.0+a", "0.1.0-alpha.2"]
    );
}

#[test]
fn a_search_finds_a_version_before_another_package() {
    let mut index = index();
    index.files = ["1.0.0", "1a/3.0.0", "2.0.0"]
        .map(|name| file(&format!("packages/dev/xila/clock/{name}.json"), None))
        .into();
    let bytes = encode_index(&index).unwrap().into_bytes();
    let signature = sign(2, INDEX_DOMAIN, &bytes);
    let found = read(&bytes, &signature, Wanted::Search("clock"), 64).unwrap();
    assert_eq!(found.files, index.files[1..]);
}

/// The limit counts what the reader keeps, before the signature check.
#[test]
fn a_package_with_too_many_versions_is_an_error() {
    let mut index = index();
    index.files = (100..400)
        .map(|version| file(&format!("packages/dev/xila/clock/0.{version}.0.json"), None))
        .collect();
    let bytes = encode_index(&index).unwrap().into_bytes();
    let signature = sign(2, INDEX_DOMAIN, &bytes);
    let names = ["dev.xila.clock".to_string()];
    let read = |signature: &[u8], wanted, limit| {
        let mut reader = TRUSTED
            .read_index(bytes.len(), signature, wanted, limit)
            .unwrap();
        reader.update(&bytes);
        reader.finish(0, None).map(|index| index.files.len())
    };
    let record = size_of::<IndexFile>() + index.files[0].path.len() + 64;
    let wanted = Wanted::Packages(&names);
    assert_eq!(read(&signature, wanted, 300 * record), Ok(300));
    assert_eq!(
        read(&signature, wanted, 300 * record - 1),
        Err(Error::OutOfMemory)
    );
    // A search keeps one version, and gives back the bytes of the older ones.
    assert_eq!(read(&signature, Wanted::Search(""), record), Ok(1));
    // A record that nobody wants needs nothing.
    assert_eq!(read(&signature, Wanted::Packages(&[]), 0), Ok(0));
    // A wrong signature hides the reason.
    let wrong = sign(3, INDEX_DOMAIN, &bytes);
    assert_eq!(read(&wrong, wanted, 0), Err(Error::InvalidSignature));
}

#[test]
fn a_full_memory_is_an_error() {
    let (bytes, signature) = signed();
    let trusted = &*TRUSTED;
    let run = |allowed| {
        ALLOWED.set(Some(allowed));
        let result = trusted
            .read_index(bytes.len(), &signature, Wanted::Everything, usize::MAX)
            .and_then(|mut reader| {
                bytes.chunks(64).for_each(|chunk| reader.update(chunk));
                reader.finish(0, None)
            });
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
