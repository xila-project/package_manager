//! Bounded-memory reading of the split registry index.
//!
//! `index.json` fixes the digest of each bucket file, a bucket file the digest
//! of each package index and a package index the digest of each registry
//! entry (`documentation/registry-split-index.md`). A device holds
//! `index.json` in memory and reads the two other files as streams with
//! [`BucketReader`] and [`PackageIndexReader`]: one line buffer, one SHA-256
//! state and one kept record, whatever the size of the file.
//!
//! A reader gives its record only from `finish`, after the size and the
//! digest of the whole file are checked. Nothing read before that is trusted.

use alloc::{string::String, vec::Vec};
use core::fmt::Write;

use xila_package_manifest::{
    self as manifest, Bucket, Index, MAX_INDEX_BUCKETS, MAX_INDEX_LINE_BYTES, MAX_LISTING_BYTES,
    PackageLine, SemanticVersion, VersionLine, XilaVersion, bucket_number, bucket_path,
    decode_package_line, decode_sha256, decode_version_line, encode_package_line,
    encode_version_line, package_index_path,
};
use xila_package_verification::{ContentVerifier, Sha256Verifier};

use crate::trust::{Error, Result};

fn digest(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut hasher = Sha256Verifier::new();
    hasher.update(bytes).map_err(|_| Error::NotListed)?;
    hasher.finalize().map_err(|_| Error::NotListed)
}

/// Number and digest record of the bucket file that lists `name`. `index`
/// must come from [`crate::trust::TrustedRoot::verify_index`].
pub fn bucket<'a>(index: &'a Index, name: &str) -> Result<(usize, &'a Bucket)> {
    let number = bucket_number(digest(name.as_bytes())?[0], index.buckets.len());
    let bucket = index.buckets.get(number).ok_or(Error::NotListed)?;
    Ok((number, bucket))
}

/// Splits a stream into lines while it checks the size and the SHA-256 of
/// the whole stream.
pub struct Lines {
    verifier: ContentVerifier,
    line: [u8; MAX_INDEX_LINE_BYTES],
    length: usize,
}

impl Lines {
    /// Expect a file of exactly `size` bytes with the digest `sha256`.
    pub fn new(sha256: &str, size: u64) -> Result<Self> {
        let digest = decode_sha256(sha256).map_err(|_| Error::NotListed)?;
        Ok(Self {
            verifier: ContentVerifier::new(size, digest).map_err(|_| Error::NotListed)?,
            line: [0; MAX_INDEX_LINE_BYTES],
            length: 0,
        })
    }

    /// Feed the next bytes. `line` receives each complete line without its
    /// line feed. More bytes than the expected size are an error.
    pub fn update(
        &mut self,
        chunk: &[u8],
        mut line: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.verifier.update(chunk).map_err(|_| Error::NotListed)?;
        for &byte in chunk {
            if byte == b'\n' {
                line(&self.line[..self.length])?;
                self.length = 0;
            } else {
                *self
                    .line
                    .get_mut(self.length)
                    .ok_or(Error::Metadata(manifest::Error::TooLarge))? = byte;
                self.length += 1;
            }
        }
        Ok(())
    }

    /// Check the size and the digest. A last line without a line feed is an
    /// error.
    pub fn finish(self) -> Result<()> {
        if self.length != 0 {
            return Err(Error::Metadata(manifest::Error::InvalidIndex));
        }
        self.verifier.verify().map_err(|_| Error::NotListed)
    }
}

/// Finds the package index of one package in a bucket file.
pub struct BucketReader<'a> {
    lines: Lines,
    name: &'a str,
    found: Option<PackageLine>,
}

impl<'a> BucketReader<'a> {
    /// `bucket` is the record that [`bucket`] returns for `name`.
    pub fn new(bucket: &Bucket, name: &'a str) -> Result<Self> {
        Ok(Self {
            lines: Lines::new(&bucket.sha256, bucket.size)?,
            name,
            found: None,
        })
    }

    pub fn update(&mut self, chunk: &[u8]) -> Result<()> {
        let (name, found) = (self.name, &mut self.found);
        self.lines.update(chunk, |line| {
            let line = decode_package_line(line)?;
            if line.name == name {
                *found = Some(line);
            }
            Ok(())
        })
    }

    /// The record of the package, or `None` when the registry does not have
    /// the package.
    pub fn finish(self) -> Result<Option<PackageLine>> {
        self.lines.finish()?;
        Ok(self.found)
    }
}

/// Which version a [`PackageIndexReader`] keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted<'a> {
    /// Exactly this version.
    Version(&'a str),
    /// The newest release (no prerelease) that a device with this target and
    /// this running Xila version can install.
    Newest {
        target: &'a str,
        running: XilaVersion,
    },
}

impl Wanted<'_> {
    fn prefers(&self, line: &VersionLine, kept: Option<&VersionLine>) -> bool {
        match *self {
            Self::Version(version) => line.version == version,
            Self::Newest { target, running } => {
                let release = |version| {
                    SemanticVersion::parse(version).filter(|parsed| parsed.prerelease.is_none())
                };
                manifest::target_compatible(&line.target, target)
                    && manifest::compatible(line.xila_version, running)
                    && release(&line.version).is_some_and(|version| {
                        kept.and_then(|kept| release(&kept.version))
                            .is_none_or(|kept| version > kept)
                    })
            }
        }
    }
}

/// Selects one version in a package index.
pub struct PackageIndexReader<'a> {
    lines: Lines,
    wanted: Wanted<'a>,
    found: Option<VersionLine>,
}

impl<'a> PackageIndexReader<'a> {
    /// `package` is the record that [`BucketReader::finish`] returned.
    pub fn new(package: &PackageLine, wanted: Wanted<'a>) -> Result<Self> {
        Ok(Self {
            lines: Lines::new(&package.sha256, package.size)?,
            wanted,
            found: None,
        })
    }

    pub fn update(&mut self, chunk: &[u8]) -> Result<()> {
        let (wanted, found) = (self.wanted, &mut self.found);
        self.lines.update(chunk, |line| {
            let line = decode_version_line(line)?;
            if wanted.prefers(&line, found.as_ref()) {
                *found = Some(line);
            }
            Ok(())
        })
    }

    /// The record of the selected version, or `None` when no version matches.
    /// Check its entry with [`crate::trust::TrustedRoot::check_entry`].
    pub fn finish(self) -> Result<Option<VersionLine>> {
        self.lines.finish()?;
        Ok(self.found)
    }
}

const NOT_CANONICAL: Error = Error::Metadata(manifest::Error::InvalidIndex);

/// Every line of a bucket file held in memory, for hosts. Also requires the
/// canonical line bytes and the ascending order of the identifiers.
pub fn read_bucket(bucket: &Bucket, bytes: &[u8]) -> Result<Vec<PackageLine>> {
    let mut lines = Lines::new(&bucket.sha256, bucket.size)?;
    let mut packages: Vec<PackageLine> = Vec::new();
    lines.update(bytes, |line| {
        let package = decode_package_line(line)?;
        let canonical = encode_package_line(&package)?;
        if canonical.as_bytes().strip_suffix(b"\n") != Some(line)
            || packages
                .last()
                .is_some_and(|last| last.name.as_bytes() >= package.name.as_bytes())
        {
            return Err(NOT_CANONICAL);
        }
        packages.push(package);
        Ok(())
    })?;
    lines.finish()?;
    Ok(packages)
}

/// Every line of a package index held in memory, for hosts. Also requires
/// the canonical line bytes, the ascending order of the versions and at
/// least one line.
pub fn read_package_index(package: &PackageLine, bytes: &[u8]) -> Result<Vec<VersionLine>> {
    let mut lines = Lines::new(&package.sha256, package.size)?;
    let mut versions: Vec<VersionLine> = Vec::new();
    lines.update(bytes, |line| {
        let version = decode_version_line(line)?;
        let canonical = encode_version_line(&version)?;
        if canonical.as_bytes().strip_suffix(b"\n") != Some(line)
            || versions
                .last()
                .is_some_and(|last| last.version.as_bytes() >= version.version.as_bytes())
        {
            return Err(NOT_CANONICAL);
        }
        versions.push(version);
        Ok(())
    })?;
    lines.finish()?;
    if versions.is_empty() {
        return Err(NOT_CANONICAL);
    }
    Ok(versions)
}

/// The lower files of a split index, built by a host: the `buckets` records
/// of `index.json` and each bucket file and package index with its
/// registry-relative path.
#[derive(Clone, Debug, PartialEq)]
pub struct Built {
    pub buckets: Vec<Bucket>,
    pub files: Vec<(String, String)>,
}

fn listed(text: &str) -> Result<(String, u64)> {
    let mut hexadecimal = String::with_capacity(64);
    for byte in digest(text.as_bytes())? {
        let _ = write!(hexadecimal, "{byte:02x}");
    }
    Ok((hexadecimal, text.len() as u64))
}

/// Build the package indexes and the bucket files for `packages` (each
/// identifier with the lines of its versions, in any order). The result has
/// the smallest number of buckets for which each bucket file has at most
/// `bucket_target` bytes, up to [`MAX_INDEX_BUCKETS`].
pub fn build(mut packages: Vec<(String, Vec<VersionLine>)>, bucket_target: usize) -> Result<Built> {
    packages.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut files = Vec::new();
    let mut lines = Vec::with_capacity(packages.len());
    for (name, mut versions) in packages {
        versions.sort_by(|a, b| a.version.as_bytes().cmp(b.version.as_bytes()));
        let mut text = String::new();
        for version in &versions {
            text.push_str(&encode_version_line(version)?);
        }
        let (sha256, size) = listed(&text)?;
        let line = PackageLine { name, sha256, size };
        files.push((package_index_path(&line.name), text));
        lines.push((
            digest(line.name.as_bytes())?[0],
            encode_package_line(&line)?,
        ));
    }
    let mut count = 1;
    let texts = loop {
        let mut texts = alloc::vec![String::new(); count];
        for (digest, line) in &lines {
            texts[bucket_number(*digest, count)].push_str(line);
        }
        if count == MAX_INDEX_BUCKETS || texts.iter().all(|text| text.len() <= bucket_target) {
            break texts;
        }
        count *= 2;
    };
    let mut buckets = Vec::with_capacity(count);
    for (number, text) in texts.into_iter().enumerate() {
        let (sha256, size) = listed(&text)?;
        if size > MAX_LISTING_BYTES {
            return Err(manifest::Error::TooLarge.into());
        }
        buckets.push(Bucket { sha256, size });
        files.push((bucket_path(number), text));
    }
    Ok(Built { buckets, files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};
    use xila_package_manifest::{EMPTY_SHA256, INDEX_FORMAT_VERSION};

    const RUNNING: XilaVersion = XilaVersion::new(0, 1);
    const TARGET: &str = "wasm32-wasip1";

    fn version(version: &str, target: &str, xila_version: XilaVersion) -> VersionLine {
        VersionLine {
            version: version.into(),
            target: target.into(),
            xila_version,
            sha256: "e".repeat(64),
            size: 800,
        }
    }

    fn clock() -> Vec<VersionLine> {
        vec![
            version("0.10.0", TARGET, RUNNING),
            version("0.9.0", TARGET, RUNNING),
            version("0.11.0", TARGET, XilaVersion::new(0, 2)),
            version("0.12.0", "thumbv7em-none-eabihf", RUNNING),
            version("1.0.0-rc.1", TARGET, RUNNING),
            version("nightly", TARGET, RUNNING),
        ]
    }

    fn index(built: &Built) -> Index {
        Index {
            schema: None,
            format_version: INDEX_FORMAT_VERSION,
            version: 1,
            expires: 2,
            buckets: built.buckets.clone(),
        }
    }

    fn file<'a>(built: &'a Built, path: &str) -> &'a [u8] {
        let (_, text) = built.files.iter().find(|(name, _)| name == path).unwrap();
        text.as_bytes()
    }

    /// Look a package up as a device does, in chunks of `chunk` bytes.
    fn lookup(
        built: &Built,
        name: &str,
        wanted: Wanted<'_>,
        chunk: usize,
    ) -> Result<Option<VersionLine>> {
        let index = index(built);
        let (number, bucket) = bucket(&index, name)?;
        let mut reader = BucketReader::new(bucket, name)?;
        for part in file(built, &bucket_path(number)).chunks(chunk) {
            reader.update(part)?;
        }
        let Some(package) = reader.finish()? else {
            return Ok(None);
        };
        let mut reader = PackageIndexReader::new(&package, wanted)?;
        for part in file(built, &package_index_path(name)).chunks(chunk) {
            reader.update(part)?;
        }
        reader.finish()
    }

    fn names(count: usize) -> Vec<(String, Vec<VersionLine>)> {
        (0..count)
            .map(|number| {
                (
                    format!("io.github.account{number}.package{number}"),
                    vec![version("1.0.0", TARGET, RUNNING)],
                )
            })
            .collect()
    }

    #[test]
    fn a_device_selects_the_newest_compatible_release_from_streams() {
        let built = build(vec![("dev.xila.clock".into(), clock())], 16 * 1024).unwrap();
        assert_eq!(built.buckets.len(), 1);
        let newest = Wanted::Newest {
            target: TARGET,
            running: RUNNING,
        };
        for chunk in [1, 7, 2048] {
            let found = lookup(&built, "dev.xila.clock", newest, chunk).unwrap();
            assert_eq!(found.unwrap().version, "0.10.0");
        }
        let exact = |version| lookup(&built, "dev.xila.clock", Wanted::Version(version), 64);
        assert_eq!(exact("nightly").unwrap().unwrap().version, "nightly");
        assert_eq!(exact("1.0.0-rc.1").unwrap().unwrap().version, "1.0.0-rc.1");
        assert_eq!(exact("9.9.9").unwrap(), None);
        assert_eq!(lookup(&built, "dev.xila.other", newest, 64).unwrap(), None);
        let other = Wanted::Newest {
            target: "riscv32imac-unknown-none-elf",
            running: RUNNING,
        };
        assert_eq!(lookup(&built, "dev.xila.clock", other, 64).unwrap(), None);
    }

    #[test]
    fn builds_canonical_sorted_files_that_hosts_read_back() {
        let built = build(vec![("dev.xila.clock".into(), clock())], 16 * 1024).unwrap();
        let index = index(&built);
        index.validate().unwrap();
        let (number, record) = bucket(&index, "dev.xila.clock").unwrap();
        let packages = read_bucket(record, file(&built, &bucket_path(number))).unwrap();
        assert_eq!(packages.len(), 1);
        let listing = file(&built, "packages/dev/xila/clock/index.jsonl");
        let versions = read_package_index(&packages[0], listing).unwrap();
        let listed: Vec<&str> = versions.iter().map(|line| &*line.version).collect();
        assert_eq!(
            listed,
            [
                "0.10.0",
                "0.11.0",
                "0.12.0",
                "0.9.0",
                "1.0.0-rc.1",
                "nightly"
            ]
        );
    }

    #[test]
    fn rejects_changed_truncated_and_extended_files() {
        let built = build(vec![("dev.xila.clock".into(), clock())], 16 * 1024).unwrap();
        let index = index(&built);
        let (_, record) = bucket(&index, "dev.xila.clock").unwrap();
        let bytes = file(&built, "buckets/00.jsonl");
        let read = |bytes: &[u8]| {
            let mut reader = BucketReader::new(record, "dev.xila.clock")?;
            reader.update(bytes)?;
            reader.finish()
        };
        assert!(read(bytes).unwrap().is_some());
        let mut changed = bytes.to_vec();
        changed[20] ^= 1;
        assert_eq!(read(&changed), Err(Error::NotListed));
        assert_eq!(
            read(&bytes[..bytes.len() - 1]),
            Err(Error::Metadata(manifest::Error::InvalidIndex))
        );
        assert_eq!(read(&[]), Err(Error::NotListed));
        let mut extended = bytes.to_vec();
        extended.push(b'\n');
        assert_eq!(read(&extended), Err(Error::NotListed));
        // The digest is correct, but a line is longer than the line buffer.
        let long = format!("{{\"name\":\"{}\"}}\n", "a".repeat(MAX_INDEX_LINE_BYTES));
        let (sha256, size) = listed(&long).unwrap();
        let mut reader = BucketReader::new(&Bucket { sha256, size }, "dev.xila.clock").unwrap();
        assert_eq!(
            reader.update(long.as_bytes()),
            Err(Error::Metadata(manifest::Error::TooLarge))
        );
    }

    #[test]
    fn hosts_reject_files_that_are_not_canonical() {
        let lines = [
            version("0.2.0", TARGET, RUNNING),
            version("0.1.0", TARGET, RUNNING),
        ];
        let unsorted: String = lines
            .iter()
            .map(|line| encode_version_line(line).unwrap())
            .collect();
        let spaced = encode_version_line(&lines[0]).unwrap().replace(":", ": ");
        for text in [unsorted, spaced, String::new()] {
            let (sha256, size) = listed(&text).unwrap();
            let package = PackageLine {
                name: "dev.xila.clock".into(),
                sha256,
                size: size.max(1),
            };
            assert!(read_package_index(&package, text.as_bytes()).is_err());
        }
    }

    #[test]
    fn splits_into_the_smallest_number_of_buckets_for_the_target() {
        let empty = build(Vec::new(), 16 * 1024).unwrap();
        assert_eq!(
            empty.buckets,
            [Bucket {
                sha256: EMPTY_SHA256.into(),
                size: 0
            }]
        );
        let built = build(names(1_000), 16 * 1024).unwrap();
        assert_eq!(built.buckets.len(), 16);
        assert!(built.buckets.iter().all(|bucket| bucket.size <= 16 * 1024));
        let index = index(&built);
        index.validate().unwrap();
        let wanted = Wanted::Version("1.0.0");
        for (name, _) in names(1_000).iter().step_by(97) {
            assert!(lookup(&built, name, wanted, 2048).unwrap().is_some());
            let (number, record) = bucket(&index, name).unwrap();
            let packages = read_bucket(record, file(&built, &bucket_path(number))).unwrap();
            assert!(packages.iter().any(|package| &package.name == name));
        }
        // The target cannot be met: the number of buckets stops at the limit.
        assert_eq!(
            build(names(300), 64).unwrap().buckets.len(),
            MAX_INDEX_BUCKETS
        );
    }
}
