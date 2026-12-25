//! Build, sign and verify the signed TLS trust anchor files that Xila Core
//! reads from `/system/trust/anchors`. All operations work offline.
//!
//! The file format and its checks live in [`xila_package_verification::anchors`].
//! The format fixes Ed25519, so the publisher key is a plain Ed25519 key and
//! the signature has no suite framing.

use crate::{Result, invalid, key, registry};
use getargs_derive::{GetArgs, Subcommand};
use rustls_pki_types::CertificateDer;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};
use xila_package_bundle::encode_sha256;
use xila_package_manifest::Suite;
use xila_package_verification::{
    PublicKey,
    anchors::{
        DOMAIN, File, MAXIMUM_FILE_BYTES, MAXIMUM_RECORDS, Record, SIGNATURE_BYTES, file_name,
        hash_from_file_name, subject_hash,
    },
};

/// Largest accepted certificate file. A field of an anchor file holds at most
/// 65,535 bytes, so a larger certificate cannot fit in any case.
const MAXIMUM_CERTIFICATE_BYTES: usize = 65_535;
const CERTIFICATE_SUFFIX: &str = ".der";

/// Arguments of the anchors command.
#[derive(Debug, GetArgs)]
pub struct AnchorsCommand<'a> {
    #[command(subcommand)]
    operation: Operation<'a>,
}

/// Subcommands of [`AnchorsCommand`].
#[derive(Debug, Subcommand)]
pub enum Operation<'a> {
    /// Build unsigned anchor files from DER certificates of trust anchors.
    Build {
        /// Directory of DER certificate files named `*.der`.
        certificates: &'a str,
        /// New directory for the unsigned anchor files.
        output: &'a str,
    },
    /// Sign every unsigned anchor file of a directory with the publisher key.
    Sign {
        /// Directory that `build` created.
        input: &'a str,
        /// New directory for the signed anchor files.
        output: &'a str,
        /// Private Ed25519 seed file of the publisher that `anchors key
        /// generate` wrote. Seeds of other roles are refused.
        #[arg(long)]
        signing_key: &'a str,
    },
    /// Check every anchor file of a directory against the publisher public key.
    Verify {
        /// Directory of signed anchor files.
        directory: &'a str,
        /// File that holds the 64 hexadecimal digits of the publisher public key.
        #[arg(long)]
        public_key: &'a str,
    },
    /// Generate the publisher key pair.
    Key(KeyCommand<'a>),
}

/// Arguments of the anchors key command.
#[derive(Debug, GetArgs)]
pub struct KeyCommand<'a> {
    #[command(subcommand)]
    operation: KeyOperation<'a>,
}

/// Subcommands of [`KeyCommand`].
#[derive(Debug, Subcommand)]
pub enum KeyOperation<'a> {
    /// Create a publisher key pair and print the public key.
    Generate {
        /// New private seed file for the anchors role, created owner-only
        /// (mode 0600). Only `anchors sign` accepts it.
        seed: &'a str,
        /// New file for the 64 hexadecimal digits of the public key.
        public_key: &'a str,
    },
}

/// Execute an offline anchors command.
pub fn execute(command: AnchorsCommand<'_>) -> Result<()> {
    match command.operation {
        Operation::Build {
            certificates,
            output,
        } => build(Path::new(certificates), Path::new(output)),
        Operation::Sign {
            input,
            output,
            signing_key,
        } => sign(Path::new(input), Path::new(output), Path::new(signing_key)),
        Operation::Verify {
            directory,
            public_key,
        } => verify(Path::new(directory), Path::new(public_key)),
        Operation::Key(KeyCommand {
            operation: KeyOperation::Generate { seed, public_key },
        }) => generate(Path::new(seed), Path::new(public_key)),
    }
}

/// Regular files of `directory` in name order. Symbolic links are refused.
fn list(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(invalid(&format!("{}: expected a regular file", path.display())).into());
        }
        paths.push(path);
    }
    paths.sort();
    Ok(paths)
}

/// Name of an anchor file and the subject hash that the name encodes.
fn identify(path: &Path) -> Result<[u8; 32]> {
    let name = path.file_name().and_then(|name| name.to_str());
    name.ok_or_else(|| invalid("anchor file name is not valid text").into())
        .and_then(|name| {
            hash_from_file_name(name.as_bytes())
                .map_err(|error| invalid(&format!("{}: {error}", path.display())).into())
        })
}

/// An anchor file read from disk: its path, the subject hash that its name
/// encodes and its bytes.
type Stored = (PathBuf, [u8; 32], Vec<u8>);

/// Read every anchor file of a directory.
fn read_files(directory: &Path) -> Result<Vec<Stored>> {
    let files = list(directory)?
        .into_iter()
        .map(|path| {
            let hash = identify(&path)?;
            let bytes = registry::read_bounded(&path, MAXIMUM_FILE_BYTES)?;
            Ok((path, hash, bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    if files.is_empty() {
        return Err(invalid(&format!("{}: no anchor files", directory.display())).into());
    }
    Ok(files)
}

/// Create `output` and write `files` into it. The files go into a sibling
/// directory `.<name>.partial` first, and a rename gives it the final name.
/// A failure removes the partial directory. A process that stops before the
/// rename leaves the partial directory and no `output`, so `output` is never
/// incomplete. A stale partial directory makes the next run fail until the
/// operator removes it. The existence check and the rename are not atomic: on
/// Linux, the rename replaces an empty `output` that another process creates
/// between them.
fn publish(output: &Path, files: &[([u8; 32], Vec<u8>)]) -> Result<()> {
    if fs::symlink_metadata(output).is_ok() {
        return Err(invalid(&format!("{}: already exists", output.display())).into());
    }
    let name = output
        .file_name()
        .ok_or_else(|| invalid(&format!("{}: output has no name", output.display())))?;
    let mut partial_name = OsString::from(".");
    partial_name.push(name);
    partial_name.push(".partial");
    let partial = output.with_file_name(partial_name);
    fs::create_dir(&partial).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "{}: cannot create the partial directory ({error}). Remove it if an earlier run stopped",
                partial.display()
            ),
        )
    })?;
    let result = write_files(&partial, files).and_then(|()| fs::rename(&partial, output));
    if result.is_err() {
        // This process created the directory and wrote only its own files.
        let _ = fs::remove_dir_all(&partial);
    }
    Ok(result?)
}

fn write_files(directory: &Path, files: &[([u8; 32], Vec<u8>)]) -> std::io::Result<()> {
    for (hash, bytes) in files {
        let name = file_name(hash);
        let name = std::str::from_utf8(&name).expect("hexadecimal digits");
        key::write_new(&directory.join(name), bytes, false)?;
    }
    Ok(())
}

fn build(certificates: &Path, output: &Path) -> Result<()> {
    let mut buckets: BTreeMap<[u8; 32], Vec<Vec<u8>>> = BTreeMap::new();
    let mut count = 0;
    for path in list(certificates)? {
        if !path.to_string_lossy().ends_with(CERTIFICATE_SUFFIX) {
            continue;
        }
        let context = |message: &str| invalid(&format!("{}: {message}", path.display()));
        let bytes = registry::read_bounded(&path, MAXIMUM_CERTIFICATE_BYTES)?;
        let certificate = CertificateDer::from(bytes.as_slice());
        let anchor = webpki::anchor_from_trusted_cert(&certificate).map_err(|error| {
            context(&format!("not a usable trust anchor certificate ({error})"))
        })?;
        let record = Record {
            subject: anchor.subject.as_ref(),
            subject_public_key_info: anchor.subject_public_key_info.as_ref(),
            name_constraints: anchor.name_constraints.as_ref().map_or(&[], AsRef::as_ref),
        };
        let mut encoded = vec![0; record.encoded_length()];
        record
            .encode(&mut encoded)
            .map_err(|error| context(&error.to_string()))?;
        let bucket = buckets.entry(subject_hash(record.subject)).or_default();
        // The same anchor in two files is stored once.
        if !bucket.contains(&encoded) {
            bucket.push(encoded);
            count += 1;
        }
    }
    if buckets.is_empty() {
        return Err(invalid(&format!(
            "{}: no {CERTIFICATE_SUFFIX} certificate files",
            certificates.display()
        ))
        .into());
    }
    let mut files = Vec::new();
    for (hash, records) in buckets {
        let name = encode_sha256(&hash);
        if records.len() > MAXIMUM_RECORDS {
            return Err(invalid(&format!(
                "{name}: more than {MAXIMUM_RECORDS} anchors share one subject"
            ))
            .into());
        }
        let mut bytes = vec![0; SIGNATURE_BYTES];
        bytes.extend_from_slice(DOMAIN);
        records
            .iter()
            .for_each(|record| bytes.extend_from_slice(record));
        if bytes.len() > MAXIMUM_FILE_BYTES {
            return Err(invalid(&format!(
                "{name}: {} bytes exceed the limit of {MAXIMUM_FILE_BYTES}",
                bytes.len()
            ))
            .into());
        }
        files.push((hash, bytes));
    }
    publish(output, &files)?;
    println!("Built {count} anchors in {} files", files.len());
    Ok(())
}

/// Read the publisher public key from a file of 64 hexadecimal digits.
fn read_public_key(path: &Path) -> Result<PublicKey> {
    let text = registry::read_bounded(path, 2 * 64)?;
    let text = std::str::from_utf8(&text)
        .map_err(|_| invalid("publisher public key is not text"))?
        .trim_end();
    // The key and a subject hash share the same 64-digit lowercase form.
    let bytes = hash_from_file_name(text.as_bytes())
        .map_err(|_| invalid("expected 64 lowercase hexadecimal digits for the public key"))?;
    Ok(PublicKey::from_bytes(&bytes)?)
}

fn sign(input: &Path, output: &Path, signing_key: &Path) -> Result<()> {
    let signer = key::read_signing_key_with_header(signing_key, key::ANCHOR_SEED_HEADER)?;
    let public_key = signer.public_key();
    if public_key.suite() != Suite::Ed25519 {
        return Err(invalid("anchor files need an Ed25519 publisher key").into());
    }
    let public_key = PublicKey::from_slice(&public_key.as_bytes()[1..])?;
    let mut signed = Vec::new();
    for (path, hash, mut bytes) in read_files(input)? {
        let file = File::parse(&hash, &bytes)?;
        if file.signature().iter().any(|byte| *byte != 0) {
            return Err(invalid(&format!("{}: already signed", path.display())).into());
        }
        let signature = signer.sign_ed25519(&file.message())?;
        bytes[..SIGNATURE_BYTES].copy_from_slice(&signature);
        // Check the result the way a device does before anything is written.
        File::parse(&hash, &bytes)?.verify(&public_key)?;
        signed.push((hash, bytes));
    }
    publish(output, &signed)?;
    println!("Signed {} files", signed.len());
    Ok(())
}

fn verify(directory: &Path, public_key: &Path) -> Result<()> {
    let public_key = read_public_key(public_key)?;
    let mut anchors = 0;
    let files = read_files(directory)?;
    for (path, hash, bytes) in &files {
        let records = File::parse(hash, bytes)
            .and_then(|file| file.verify(&public_key))
            .map_err(|error| invalid(&format!("{}: {error}", path.display())))?;
        anchors += records.count();
    }
    println!("Verified {anchors} anchors in {} files", files.len());
    Ok(())
}

fn generate(seed: &Path, public_key: &Path) -> Result<()> {
    key::generate_encoded(
        seed,
        public_key,
        Suite::Ed25519,
        key::ANCHOR_SEED_HEADER,
        |key| {
            let mut digits = encode_sha256(key.as_bytes()[1..].try_into().expect("Ed25519 key"));
            digits.push('\n');
            digits.into_bytes()
        },
    )?;
    println!("{}", fs::read_to_string(public_key)?.trim_end());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_leaves_neither_the_output_nor_a_partial_directory_after_a_failure() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        // The second write fails because the file name exists.
        let files = [([1; 32], vec![1]), ([1; 32], vec![2])];
        assert!(publish(&output, &files).is_err());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn publish_names_a_stale_partial_directory() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        fs::create_dir(temp.path().join(".output.partial")).unwrap();
        let error = publish(&output, &[([1; 32], vec![1])])
            .unwrap_err()
            .to_string();
        assert!(error.contains(".output.partial"), "{error}");
        assert!(!output.exists());
    }

    #[test]
    fn publish_creates_the_output_in_one_step() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        publish(&output, &[([1; 32], vec![1]), ([2; 32], vec![2])]).unwrap();
        assert_eq!(fs::read_dir(&output).unwrap().count(), 2);
        assert_eq!(
            fs::read_dir(temp.path()).unwrap().count(),
            1,
            "no partial directory remains"
        );
        assert!(publish(&output, &[([3; 32], vec![3])]).is_err());
        assert_eq!(fs::read_dir(&output).unwrap().count(), 2);
    }
}
