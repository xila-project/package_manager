//! Host operations on firmware update files. All operations work offline.

use crate::{Result, invalid, key, registry};
use getargs_derive::{GetArgs, Subcommand};
use std::{
    fs::File,
    io::{Read, Seek, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use xila_firmware_manifest::{
    BODY_LENGTH, MANIFEST_LENGTH, Manifest, PARTITION_TABLE_LENGTH, Requirements, Version,
    partition_table_sha256,
};
use xila_package_manager::trust::{PolicyFloor, TrustedRoot};
use xila_package_manifest::{MAX_MANIFEST_BYTES, encode_root};
use xila_package_verification::Sha256Verifier;

/// Arguments of the firmware command shared with the Xila developer tools.
#[derive(Debug, GetArgs)]
pub struct FirmwareCommand<'a> {
    #[command(subcommand)]
    operation: Operation<'a>,
}

/// Subcommands of [`FirmwareCommand`].
#[derive(Debug, Subcommand)]
pub enum Operation<'a> {
    /// Create an unsigned update from an application image.
    Create {
        /// Application image without the bootloader or partition table.
        image: &'a str,
        /// New unsigned update file.
        output: &'a str,
        /// Exact board identifier.
        #[arg(long)]
        board: &'a str,
        /// Binary partition table of the board, as `nanoflash layout write` creates it.
        #[arg(long)]
        partition_table: &'a str,
        /// Xila version in major.minor.patch form.
        #[arg(long)]
        xila_version: &'a str,
        /// Security version compiled into the image.
        #[arg(long)]
        security_version: u32,
    },
    /// Check the unsigned image digest and sign the firmware manifest offline.
    Sign {
        /// Unsigned update from create.
        input: &'a str,
        /// New signed update file.
        output: &'a str,
        /// Tagged private firmware seed file.
        #[arg(long)]
        signing_key: &'a str,
    },
    /// Verify a signed update against the pinned root and device requirements.
    Verify {
        /// Signed update file.
        input: &'a str,
        /// Signed root.json with its adjacent root.json.sig.
        #[arg(long)]
        root: &'a str,
        /// Independently pinned, tagged root public key file.
        #[arg(long)]
        root_public_key: &'a str,
        /// Lowest root version to accept (default 1).
        #[arg(long)]
        minimum_root_version: Option<u64>,
        /// Exact board identifier.
        #[arg(long)]
        board: &'a str,
        /// Binary partition table of the board, as `nanoflash layout write` creates it.
        #[arg(long)]
        partition_table: &'a str,
        /// Security version of the running firmware.
        #[arg(long)]
        minimum_security_version: u32,
        /// Capacity of one firmware slot in bytes.
        #[arg(long)]
        slot_size: u64,
        /// Extract the verified image into this new file.
        #[arg(long)]
        output: Option<&'a str>,
    },
    /// Print the unauthenticated fields of a signed or unsigned update.
    Inspect {
        /// Update file.
        input: &'a str,
    },
}

fn parse_version(text: &str) -> Result<Version> {
    let mut numbers = text.split('.');
    let error = || invalid("expected three decimal version numbers in major.minor.patch form");
    let mut next = || {
        let field = numbers.next().ok_or_else(error)?;
        if !field.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(error());
        }
        field.parse::<u16>().map_err(|_| error())
    };
    let version = Version {
        major: next()?,
        minor: next()?,
        patch: next()?,
    };
    if numbers.next().is_some() {
        return Err(error().into());
    }
    Ok(version)
}

/// SHA-256 of the binary partition table file. The file must be the complete
/// 3,072-byte ESP-IDF partition table that the device reads at the partition
/// table offset. Other files are refused.
fn layout_sha256(path: &Path) -> Result<[u8; 32]> {
    let table = registry::read_bounded(path, PARTITION_TABLE_LENGTH)?;
    partition_table_sha256(&table)
        .map_err(|error| invalid(&format!("{}: {error}", path.display())).into())
}

fn header(input: &mut File) -> Result<[u8; MANIFEST_LENGTH]> {
    let mut bytes = [0; MANIFEST_LENGTH];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn stage(output: &Path) -> Result<NamedTempFile> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(NamedTempFile::new_in(parent)?)
}

fn publish(staged: NamedTempFile, output: &Path) -> Result<()> {
    staged.as_file().sync_all()?;
    staged.persist_noclobber(output)?;
    Ok(())
}

fn stream(input: &mut File, mut receive: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut buffer = [0; 4096];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        receive(&buffer[..count])?;
    }
}

fn check_image(input: &mut File, manifest: &Manifest, mut output: Option<&mut File>) -> Result<()> {
    let mut verifier = manifest.image_verifier()?;
    stream(input, |bytes| {
        verifier.update(bytes)?;
        if let Some(file) = &mut output {
            file.write_all(bytes)?;
        }
        Ok(())
    })?;
    Ok(verifier.verify()?)
}

fn create(
    image: &Path,
    output: &Path,
    board: &str,
    layout_sha256: [u8; 32],
    version: Version,
    security: u32,
) -> Result<()> {
    let mut input = File::open(image)?;
    let mut staged = stage(output)?;
    let mut digest = Sha256Verifier::new();
    staged.write_all(&[0; MANIFEST_LENGTH])?;
    let mut size = 0u64;
    stream(&mut input, |bytes| {
        digest.update(bytes)?;
        staged.write_all(bytes)?;
        size += bytes.len() as u64;
        Ok(())
    })?;
    let manifest = Manifest::new(
        board,
        layout_sha256,
        security,
        version,
        size,
        digest.finalize()?,
    )?;
    staged.rewind()?;
    staged.write_all(&manifest.encode())?;
    publish(staged, output)
}

fn sign(input: &Path, output: &Path, seed: &Path) -> Result<()> {
    let mut input = File::open(input)?;
    let bytes = header(&mut input)?;
    let (body, signature) = bytes.split_first_chunk::<BODY_LENGTH>().unwrap();
    let manifest = Manifest::parse(body)?;
    if signature.iter().any(|byte| *byte != 0) {
        return Err(invalid("expected an unsigned firmware update").into());
    }
    let mut staged = stage(output)?;
    staged.write_all(&bytes)?;
    check_image(&mut input, &manifest, Some(staged.as_file_mut()))?;
    let signature = key::read_signing_key(seed)?.sign_firmware(body)?;
    staged.seek(std::io::SeekFrom::Start(BODY_LENGTH as u64))?;
    staged.write_all(&signature)?;
    publish(staged, output)
}

fn verify(
    input: &Path,
    root: &Path,
    pin: &Path,
    version: u64,
    requirements: Requirements<'_>,
    output: Option<&Path>,
) -> Result<()> {
    let pin = key::read_public_key(pin)?;
    let root_bytes = registry::read_bounded(root, MAX_MANIFEST_BYTES)?;
    let verified_root = TrustedRoot::bootstrap(
        &root_bytes,
        &key::read_signature(&registry::signature_path(root))?,
        &[pin],
        version,
        PolicyFloor::default(),
    )
    .map_err(|error| invalid(&error.to_string()))?;
    let encoded = encode_root(verified_root.root());
    crate::require_exact(root.display(), encoded, &root_bytes)?;
    let keys = verified_root
        .firmware_keys()
        .map_err(|error| invalid(&error.to_string()))?;
    let mut input = File::open(input)?;
    let manifest = keys.verify(&header(&mut input)?, &requirements)?;
    if let Some(path) = output {
        let mut staged = stage(path)?;
        check_image(&mut input, &manifest, Some(staged.as_file_mut()))?;
        publish(staged, path)?;
    } else {
        check_image(&mut input, &manifest, None)?;
    }
    println!(
        "Verified firmware for {} with root version {}",
        manifest.board(),
        verified_root.version()
    );
    Ok(())
}

fn inspect(input: &Path) -> Result<()> {
    let mut input = File::open(input)?;
    let bytes = header(&mut input)?;
    let (body, signature) = bytes.split_first_chunk::<BODY_LENGTH>().unwrap();
    let manifest = Manifest::parse(body)?;
    let version = manifest.version;
    let state = if signature.iter().all(|byte| *byte == 0) {
        "unsigned"
    } else {
        "unverified"
    };
    println!("Signature {state}");
    println!("Format version {}", xila_firmware_manifest::FORMAT_VERSION);
    println!("Image kind application");
    println!(
        "Signature suite {}",
        xila_firmware_manifest::SIGNATURE_SUITE.name()
    );
    println!("Board {}", manifest.board());
    println!(
        "Xila version {}.{}.{}",
        version.major, version.minor, version.patch
    );
    println!("Security version {}", manifest.security_version);
    println!("Image size {} bytes", manifest.image_size);
    println!(
        "SHA-256 {}",
        xila_package_bundle::encode_sha256(&manifest.image_sha256)
    );
    println!(
        "Partition table SHA-256 {}",
        xila_package_bundle::encode_sha256(&manifest.layout_sha256)
    );
    Ok(())
}

/// Execute an offline firmware command.
pub fn execute(command: FirmwareCommand<'_>) -> Result<()> {
    match command.operation {
        Operation::Create {
            image,
            output,
            board,
            partition_table,
            xila_version,
            security_version,
        } => create(
            Path::new(image),
            Path::new(output),
            board,
            layout_sha256(Path::new(partition_table))?,
            parse_version(xila_version)?,
            security_version,
        ),
        Operation::Sign {
            input,
            output,
            signing_key,
        } => sign(Path::new(input), Path::new(output), Path::new(signing_key)),
        Operation::Inspect { input } => inspect(Path::new(input)),
        Operation::Verify {
            input,
            root,
            root_public_key,
            minimum_root_version,
            board,
            partition_table,
            minimum_security_version,
            slot_size,
            output,
        } => verify(
            Path::new(input),
            Path::new(root),
            Path::new(root_public_key),
            minimum_root_version.unwrap_or(1),
            Requirements {
                board,
                layout_sha256: layout_sha256(Path::new(partition_table))?,
                minimum_security_version,
                maximum_image_size: slot_size,
            },
            output.map(Path::new),
        ),
    }
}
