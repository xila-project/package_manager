#![no_std]
#![doc = include_str!("../README.md")]

use core::fmt;

use xila_package_verification::{ContentVerifier, PublicKey, Sha256Verifier, Suite};

/// Length of the manifest body, the part that the signature covers.
pub const BODY_LENGTH: usize = 128;
/// The only signature suite that this crate reads and writes. The body names it.
pub const SIGNATURE_SUITE: Suite = Suite::Ed25519;
/// Identifier of SHA-256, the only hash algorithm of the digests in the body.
pub const HASH_SHA256: u8 = 1;
/// Length of the raw Ed25519 signature that follows the body.
pub const SIGNATURE_LENGTH: usize = 64;
/// Length of the signed manifest at the start of an update file.
pub const MANIFEST_LENGTH: usize = BODY_LENGTH + SIGNATURE_LENGTH;
/// First bytes of every manifest body.
pub const MAGIC: [u8; 8] = *b"XILAFWUP";
/// The only format version that this crate reads and writes.
pub const FORMAT_VERSION: u16 = 2;
/// Image kind of an application firmware image, the only kind.
pub const IMAGE_KIND_APPLICATION: u8 = 0;
/// Maximum length of a board identifier.
pub const MAXIMUM_BOARD_LENGTH: usize = 32;
/// Maximum number of firmware keys, as for every role of `root.json`.
pub const MAXIMUM_FIRMWARE_KEYS: usize = 4;
/// Domain separator: a firmware signature never verifies as a registry or
/// package signature.
pub const SIGNATURE_DOMAIN: [u8; 26] = *b"XILA-FIRMWARE-MANIFEST-V2\0";
/// Length of the message that the firmware key signs.
pub const SIGNED_MESSAGE_LENGTH: usize = SIGNATURE_DOMAIN.len() + 1 + 32 + 4 + BODY_LENGTH;

const SUITE: usize = 11;
const SECURITY_VERSION: usize = 12;
const BOARD: usize = 16;
const VERSION: usize = 48;
const HASH: usize = 54;
const RESERVED: usize = 55;
const IMAGE_SIZE: usize = 56;
const IMAGE_SHA256: usize = 64;
const LAYOUT_SHA256: usize = 96;

/// A refused manifest never authorizes a write to a firmware slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The signed manifest does not have exactly [`MANIFEST_LENGTH`] bytes.
    Length,
    /// The body does not start with [`MAGIC`].
    Magic,
    /// The format version is not [`FORMAT_VERSION`].
    UnsupportedFormat,
    /// The image kind is not [`IMAGE_KIND_APPLICATION`].
    UnsupportedImageKind,
    /// The signature suite is not [`SIGNATURE_SUITE`], or the hash algorithm is
    /// not [`HASH_SHA256`].
    UnsupportedAlgorithm,
    /// A reserved byte is not zero.
    Reserved,
    /// The board identifier is empty, too long or has a forbidden character.
    InvalidBoard,
    /// The image size is zero.
    EmptyImage,
    /// The key list is empty or has more than [`MAXIMUM_FIRMWARE_KEYS`] keys.
    KeyCount,
    /// No firmware key accepts the signature.
    Signature,
    /// The manifest names another board.
    Board,
    /// The manifest names another flash layout digest.
    Layout,
    /// The security version is lower than the floor of the device.
    SecurityVersion,
    /// The image does not fit the firmware slot.
    ImageTooLarge,
    /// The bytes are not an ESP-IDF partition table of
    /// [`PARTITION_TABLE_LENGTH`] bytes.
    PartitionTable,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "wrong firmware manifest length",
            Self::Magic => "not a firmware manifest",
            Self::UnsupportedFormat => "unsupported firmware manifest format version",
            Self::UnsupportedImageKind => "unsupported firmware image kind",
            Self::UnsupportedAlgorithm => "unsupported algorithm in the firmware manifest",
            Self::Reserved => "nonzero reserved byte in the firmware manifest",
            Self::InvalidBoard => "invalid board identifier",
            Self::EmptyImage => "empty firmware image",
            Self::KeyCount => "invalid number of firmware keys",
            Self::Signature => "invalid firmware manifest signature",
            Self::Board => "firmware image for another board",
            Self::Layout => "firmware image for another flash layout",
            Self::SecurityVersion => "firmware security version below the device floor",
            Self::ImageTooLarge => "firmware image larger than the firmware slot",
            Self::PartitionTable => "not an ESP-IDF partition table",
        })
    }
}

impl core::error::Error for Error {}

/// Xila version of a firmware image.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

/// The fields of a manifest body.
///
/// A value from [`Manifest::parse`] is not authenticated. Only a value from
/// [`verify`] may drive an update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Manifest {
    board: [u8; MAXIMUM_BOARD_LENGTH],
    pub layout_sha256: [u8; 32],
    pub security_version: u32,
    pub version: Version,
    pub image_size: u64,
    pub image_sha256: [u8; 32],
}

fn board_length(board: &[u8; MAXIMUM_BOARD_LENGTH]) -> Option<usize> {
    let length = board
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(MAXIMUM_BOARD_LENGTH);
    let valid = length != 0
        && board[..length]
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        && board[length..].iter().all(|byte| *byte == 0);
    valid.then_some(length)
}

fn read<const N: usize>(body: &[u8; BODY_LENGTH], offset: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&body[offset..offset + N]);
    bytes
}

impl Manifest {
    /// Describe a firmware image. The host tools use this before they sign.
    pub fn new(
        board: &str,
        layout_sha256: [u8; 32],
        security_version: u32,
        version: Version,
        image_size: u64,
        image_sha256: [u8; 32],
    ) -> Result<Self, Error> {
        if board.len() > MAXIMUM_BOARD_LENGTH || board.as_bytes().contains(&0) {
            return Err(Error::InvalidBoard);
        }
        let mut identifier = [0; MAXIMUM_BOARD_LENGTH];
        identifier[..board.len()].copy_from_slice(board.as_bytes());
        board_length(&identifier).ok_or(Error::InvalidBoard)?;
        if image_size == 0 {
            return Err(Error::EmptyImage);
        }
        Ok(Self {
            board: identifier,
            layout_sha256,
            security_version,
            version,
            image_size,
            image_sha256,
        })
    }

    /// The board identifier, for example `wt32-sc01-plus`.
    pub fn board(&self) -> &str {
        let length = board_length(&self.board).unwrap_or(0);
        // The constructors accept only ASCII identifiers.
        core::str::from_utf8(&self.board[..length]).unwrap_or("")
    }

    /// Encode the manifest body. All integers are little-endian.
    pub fn encode(&self) -> [u8; BODY_LENGTH] {
        let mut body = [0; BODY_LENGTH];
        body[..8].copy_from_slice(&MAGIC);
        body[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        body[10] = IMAGE_KIND_APPLICATION;
        body[SUITE] = SIGNATURE_SUITE as u8;
        body[HASH] = HASH_SHA256;
        body[SECURITY_VERSION..SECURITY_VERSION + 4]
            .copy_from_slice(&self.security_version.to_le_bytes());
        body[BOARD..BOARD + MAXIMUM_BOARD_LENGTH].copy_from_slice(&self.board);
        body[VERSION..VERSION + 2].copy_from_slice(&self.version.major.to_le_bytes());
        body[VERSION + 2..VERSION + 4].copy_from_slice(&self.version.minor.to_le_bytes());
        body[VERSION + 4..VERSION + 6].copy_from_slice(&self.version.patch.to_le_bytes());
        body[IMAGE_SIZE..IMAGE_SIZE + 8].copy_from_slice(&self.image_size.to_le_bytes());
        body[IMAGE_SHA256..IMAGE_SHA256 + 32].copy_from_slice(&self.image_sha256);
        body[LAYOUT_SHA256..LAYOUT_SHA256 + 32].copy_from_slice(&self.layout_sha256);
        body
    }

    /// Decode a manifest body and check its structure.
    ///
    /// This does not check the signature. Use [`verify`] on a device.
    pub fn parse(body: &[u8; BODY_LENGTH]) -> Result<Self, Error> {
        if body[..8] != MAGIC {
            return Err(Error::Magic);
        }
        if u16::from_le_bytes(read(body, 8)) != FORMAT_VERSION {
            return Err(Error::UnsupportedFormat);
        }
        if body[10] != IMAGE_KIND_APPLICATION {
            return Err(Error::UnsupportedImageKind);
        }
        if body[SUITE] != SIGNATURE_SUITE as u8 || body[HASH] != HASH_SHA256 {
            return Err(Error::UnsupportedAlgorithm);
        }
        if body[RESERVED] != 0 {
            return Err(Error::Reserved);
        }
        let board = read(body, BOARD);
        board_length(&board).ok_or(Error::InvalidBoard)?;
        let image_size = u64::from_le_bytes(read(body, IMAGE_SIZE));
        if image_size == 0 {
            return Err(Error::EmptyImage);
        }
        Ok(Self {
            board,
            layout_sha256: read(body, LAYOUT_SHA256),
            security_version: u32::from_le_bytes(read(body, SECURITY_VERSION)),
            version: Version {
                major: u16::from_le_bytes(read(body, VERSION)),
                minor: u16::from_le_bytes(read(body, VERSION + 2)),
                patch: u16::from_le_bytes(read(body, VERSION + 4)),
            },
            image_size,
            image_sha256: read(body, IMAGE_SHA256),
        })
    }

    /// A streaming check of the firmware image against the manifest.
    ///
    /// Feed it the image bytes, then call `verify`. Use it on the bytes read
    /// back from flash, after the last write.
    pub fn image_verifier(&self) -> xila_package_verification::Result<ContentVerifier> {
        ContentVerifier::new(self.image_size, self.image_sha256)
    }
}

/// Length of an ESP-IDF partition table: the bytes that a device reads at the
/// partition table offset and that `nanoflash layout write` creates.
pub const PARTITION_TABLE_LENGTH: usize = 0xC00;

const PARTITION_ENTRY_LENGTH: usize = 32;
const PARTITION_MAGIC: [u8; 2] = [0xAA, 0x50];
const PARTITION_DIGEST_MAGIC: [u8; 2] = [0xEB, 0xEB];

/// The SHA-256 that names the flash layout of a board in a manifest.
///
/// `table` must be a complete ESP-IDF partition table: one or more 32-byte
/// entries that start with `AA 50`, then an optional MD5 entry that starts
/// with `EB EB` and 14 bytes `FF`, then `FF` bytes up to
/// [`PARTITION_TABLE_LENGTH`]. The function does not check the MD5 digest.
/// Any other input, such as an empty or a text file, gives
/// [`Error::PartitionTable`].
pub fn partition_table_sha256(table: &[u8]) -> Result<[u8; 32], Error> {
    if table.len() != PARTITION_TABLE_LENGTH {
        return Err(Error::PartitionTable);
    }
    let mut entries = table.as_chunks::<PARTITION_ENTRY_LENGTH>().0.iter();
    let mut count = 0;
    let mut end = None;
    for entry in entries.by_ref() {
        if entry[..2] == PARTITION_MAGIC {
            count += 1;
            continue;
        }
        end = Some(entry);
        break;
    }
    if count == 0 {
        return Err(Error::PartitionTable);
    }
    if let Some(entry) = end {
        let digest_entry =
            entry[..2] == PARTITION_DIGEST_MAGIC && entry[2..16].iter().all(|byte| *byte == 0xFF);
        if !digest_entry && entry.iter().any(|byte| *byte != 0xFF) {
            return Err(Error::PartitionTable);
        }
        if entries.flatten().any(|byte| *byte != 0xFF) {
            return Err(Error::PartitionTable);
        }
    }
    let mut digest = Sha256Verifier::new();
    digest.update(table).map_err(|_| Error::PartitionTable)?;
    digest.finalize().map_err(|_| Error::PartitionTable)
}

/// The message that the firmware key signs: the domain separator, the suite
/// byte and the public key, the body length as a 32-bit little-endian integer,
/// then the body. Registry documents have the same framing.
pub fn signed_message(
    public_key: &[u8; 32],
    body: &[u8; BODY_LENGTH],
) -> [u8; SIGNED_MESSAGE_LENGTH] {
    let mut message = [0; SIGNED_MESSAGE_LENGTH];
    let (start, message_body) = message.split_at_mut(SIGNED_MESSAGE_LENGTH - BODY_LENGTH);
    let (domain, start) = start.split_at_mut(SIGNATURE_DOMAIN.len());
    domain.copy_from_slice(&SIGNATURE_DOMAIN);
    start[0] = SIGNATURE_SUITE as u8;
    start[1..33].copy_from_slice(public_key);
    start[33..].copy_from_slice(&(BODY_LENGTH as u32).to_le_bytes());
    message_body.copy_from_slice(body);
    message
}

/// What the device requires from an update manifest.
#[derive(Clone, Copy, Debug)]
pub struct Requirements<'a> {
    /// Board identifier of the running firmware.
    pub board: &'a str,
    /// SHA-256 of the partition table read from the board flash.
    pub layout_sha256: [u8; 32],
    /// Security version of the running firmware. A lower value is refused.
    pub minimum_security_version: u32,
    /// Capacity of the firmware slot that receives the image.
    pub maximum_image_size: u64,
}

/// Verify the first [`MANIFEST_LENGTH`] bytes of an update file.
///
/// `firmware_keys` are the raw Ed25519 public keys of the firmware role in
/// the `root.json` that the caller trusts. The caller verifies `root.json`
/// against the pinned root key first. The checks run in this order:
/// structure, signature, then the requirements. Call this before the first
/// write to the firmware slot.
pub fn verify(
    signed_manifest: &[u8],
    firmware_keys: &[[u8; 32]],
    requirements: &Requirements<'_>,
) -> Result<Manifest, Error> {
    let (body, signature) = signed_manifest
        .split_first_chunk::<BODY_LENGTH>()
        .ok_or(Error::Length)?;
    let signature: &[u8; SIGNATURE_LENGTH] = signature.try_into().map_err(|_| Error::Length)?;
    let manifest = Manifest::parse(body)?;

    if firmware_keys.is_empty() || firmware_keys.len() > MAXIMUM_FIRMWARE_KEYS {
        return Err(Error::KeyCount);
    }
    let signed = firmware_keys.iter().any(|key| {
        let message = signed_message(key, body);
        PublicKey::from_bytes(key).is_ok_and(|key| key.verify(&message, signature).is_ok())
    });
    if !signed {
        return Err(Error::Signature);
    }

    if manifest.board() != requirements.board {
        return Err(Error::Board);
    }
    if manifest.layout_sha256 != requirements.layout_sha256 {
        return Err(Error::Layout);
    }
    if manifest.security_version < requirements.minimum_security_version {
        return Err(Error::SecurityVersion);
    }
    if manifest.image_size > requirements.maximum_image_size {
        return Err(Error::ImageTooLarge);
    }
    Ok(manifest)
}
