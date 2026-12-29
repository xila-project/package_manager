//! Registry trust from the pinned root to the package key in a signed entry.
//!
//! Use [`package_key`] to verify the archive signature before checking file
//! hashes. Upgrades must also pass [`verify_key_continuity`] against the
//! installed key. Persist the highest root and index versions to detect
//! metadata rollback.

use alloc::{format, string::String, vec::Vec};
use core::fmt;

pub use xila_package_manifest::rotation::rotation_path;
use xila_package_manifest::{
    self as manifest, ENTRY_DOMAIN, Index, IndexFile, NamedKey, PackageKey, ROOT_DOMAIN,
    ROTATION_DOMAIN, RegistryEntry, Root, Suite, SuitePolicy, XilaVersion, decode_registry_entry,
    decode_root, decode_rotation, decode_sha256,
};
use xila_package_verification::{MAX_SIGNATURE_BYTES, Sha256Verifier, SuitePublicKey};

use crate::index::{IndexReader, Wanted};

/// Why registry metadata was rejected. None of these may be ignored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The document itself is malformed.
    Metadata(manifest::Error),
    /// No trusted key produced this signature.
    InvalidSignature,
    UnsupportedSuite,
    /// The root or index version is older than one already accepted.
    Rollback,
    /// The index expired (only checked when the caller knows the time).
    Expired,
    /// The file is absent from the index, or differs from its listed hash/size.
    NotListed,
    /// The registry withdrew this version, or every version of the package.
    /// Never install it. [`withdrawal`] gives the reason.
    Withdrawn,
    /// The package key is invalid or the rotation chain does not authorize it.
    Unauthorized,
    /// The wanted records of the index are above the limit or do not fit in the
    /// memory.
    OutOfMemory,
    /// The list is for another fleet, group or generation of the fleet key.
    #[cfg(feature = "fleet")]
    OtherFleet,
}

impl From<manifest::Error> for Error {
    fn from(error: manifest::Error) -> Self {
        match error {
            manifest::Error::UnsupportedSuite => Self::UnsupportedSuite,
            error => Self::Metadata(error),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Metadata(error) => write!(f, "invalid registry metadata: {error:?}"),
            Self::UnsupportedSuite => f.write_str("unsupported signature suite"),
            Self::InvalidSignature => f.write_str("signature not made by a trusted key"),
            Self::Rollback => f.write_str("metadata version is older than an accepted one"),
            Self::Expired => f.write_str("registry index has expired"),
            Self::NotListed => f.write_str("file is not listed in the index with this hash"),
            Self::Withdrawn => f.write_str("withdrawn by the registry"),
            Self::Unauthorized => {
                f.write_str("package key is invalid or is not authorized by the installed key")
            }
            Self::OutOfMemory => f.write_str("not enough memory for the registry index"),
            #[cfg(feature = "fleet")]
            Self::OtherFleet => {
                f.write_str("list is for another fleet, group or generation of the fleet key")
            }
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

pub(crate) fn verification_error(error: xila_package_verification::Error) -> Error {
    match error {
        xila_package_verification::Error::UnsupportedSuite => Error::UnsupportedSuite,
        _ => Error::InvalidSignature,
    }
}

fn named_key(key: &NamedKey) -> Result<SuitePublicKey> {
    Ok(key.public_key_bytes()?)
}

fn signer(
    keys: impl IntoIterator<Item = Result<SuitePublicKey>>,
    domain: &[u8],
    bytes: &[u8],
    signature: &[u8],
) -> Result<SuitePublicKey> {
    let suite = Suite::from_signature(signature).map_err(verification_error)?;
    let mut found = None;
    for key in keys {
        let key = key?;
        if found.is_none() && key.suite() == suite {
            match key.verify_document(domain, bytes, signature) {
                Ok(()) => found = Some(key),
                Err(xila_package_verification::Error::UnsupportedSuite) => {
                    return Err(Error::UnsupportedSuite);
                }
                Err(_) => {}
            }
        }
    }
    found.ok_or(Error::InvalidSignature)
}

/// Verify a detached signature against one trusted public key.
pub(crate) fn verify_signer(
    key: &SuitePublicKey,
    domain: &[u8],
    bytes: &[u8],
    signature: &[u8],
) -> Result<()> {
    let suite = Suite::from_signature(signature).map_err(verification_error)?;
    if key.suite() != suite {
        return Err(Error::InvalidSignature);
    }
    key.verify_document(domain, bytes, signature)
        .map_err(verification_error)
}

/// Compute the SHA-256 digest of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> Result<[u8; 32]> {
    let mut hasher = Sha256Verifier::new();
    hasher
        .update(bytes)
        .and_then(|()| hasher.finalize())
        .map_err(verification_error)
}

/// Authenticate a `root.json` and check its form. The signer must also be a
/// root key of the document itself. A device saves the root keys of the
/// accepted document, so it can authenticate the same document again.
fn signed_root(
    keys: impl IntoIterator<Item = Result<SuitePublicKey>>,
    bytes: &[u8],
    signature: &[u8],
) -> Result<Root> {
    if bytes.len() > manifest::MAX_MANIFEST_BYTES {
        return Err(manifest::Error::TooLarge.into());
    }
    let key = signer(keys, ROOT_DOMAIN, bytes, signature)?;
    let root = decode_root(bytes)?;
    if !root
        .root_keys
        .iter()
        .any(|listed| listed.public_key_bytes() == Ok(key))
    {
        return Err(Error::Unauthorized);
    }
    Ok(root)
}

fn reject_role_reuse(
    keys: &[NamedKey],
    other: impl IntoIterator<Item = Result<SuitePublicKey>>,
) -> Result<()> {
    for key in other {
        let key = key?;
        if keys.iter().any(|candidate| {
            candidate
                .public_key_bytes()
                .is_ok_and(|candidate| candidate.shares_component(&key))
        }) {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}

/// The minimum allowed suite policy for each registry role.
/// Persist these values with the highest accepted root version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyFloor {
    pub root: SuitePolicy,
    pub repository: SuitePolicy,
    pub package: SuitePolicy,
}

impl Default for PolicyFloor {
    fn default() -> Self {
        Self {
            root: SuitePolicy::Ed25519,
            repository: SuitePolicy::Ed25519,
            package: SuitePolicy::Ed25519,
        }
    }
}

impl PolicyFloor {
    fn allows(self, root: &Root) -> bool {
        root.root_policy >= self.root
            && root.repository_policy >= self.repository
            && root.package_policy >= self.package
    }
}

/// Only the firmware role of an authenticated root can construct this verifier.
#[cfg(feature = "firmware-update")]
pub struct FirmwareKeys {
    keys: [[u8; 32]; xila_firmware_manifest::MAXIMUM_FIRMWARE_KEYS],
    count: usize,
    skipped: usize,
}

#[cfg(feature = "firmware-update")]
impl FirmwareKeys {
    /// Authenticate the update header and check the requirements before writing.
    pub fn verify(
        &self,
        header: &[u8],
        requirements: &xila_firmware_manifest::Requirements<'_>,
    ) -> core::result::Result<xila_firmware_manifest::Manifest, xila_firmware_manifest::Error> {
        xila_firmware_manifest::verify(header, &self.keys[..self.count], requirements)
    }

    /// Number of firmware keys of the root that this reader skipped because
    /// their suite is not the one of the firmware manifest. A device
    /// logs it.
    pub fn skipped(&self) -> usize {
        self.skipped
    }
}

/// An authenticated `root.json`.
///
/// Keep keys encoded and expand a key only during validation or verification.
pub struct TrustedRoot {
    root: Root,
    pinned: Vec<SuitePublicKey>,
}

impl TrustedRoot {
    fn from_root(root: Root) -> Result<Self> {
        for key in root
            .root_keys
            .iter()
            .map(named_key)
            .chain(root.repository_keys.iter().map(named_key))
        {
            key?.validate().map_err(|error| match error {
                xila_package_verification::Error::UnsupportedSuite => Error::UnsupportedSuite,
                _ => Error::Metadata(manifest::Error::InvalidRoot),
            })?;
        }
        // A firmware key of a suite that this build does not enable is skipped
        // like a key of an unknown suite: it never authorizes an image here,
        // and the root stays usable for packages. A damaged key is an error.
        for key in &root.firmware_keys {
            if let Some(key) = key.known_public_key()? {
                match key.validate() {
                    Ok(()) | Err(xila_package_verification::Error::UnsupportedSuite) => {}
                    Err(_) => return Err(Error::Metadata(manifest::Error::InvalidRoot)),
                }
            }
        }
        Ok(Self {
            root,
            pinned: Vec::new(),
        })
    }

    fn root_keys(&self) -> impl Iterator<Item = Result<SuitePublicKey>> + '_ {
        self.root.root_keys.iter().map(named_key)
    }

    fn repository_keys(&self) -> impl Iterator<Item = Result<SuitePublicKey>> + '_ {
        self.root.repository_keys.iter().map(named_key)
    }

    /// Accept a first `root.json` signed by one of the keys pinned on the
    /// device, which the document must also list as a root key. Pass the persisted root version and policy floor together.
    /// For a fresh repository, pass version zero and the default policy floor.
    pub fn bootstrap(
        bytes: &[u8],
        sig: &[u8],
        pinned: &[SuitePublicKey],
        minimum_version: u64,
        minimum_policy: PolicyFloor,
    ) -> Result<Self> {
        let hybrid_required = minimum_policy.root == SuitePolicy::HybridRequired
            || pinned.iter().any(|key| key.suite().is_hybrid());
        for key in pinned {
            key.validate().map_err(verification_error)?;
        }
        let (signers, minimum_policy) = if hybrid_required {
            let root = SuitePolicy::HybridRequired;
            (
                root,
                PolicyFloor {
                    root,
                    ..minimum_policy
                },
            )
        } else {
            (SuitePolicy::Ed25519, minimum_policy)
        };
        Self::authenticate(bytes, sig, pinned, signers, minimum_version, minimum_policy)
    }

    /// Accept `root.json` with the root keys of the last accepted root, which
    /// the device saved. Pass the version and the policy floor of that root.
    ///
    /// The document can be the accepted root again or a later one. When no
    /// saved key signed it, the result is [`Error::InvalidSignature`]. Then
    /// apply each published version in turn, from the saved version, with the
    /// root keys of the version before it. A key that a root removes cannot
    /// sign a later one.
    pub fn resume(
        bytes: &[u8],
        sig: &[u8],
        root_keys: &[SuitePublicKey],
        minimum_version: u64,
        minimum_policy: PolicyFloor,
    ) -> Result<Self> {
        let signers = SuitePolicy::Ed25519OrHybrid;
        Self::authenticate(
            bytes,
            sig,
            root_keys,
            signers,
            minimum_version,
            minimum_policy,
        )
    }

    /// Only the `keys` that the policy `signers` allows can sign the root. No
    /// key of `keys` can have another role in it.
    fn authenticate(
        bytes: &[u8],
        sig: &[u8],
        keys: &[SuitePublicKey],
        signers: SuitePolicy,
        minimum_version: u64,
        minimum_policy: PolicyFloor,
    ) -> Result<Self> {
        let allowed = keys
            .iter()
            .copied()
            .filter(|key| signers.allows(key.suite()))
            .map(Ok);
        let root = signed_root(allowed, bytes, sig)?;
        if root.version < minimum_version {
            return Err(Error::Rollback);
        }
        if !minimum_policy.allows(&root) {
            return Err(Error::Unauthorized);
        }
        reject_role_reuse(&root.repository_keys, keys.iter().copied().map(Ok))?;
        reject_role_reuse(&root.firmware_keys, keys.iter().copied().map(Ok))?;
        let mut trusted = Self::from_root(root)?;
        trusted.pinned = keys.to_vec();
        Ok(trusted)
    }

    /// Accept a repository's `root.json` on first use, before any key is
    /// pinned: it must be signed by one of its **own** root keys. This only
    /// proves consistency, not identity: show [`fingerprint`] of the returned
    /// key to the user and pin it only once they confirm it matches a value
    /// obtained another way (the transport may not authenticate the server).
    ///
    /// The key is in the document, so this function must decode bytes that no
    /// signature authenticated yet. It thus accepts only the exact text that
    /// [`manifest::encode_root`] writes, without members of a later format.
    pub fn first_use(bytes: &[u8], sig: &[u8]) -> Result<(Self, SuitePublicKey)> {
        let mut trusted = Self::from_root(decode_root(bytes)?)?;
        if manifest::encode_root(trusted.root())?.as_bytes() != bytes {
            return Err(manifest::Error::NoncanonicalDocument.into());
        }
        let key = signer(trusted.root_keys(), ROOT_DOMAIN, bytes, sig)?;
        trusted.pinned.push(key);
        Ok((trusted, key))
    }

    /// Move to the next `root.json`: it must have a higher version and be
    /// signed by a root key of **this** root that it lists itself. Apply each
    /// version in turn. To replace a root key, publish two versions: the old
    /// key signs one that lists both keys, then the new key signs one that
    /// lists only itself.
    pub fn update(&self, bytes: &[u8], sig: &[u8]) -> Result<Self> {
        let root = signed_root(self.root_keys(), bytes, sig)?;
        if root.version <= self.root.version {
            return Err(Error::Rollback);
        }
        if !self.policy_floor().allows(&root) {
            return Err(Error::Unauthorized);
        }
        reject_role_reuse(&root.repository_keys, self.root_keys())?;
        reject_role_reuse(&root.root_keys, self.repository_keys())?;
        reject_role_reuse(&root.repository_keys, self.pinned.iter().copied().map(Ok))?;
        reject_role_reuse(&root.firmware_keys, self.pinned.iter().copied().map(Ok))?;
        reject_role_reuse(&root.firmware_keys, self.root_keys())?;
        reject_role_reuse(&root.firmware_keys, self.repository_keys())?;
        let previous = || {
            self.root
                .firmware_keys
                .iter()
                .filter_map(|key| key.known_public_key().transpose())
                .map(|key| Ok(key?))
        };
        reject_role_reuse(&root.root_keys, previous())?;
        reject_role_reuse(&root.repository_keys, previous())?;
        let mut trusted = Self::from_root(root)?;
        trusted.pinned.clone_from(&self.pinned);
        Ok(trusted)
    }

    /// Copy the delegated keys so the device can release the decoded root.
    ///
    /// Keys of another, unknown, unimplemented or disabled suite are skipped and counted
    /// ([`FirmwareKeys::skipped`]). Without a usable key, the result is
    /// [`Error::Unauthorized`].
    ///
    /// Take firmware keys only from the root that [`TrustedRoot::bootstrap`]
    /// verified against the root key compiled into the firmware for the
    /// official repository. A root from [`TrustedRoot::first_use`] or from a
    /// third-party repository proves only that it is consistent: its firmware
    /// keys must never authorize a firmware image.
    #[cfg(feature = "firmware-update")]
    pub fn firmware_keys(&self) -> Result<FirmwareKeys> {
        let mut keys = FirmwareKeys {
            keys: [[0; 32]; xila_firmware_manifest::MAXIMUM_FIRMWARE_KEYS],
            count: 0,
            skipped: 0,
        };
        for source in &self.root.firmware_keys {
            match source.known_public_key()? {
                Some(public) if public.suite() == xila_firmware_manifest::SIGNATURE_SUITE => {
                    let destination = keys.keys.get_mut(keys.count).ok_or(Error::Unauthorized)?;
                    destination.copy_from_slice(&public.as_bytes()[1..]);
                    keys.count += 1;
                }
                _ => keys.skipped += 1,
            }
        }
        if keys.count == 0 {
            return Err(Error::Unauthorized);
        }
        Ok(keys)
    }

    /// Maximum detached signature size for the currently authenticated repository keys.
    pub fn repository_signature_limit(&self) -> usize {
        signature_limit(self.repository_keys().filter_map(Result::ok))
    }

    /// Maximum detached signature size for the currently authenticated root keys.
    pub fn root_signature_limit(&self) -> usize {
        signature_limit(self.root_keys().filter_map(Result::ok))
    }

    pub fn root(&self) -> &Root {
        &self.root
    }

    /// The suite policies to persist alongside this root's version.
    pub fn policy_floor(&self) -> PolicyFloor {
        PolicyFloor {
            root: self.root.root_policy,
            repository: self.root.repository_policy,
            package: self.root.package_policy,
        }
    }

    pub fn version(&self) -> u64 {
        self.root.version
    }

    /// Authenticate `index.json`. `minimum_version` is the highest index
    /// version already accepted (an equal version is the same publication).
    /// `now` is the current Unix time, or `None` without a trustworthy clock.
    /// A device uses [`read_index`](Self::read_index), which needs less memory.
    pub fn verify_index(
        &self,
        bytes: &[u8],
        sig: &[u8],
        minimum_version: u64,
        now: Option<u64>,
    ) -> Result<Index> {
        let mut reader = self.read_index(bytes.len(), sig, Wanted::Everything, usize::MAX)?;
        reader.update(bytes);
        reader.finish(minimum_version, now)
    }

    /// Start to authenticate an `index.json` of `length` bytes that arrives in
    /// chunks. The signature covers the length, so the caller must know it before
    /// the first byte. The reader keeps only the `wanted` records.
    ///
    /// The records are in memory before the signature check, so the server
    /// chooses their number. Above `limit` bytes of records, the result is
    /// [`Error::OutOfMemory`]. The list doubles when it is full, so the heap can
    /// reach about 1.8 times this value for a short time.
    pub fn read_index<'a>(
        &self,
        length: usize,
        signature: &'a [u8],
        wanted: Wanted<'a>,
        limit: usize,
    ) -> Result<IndexReader<'a>> {
        IndexReader::new(self.repository_keys(), length, signature, wanted, limit)
    }

    /// Authenticate one registry entry by its own signature. Without an index
    /// this proves origin, not freshness: also call [`check_listed`] when an
    /// index is available.
    pub fn verify_entry(&self, bytes: &[u8], sig: &[u8]) -> Result<RegistryEntry> {
        if bytes.len() > manifest::MAX_MANIFEST_BYTES {
            return Err(manifest::Error::TooLarge.into());
        }
        signer(self.repository_keys(), ENTRY_DOMAIN, bytes, sig)?;
        let entry = decode_registry_entry(bytes)?;
        let package_key = package_key(&entry)?;
        self.authorize_package_key(package_key)?;
        Ok(entry)
    }

    /// Authenticate the presentation document (README and desk icon) of the
    /// package `name` at `version` by its own signature. A correctly signed
    /// document of another package or version is refused with
    /// [`manifest::Error::RegistryMismatch`], so a server cannot replay it.
    /// The index does not list presentation documents, so this proves origin,
    /// not freshness. See decision record 0027.
    #[cfg(feature = "presentation")]
    pub fn verify_presentation(
        &self,
        bytes: &[u8],
        sig: &[u8],
        name: &str,
        version: &str,
    ) -> Result<manifest::Presentation> {
        if bytes.len() > manifest::presentation::MAX_PRESENTATION_BYTES {
            return Err(manifest::Error::TooLarge.into());
        }
        signer(
            self.repository_keys(),
            manifest::PRESENTATION_DOMAIN,
            bytes,
            sig,
        )?;
        let presentation = manifest::decode_presentation(bytes)?;
        if presentation.name != name || presentation.version != version {
            return Err(manifest::Error::RegistryMismatch.into());
        }
        Ok(presentation)
    }

    fn authorize_package_key(&self, key: SuitePublicKey) -> Result<()> {
        if !self.root.package_policy.allows(key.suite()) {
            return Err(Error::Unauthorized);
        }
        self.check_package_role(&key)
    }

    /// Reject a package key that shares an algorithm component with a root
    /// or repository key. Use this for historical rotations, whose earlier
    /// keys may predate the current package suite policy.
    pub fn check_package_role(&self, key: &SuitePublicKey) -> Result<()> {
        if self
            .pinned
            .iter()
            .any(|pinned| pinned.shares_component(key))
        {
            return Err(Error::Unauthorized);
        }
        reject_role_reuse(&self.root.root_keys, [Ok(*key)])?;
        reject_role_reuse(&self.root.firmware_keys, [Ok(*key)])?;
        reject_role_reuse(&self.root.repository_keys, [Ok(*key)])
    }

    /// Verify continuity and apply this root's package policy to the offered key.
    /// Check every key in the rotation chain for reuse across roles.
    pub fn verify_key_continuity(
        &self,
        name: &str,
        installed: &PackageKey,
        offered: &PackageKey,
        rotations: &[SignedRotation<'_>],
    ) -> Result<()> {
        self.authorize_package_key(parse_package_key(offered)?)?;
        check_continuity(name, installed, offered, rotations, |key| {
            self.check_package_role(key)
        })
    }
}

/// Maximum signature length for a set of trusted keys, or the format cap
/// if no key is available yet (for example during first use).
pub fn signature_limit(keys: impl IntoIterator<Item = SuitePublicKey>) -> usize {
    keys.into_iter()
        .filter_map(|key| key.suite().signature_bytes().ok())
        .max()
        .unwrap_or(MAX_SIGNATURE_BYTES)
}

/// Require `bytes` to be exactly the file the index lists at `path`, and the
/// entry of a version that is not withdrawn. An installer that checks each entry
/// with this function never installs a withdrawn version.
pub fn check_listed(index: &Index, path: &str, bytes: &[u8]) -> Result<()> {
    let file = index.file(path).ok_or(Error::NotListed)?;
    if file.withdrawn.is_some() {
        return Err(Error::Withdrawn);
    }
    check_file(file, bytes)
}

/// Require `bytes` to have the size and SHA-256 of `file`. This also accepts the
/// entry of a withdrawn version, so use [`check_listed`] for an installation.
pub fn check_file(file: &IndexFile, bytes: &[u8]) -> Result<()> {
    let expected = decode_sha256(&file.sha256).map_err(|_| Error::NotListed)?;
    let digest = sha256(bytes).map_err(|_| Error::NotListed)?;
    if file.size != bytes.len() as u64 || digest != expected {
        return Err(Error::NotListed);
    }
    Ok(())
}

/// The public key that must verify the package manifest described by `entry`.
/// Obtain the entry from [`TrustedRoot::verify_entry`] before using this on a device.
pub fn package_key(entry: &RegistryEntry) -> Result<SuitePublicKey> {
    parse_package_key(&entry.package_key)
}

pub(crate) fn parse_package_key(key: &PackageKey) -> Result<SuitePublicKey> {
    key.validate()?;
    let key = key.public_key_bytes()?;
    key.validate().map_err(|error| match error {
        xila_package_verification::Error::UnsupportedSuite => Error::UnsupportedSuite,
        _ => Error::Unauthorized,
    })?;
    Ok(key)
}

/// The exact rotation JSON and its suite-tagged detached signature.
#[derive(Clone, Copy)]
pub struct SignedRotation<'a> {
    pub bytes: &'a [u8],
    pub signature: &'a [u8],
}

/// Verify the next generation against the current key and the exact package
/// identifier. A record cannot change the identifier or skip a generation.
pub fn verify_rotation(
    name: &str,
    current: &PackageKey,
    signed: SignedRotation<'_>,
) -> Result<PackageKey> {
    verify_rotation_in(ROTATION_DOMAIN, name, current, signed)
}

/// [`verify_rotation`] for the record of one signature domain. The key of a
/// package and the key of a fleet have the same record in different domains.
pub(crate) fn verify_rotation_in(
    domain: &[u8],
    name: &str,
    current: &PackageKey,
    signed: SignedRotation<'_>,
) -> Result<PackageKey> {
    if signed.bytes.len() > manifest::MAX_ROTATION_BYTES {
        return Err(manifest::Error::TooLarge.into());
    }
    let current_key = parse_package_key(current)?;
    verify_signer(&current_key, domain, signed.bytes, signed.signature)?;
    let rotation = decode_rotation(signed.bytes)?;
    if rotation.name != name
        || Some(rotation.generation) != current.generation.checked_add(1)
        || rotation.previous_key_bytes()? != current.public_key_bytes()?
    {
        return Err(Error::Unauthorized);
    }
    let next = PackageKey {
        generation: rotation.generation,
        public_key: rotation.new_key,
    };
    let next_key = parse_package_key(&next)?;
    if current_key.suite().is_hybrid() && !next_key.suite().is_hybrid() {
        return Err(Error::Unauthorized);
    }
    Ok(next)
}

/// The generations of the records that a device reads in one synchronization to
/// go from the key generation `installed` to `offered`, in order. It is an error
/// if there are more than [`manifest::MAX_ROTATION_RECORDS`]. Without a newer
/// key, there is no record to read.
pub fn rotation_generations(
    installed: u32,
    offered: u32,
) -> Result<impl ExactSizeIterator<Item = u32>> {
    if offered.saturating_sub(installed) as usize > manifest::MAX_ROTATION_RECORDS {
        return Err(Error::Unauthorized);
    }
    Ok((installed..offered).map(|generation| generation + 1))
}

/// Require the offered key to equal the installed key or the end of a
/// complete forward chain. Pass the records of [`rotation_generations`]. Both
/// keys must have been obtained from verified package origins or entries.
pub fn verify_key_continuity(
    name: &str,
    installed: &PackageKey,
    offered: &PackageKey,
    rotations: &[SignedRotation<'_>],
) -> Result<()> {
    check_continuity(name, installed, offered, rotations, |_| Ok(()))
}

fn check_continuity(
    name: &str,
    installed: &PackageKey,
    offered: &PackageKey,
    rotations: &[SignedRotation<'_>],
    check_role: impl Fn(&SuitePublicKey) -> Result<()>,
) -> Result<()> {
    check_role(&parse_package_key(installed)?)?;
    offered.validate()?;
    let records = rotation_generations(installed.generation, offered.generation)?;
    if offered.generation < installed.generation || records.len() != rotations.len() {
        return Err(Error::Unauthorized);
    }
    let mut current = installed.clone();
    let mut seen = Vec::with_capacity(rotations.len() + 1);
    seen.push(installed.public_key_bytes()?);
    for signed in rotations {
        current = verify_rotation(name, &current, *signed)?;
        let raw = current.public_key_bytes()?;
        check_role(&raw)?;
        if seen.contains(&raw) {
            return Err(Error::Unauthorized);
        }
        seen.push(raw);
    }
    if seen[rotations.len()] != offered.public_key_bytes()? {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

/// Human-comparable fingerprint of a public key: the first 16 bytes of its
/// SHA-256 as eight groups of four hexadecimal digits.
pub fn fingerprint(public_key: &SuitePublicKey) -> String {
    // A tagged key cannot exceed SHA-256's length limit.
    let digest = sha256(public_key.as_bytes()).unwrap_or([0; 32]);
    let mut output = String::with_capacity(39);
    for (index, pair) in digest[..16].chunks(2).enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.push_str(&format!("{:02x}{:02x}", pair[0], pair[1]));
    }
    output
}

/// Whether an entry can be installed on a device whose target is `target`
/// and whose Xila release is `running`, following
/// [`manifest::target_compatible`] and [`manifest::compatible`].
pub fn compatible(entry: &RegistryEntry, target: &str, running: XilaVersion) -> bool {
    manifest::target_compatible(&entry.target, target)
        && manifest::compatible(entry.xila_version, running)
}

/// Registry-relative paths of the entries to try for `name`: the exact
/// `version` if given (it must be listed), otherwise every listed semantic
/// version newest first (prereleases excluded). Fetch them in order and keep
/// the first [`compatible`] one.
///
/// Withdrawn versions are not candidates. The result is [`Error::Withdrawn`]
/// for a withdrawn exact version, or when no version is left because of a
/// withdrawal.
pub fn candidates(index: &Index, name: &str, version: Option<&str>) -> Result<Vec<String>> {
    match version {
        Some(version) => {
            let path = entry_path(name, version);
            match index.file(&path) {
                None => Err(Error::NotListed),
                Some(file) if file.withdrawn.is_some() => Err(Error::Withdrawn),
                Some(_) => Ok(alloc::vec![path]),
            }
        }
        None => {
            let versions = manifest::index_versions(index, name, false);
            let mut withdrawn = manifest::index_withdrawn_versions(index, name);
            if versions.is_empty() && withdrawn.next().is_some() {
                return Err(Error::Withdrawn);
            }
            Ok(versions
                .into_iter()
                .map(|version| entry_path(name, version))
                .collect())
        }
    }
}

/// Why the registry withdrew `version` of `name`, or `None` when it did not.
/// The index must come from [`TrustedRoot::verify_index`]: then the text is
/// short printable ASCII. Use this to warn about an installed version, which
/// stays installed and continues to run.
pub fn withdrawal<'a>(index: &'a Index, name: &str, version: &str) -> Option<&'a str> {
    index.file(&entry_path(name, version))?.withdrawn.as_deref()
}

/// Registry-relative path of the entry for `name` at `version`.
pub fn entry_path(name: &str, version: &str) -> String {
    format!("packages/{}/{version}.json", name.replace('.', "/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use ed25519_dalek::{Signer, SigningKey};
    use xila_package_manifest::{
        Archive, INDEX_DOMAIN, INDEX_FORMAT_VERSION, INDEX_SCHEMA_URL, ROOT_SCHEMA_URL,
        TRUST_FORMAT_VERSION, encode_index, encode_public_key, encode_registry_entry, encode_root,
        signed_message,
    };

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

    fn root_json(version: u64, root: &SigningKey, repository: &SigningKey) -> String {
        rotation_json(version, &[root], repository)
    }

    fn rotation_json(version: u64, roots: &[&SigningKey], repository: &SigningKey) -> String {
        encode_root(&Root {
            schema: Some(ROOT_SCHEMA_URL.into()),
            format_version: TRUST_FORMAT_VERSION,
            firmware_keys: vec![],
            root_policy: xila_package_manifest::SuitePolicy::Ed25519,
            repository_policy: xila_package_manifest::SuitePolicy::Ed25519,
            package_policy: xila_package_manifest::SuitePolicy::Ed25519,
            version,
            root_keys: roots
                .iter()
                .enumerate()
                .map(|(index, key)| named(&format!("root-{index}"), key))
                .collect(),
            repository_keys: vec![named("repository", repository)],
        })
        .unwrap()
    }

    fn entry() -> RegistryEntry {
        RegistryEntry {
            schema: None,
            format_version: manifest::REGISTRY_FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            version: "0.1.0".into(),
            target: "wasm32-wasip1".into(),
            xila_version: XilaVersion::new(0, 1),
            capabilities: vec![],
            metadata: None,
            package_key: PackageKey::new(
                1,
                &xila_package_manifest::SuitePublicKey::from_ed25519(
                    &key(3).verifying_key().to_bytes(),
                ),
            )
            .unwrap(),
            archive: Archive {
                url: "https://xila.example/clock.xpk".into(),
                sha256: "c".repeat(64),
                size: 10,
            },
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256Verifier::new();
        hasher.update(bytes).unwrap();
        hasher
            .finalize()
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn trusted() -> TrustedRoot {
        let root = root_json(1, &key(1), &key(2));
        let pinned = [xila_package_manifest::SuitePublicKey::from_ed25519(
            &key(1).verifying_key().to_bytes(),
        )];
        TrustedRoot::bootstrap(
            root.as_bytes(),
            &sign(&key(1), ROOT_DOMAIN, root.as_bytes()),
            &pinned,
            0,
            PolicyFloor::default(),
        )
        .unwrap()
    }

    #[test]
    fn firmware_keys_cannot_cross_roles_during_a_root_change() {
        let initial = trusted();
        let change = |trusted: &TrustedRoot, root: &Root, signer: u8| {
            let bytes = encode_root(root).unwrap();
            trusted.update(
                bytes.as_bytes(),
                &sign(&key(signer), ROOT_DOMAIN, bytes.as_bytes()),
            )
        };
        let mut next = initial.root().clone();
        next.version += 1;
        next.root_keys = vec![named("root", &key(1)), named("next", &key(4))];
        next.repository_keys = vec![named("online", &key(5))];
        next.firmware_keys = vec![named("firmware", &key(2))];
        assert_eq!(change(&initial, &next, 1).err(), Some(Error::Unauthorized));
        next.firmware_keys = vec![named("firmware", &key(3))];
        let delegated = change(&initial, &next, 1).unwrap();
        let entry = encode_registry_entry(&entry()).unwrap();
        assert_eq!(
            delegated.verify_entry(
                entry.as_bytes(),
                &sign(&key(5), ENTRY_DOMAIN, entry.as_bytes())
            ),
            Err(Error::Unauthorized),
        );
        next.version += 1;
        next.firmware_keys.clear();
        next.root_keys = vec![named("next", &key(4))];
        let revoked = change(&delegated, &next, 4).unwrap();
        assert!(revoked.root().firmware_keys.is_empty());
        next.root_keys = vec![named("next", &key(4)), named("root", &key(3))];
        assert_eq!(
            change(&delegated, &next, 4).err(),
            Some(Error::Unauthorized)
        );
        next.root_keys = vec![named("root", &key(4))];
        next.repository_keys = vec![named("online", &key(3))];
        assert_eq!(
            change(&delegated, &next, 4).err(),
            Some(Error::Unauthorized)
        );
        next.repository_keys = vec![named("online", &key(5))];
        next.firmware_keys = vec![named("pin", &key(1))];
        assert_eq!(
            change(&delegated, &next, 4).err(),
            Some(Error::Unauthorized)
        );
    }

    #[test]
    fn firmware_keys_are_bounded_and_disjoint_from_other_root_roles() {
        let mut root = trusted().root().clone();
        for seed in [1, 2] {
            root.firmware_keys = vec![named("firmware", &key(seed))];
            assert_eq!(root.validate(), Err(manifest::Error::InvalidRoot));
        }
        root.firmware_keys = (3..=6)
            .map(|seed| named(&format!("key-{seed}"), &key(seed)))
            .collect();
        assert!(root.validate().is_ok());
        root.firmware_keys.push(named("fifth", &key(7)));
        assert_eq!(root.validate(), Err(manifest::Error::InvalidRoot));
        root.firmware_keys = vec![named("first", &key(4)), named("second", &key(4))];
        assert_eq!(root.validate(), Err(manifest::Error::InvalidRoot));
        let hybrid = SuitePublicKey::from_payload(Suite::Ed25519SlhDsaSha2_128s, &[1; 64]).unwrap();
        root.firmware_keys = vec![NamedKey {
            id: "hybrid".into(),
            public_key: encode_public_key(&hybrid),
        }];
        // Manifest version 1 cannot use a hybrid key, but a later format can:
        // the root stays valid and the firmware role skips the key.
        assert!(root.validate().is_ok());
        root.root_keys = root.firmware_keys;
        root.root_policy = SuitePolicy::HybridRequired;
        root.firmware_keys = vec![NamedKey {
            id: "component".into(),
            public_key: encode_public_key(&SuitePublicKey::from_ed25519(&[1; 32])),
        }];
        assert_eq!(root.validate(), Err(manifest::Error::InvalidRoot));
    }

    #[cfg(feature = "firmware-update")]
    #[test]
    fn only_a_delegated_firmware_key_authorizes_the_image() {
        use xila_firmware_manifest::{self as firmware, Manifest, Requirements, Version};
        let initial = trusted();
        assert_eq!(initial.firmware_keys().err(), Some(Error::Unauthorized));
        let mut root = initial.root().clone();
        root.version += 1;
        root.firmware_keys = vec![named("spare", &key(3)), named("release", &key(4))];
        let bytes = encode_root(&root).unwrap();
        let keys = initial
            .update(
                bytes.as_bytes(),
                &sign(&key(1), ROOT_DOMAIN, bytes.as_bytes()),
            )
            .unwrap()
            .firmware_keys()
            .unwrap();
        let version = Version {
            major: 1,
            minor: 2,
            patch: 3,
        };
        let manifest = Manifest::new("board", [2; 32], 1, version, 1, [0; 32]).unwrap();
        let body = manifest.encode();
        let required = Requirements {
            board: "board",
            layout_sha256: [2; 32],
            minimum_security_version: 1,
            maximum_image_size: 1,
        };
        for seed in 1..=5 {
            let public = key(seed).verifying_key().to_bytes();
            let signature = key(seed).sign(&firmware::signed_message(&public, &body));
            let header = [body.as_slice(), signature.to_bytes().as_slice()].concat();
            let result = keys.verify(&header, &required);
            if matches!(seed, 3 | 4) {
                assert_eq!(result, Ok(manifest));
            } else {
                assert_eq!(result, Err(firmware::Error::Signature));
            }
        }
    }

    #[cfg(feature = "firmware-update")]
    #[test]
    fn firmware_keys_of_an_unknown_suite_are_skipped() {
        use xila_firmware_manifest::{self as firmware, Manifest, Requirements, Version};
        let initial = trusted();
        let change = |firmware_keys: Vec<NamedKey>| {
            let mut root = initial.root().clone();
            root.version += 1;
            root.firmware_keys = firmware_keys;
            let bytes = encode_root(&root).unwrap();
            initial.update(
                bytes.as_bytes(),
                &sign(&key(1), ROOT_DOMAIN, bytes.as_bytes()),
            )
        };
        let unknown = NamedKey {
            id: "future".into(),
            public_key: "future-suite:AAAA".into(),
        };

        // The root stays usable for packages, and the known key still works.
        let next = change(vec![unknown.clone(), named("release", &key(4))]).unwrap();
        assert_eq!(next.repository_keys().count(), 1);
        let keys = next.firmware_keys().unwrap();
        assert_eq!(keys.skipped(), 1);
        let version = Version {
            major: 1,
            minor: 0,
            patch: 0,
        };
        let body = Manifest::new("board", [2; 32], 1, version, 1, [0; 32])
            .unwrap()
            .encode();
        let public = key(4).verifying_key().to_bytes();
        let signature = key(4).sign(&firmware::signed_message(&public, &body));
        let header = [body.as_slice(), signature.to_bytes().as_slice()].concat();
        let required = Requirements {
            board: "board",
            layout_sha256: [2; 32],
            minimum_security_version: 1,
            maximum_image_size: 1,
        };
        assert!(keys.verify(&header, &required).is_ok());

        // Only unknown keys: the root is accepted, firmware updates are off.
        let next = change(vec![unknown]).unwrap();
        assert_eq!(next.firmware_keys().err(), Some(Error::Unauthorized));

        // A known suite name without an implementation is skipped too.
        let not_implemented = NamedKey {
            id: "lattice".into(),
            public_key: "ml-dsa-44:AAAA".into(),
        };
        let next = change(vec![not_implemented, named("release", &key(4))]).unwrap();
        assert_eq!(next.firmware_keys().unwrap().skipped(), 1);

        // A suite that this build may not enable is skipped in every build.
        let slh_dsa = SuitePublicKey::from_payload(Suite::SlhDsaSha2_128s, &[1; 32]).unwrap();
        let slh_dsa = NamedKey {
            id: "hash-based".into(),
            public_key: encode_public_key(&slh_dsa),
        };
        let next = change(vec![slh_dsa.clone(), named("release", &key(4))]).unwrap();
        assert_eq!(next.repository_keys().count(), 1);
        assert_eq!(next.firmware_keys().unwrap().skipped(), 1);
        let next = change(vec![slh_dsa]).unwrap();
        assert_eq!(next.firmware_keys().err(), Some(Error::Unauthorized));

        // A known suite with a bad payload is still an error.
        let damaged = NamedKey {
            id: "damaged".into(),
            public_key: "ed25519:AAAA".into(),
        };
        let mut root = initial.root().clone();
        root.firmware_keys = vec![damaged];
        assert_eq!(root.validate(), Err(manifest::Error::InvalidRoot));

        // A malformed key is an error, not a key of an unknown suite.
        let valid = encode_public_key(&SuitePublicKey::from_ed25519(&[1; 32]));
        let uppercase = valid.replacen("ed25519", "Ed25519", 1);
        for malformed in [
            "",
            "AAAA",
            ":",
            ":AAAA",
            "future-suite:",
            "ed25519 :x",
            &uppercase,
        ] {
            root.firmware_keys = vec![NamedKey {
                id: "malformed".into(),
                public_key: malformed.into(),
            }];
            assert_eq!(
                root.validate(),
                Err(manifest::Error::InvalidRoot),
                "{malformed}"
            );
        }
    }

    #[test]
    fn a_root_of_an_unknown_suite_is_refused_with_its_own_error() {
        let initial = trusted();
        let mut root = initial.root().clone();
        root.version += 1;
        let valid = encode_root(&root).unwrap();
        // `encode_root` refuses such a root, so edit the encoded document.
        let damaged = Error::Metadata(manifest::Error::InvalidRoot);
        for (old, new, expected) in [
            (&*root.root_keys[0].public_key, "future-suite:AAAA", None),
            (
                &root.root_keys[0].public_key,
                "ed25519:AAAA",
                Some(&damaged),
            ),
            (&root.repository_keys[0].public_key, "ml-dsa-44:AAAA", None),
            (
                &root.repository_keys[0].public_key,
                "ed25519:AAAA",
                Some(&damaged),
            ),
        ] {
            let expected = expected.unwrap_or(&Error::UnsupportedSuite);
            let bytes = valid.replacen(old, new, 1);
            assert_ne!(bytes, valid);
            let bytes = bytes.as_bytes();
            let signature = sign(&key(1), ROOT_DOMAIN, bytes);
            let pinned = [SuitePublicKey::from_ed25519(
                &key(1).verifying_key().to_bytes(),
            )];
            let floor = PolicyFloor::default();
            for result in [
                initial.update(bytes, &signature),
                TrustedRoot::bootstrap(bytes, &signature, &pinned, 0, floor),
                TrustedRoot::resume(bytes, &signature, &pinned, 0, floor),
                TrustedRoot::first_use(bytes, &signature).map(|(root, _)| root),
            ] {
                assert_eq!(result.err().as_ref(), Some(expected), "{new}");
            }
            // With a saved key, the signature is checked before the document.
            let other = sign(&key(9), ROOT_DOMAIN, bytes);
            for result in [
                initial.update(bytes, &other),
                TrustedRoot::bootstrap(bytes, &other, &pinned, 0, floor),
                TrustedRoot::resume(bytes, &other, &pinned, 0, floor),
            ] {
                assert_eq!(result.err(), Some(Error::InvalidSignature), "{new}");
            }
        }
    }

    #[test]
    fn an_entry_of_an_unknown_suite_is_refused_with_its_own_error() {
        let trusted = trusted();
        let valid = encode_registry_entry(&entry()).unwrap();
        for (new, expected) in [
            ("future-suite:AAAA", Error::UnsupportedSuite),
            ("ml-dsa-44:AAAA", Error::UnsupportedSuite),
            (
                "ed25519:AAAA",
                Error::Metadata(manifest::Error::InvalidPackageKey),
            ),
        ] {
            let bytes = valid.replacen(&entry().package_key.public_key, new, 1);
            assert_ne!(bytes, valid);
            let bytes = bytes.as_bytes();
            let mut signature = sign(&key(2), ENTRY_DOMAIN, bytes);
            assert_eq!(trusted.verify_entry(bytes, &signature), Err(expected));
            let other = sign(&key(9), ENTRY_DOMAIN, bytes);
            assert_eq!(
                trusted.verify_entry(bytes, &other),
                Err(Error::InvalidSignature)
            );
            signature[0] = 9;
            assert_eq!(
                trusted.verify_entry(bytes, &signature),
                Err(Error::UnsupportedSuite)
            );
        }
    }

    #[cfg(not(feature = "slh-dsa-sha2-128s"))]
    #[test]
    fn a_hybrid_repository_key_needs_the_slh_dsa_feature() {
        let initial = trusted();
        let mut payload = [1; 64];
        payload[..32].copy_from_slice(&key(5).verifying_key().to_bytes());
        let hybrid = SuitePublicKey::from_payload(Suite::Ed25519SlhDsaSha2_128s, &payload).unwrap();
        let mut root = initial.root().clone();
        root.version += 1;
        root.repository_keys = vec![NamedKey {
            id: "hybrid".into(),
            public_key: encode_public_key(&hybrid),
        }];
        root.repository_policy = SuitePolicy::Ed25519OrHybrid;
        let bytes = encode_root(&root).unwrap();
        assert_eq!(
            initial
                .update(
                    bytes.as_bytes(),
                    &sign(&key(1), ROOT_DOMAIN, bytes.as_bytes()),
                )
                .err(),
            Some(Error::UnsupportedSuite)
        );
    }

    #[test]
    fn bootstrap_requires_a_pinned_root_key() {
        let root = root_json(1, &key(1), &key(2));
        let pinned = [xila_package_manifest::SuitePublicKey::from_ed25519(
            &key(1).verifying_key().to_bytes(),
        )];
        let by_repository = sign(&key(2), ROOT_DOMAIN, root.as_bytes());
        assert_eq!(
            TrustedRoot::bootstrap(
                root.as_bytes(),
                &by_repository,
                &pinned,
                0,
                PolicyFloor::default()
            )
            .err(),
            Some(Error::InvalidSignature)
        );
        let good = sign(&key(1), ROOT_DOMAIN, root.as_bytes());
        assert_eq!(
            TrustedRoot::bootstrap(root.as_bytes(), &good, &pinned, 2, PolicyFloor::default())
                .err(),
            Some(Error::Rollback)
        );
        assert_eq!(trusted().version(), 1);
    }

    #[test]
    fn oversized_documents_are_rejected_before_signature_checks() {
        let trusted = trusted();
        let big = vec![b' '; manifest::MAX_MANIFEST_BYTES + 1];
        let pinned = [xila_package_manifest::SuitePublicKey::from_ed25519(
            &key(1).verifying_key().to_bytes(),
        )];
        assert_eq!(
            TrustedRoot::bootstrap(&big, &[0; 64], &pinned, 0, PolicyFloor::default()).err(),
            Some(Error::Metadata(manifest::Error::TooLarge))
        );
        assert_eq!(
            trusted.update(&big, &[0; 64]).err(),
            Some(Error::Metadata(manifest::Error::TooLarge))
        );
        assert_eq!(
            trusted.verify_entry(&big, &[0; 64]).err(),
            Some(Error::Metadata(manifest::Error::TooLarge))
        );
        let big_index = vec![b' '; manifest::MAX_INDEX_BYTES + 1];
        assert_eq!(
            trusted.verify_index(&big_index, &[0; 64], 0, None).err(),
            Some(Error::Metadata(manifest::Error::TooLarge))
        );
        assert_eq!(
            format!("{}", Error::Unauthorized),
            "package key is invalid or is not authorized by the installed key"
        );
        assert_eq!(
            format!("{}", Error::OutOfMemory),
            "not enough memory for the registry index"
        );
    }

    #[test]
    fn root_rotation_needs_the_previous_root_key_and_a_higher_version() {
        let trusted = trusted();
        // Rotate both keys: the old root key signs version 2, which lists it
        // and the new one.
        let next = rotation_json(2, &[&key(1), &key(3)], &key(4));
        let rotated = trusted
            .update(
                next.as_bytes(),
                &sign(&key(1), ROOT_DOMAIN, next.as_bytes()),
            )
            .unwrap();
        assert_eq!(rotated.version(), 2);
        // A root that does not list its signer could not be accepted again.
        let unlisted = root_json(2, &key(3), &key(4));
        assert_eq!(
            trusted
                .update(
                    unlisted.as_bytes(),
                    &sign(&key(1), ROOT_DOMAIN, unlisted.as_bytes())
                )
                .err(),
            Some(Error::Unauthorized)
        );
        // The new root key alone cannot introduce itself.
        assert_eq!(
            trusted
                .update(
                    next.as_bytes(),
                    &sign(&key(3), ROOT_DOMAIN, next.as_bytes())
                )
                .err(),
            Some(Error::InvalidSignature)
        );
        // Replaying the same version is a rollback.
        let same = root_json(1, &key(1), &key(4));
        assert_eq!(
            trusted
                .update(
                    same.as_bytes(),
                    &sign(&key(1), ROOT_DOMAIN, same.as_bytes())
                )
                .err(),
            Some(Error::Rollback)
        );
        // After rotation the old repository key is no longer trusted.
        let entry = encode_registry_entry(&entry()).unwrap();
        assert_eq!(
            rotated
                .verify_entry(
                    entry.as_bytes(),
                    &sign(&key(2), ENTRY_DOMAIN, entry.as_bytes())
                )
                .err(),
            Some(Error::InvalidSignature)
        );
    }

    #[test]
    fn saved_root_keys_follow_each_version_and_drop_a_removed_key() {
        let public = |seed| SuitePublicKey::from_ed25519(key(seed).verifying_key().as_bytes());
        let resume = |text: &str, by: u8, keys: &[SuitePublicKey], version| {
            let signature = sign(&key(by), ROOT_DOMAIN, text.as_bytes());
            let floor = PolicyFloor::default();
            TrustedRoot::resume(text.as_bytes(), &signature, keys, version, floor)
        };
        let saved =
            |trusted: &TrustedRoot| -> Vec<_> { trusted.root_keys().map(Result::unwrap).collect() };
        let first = root_json(1, &key(1), &key(2));
        let both = rotation_json(2, &[&key(1), &key(3)], &key(4));
        let last = root_json(3, &key(3), &key(4));

        // The first keys do not reach version 3 without version 2.
        let keys = [public(1)];
        assert!(resume(&first, 1, &keys, 1).is_ok());
        assert_eq!(
            resume(&last, 3, &keys, 1).err(),
            Some(Error::InvalidSignature)
        );
        let keys = saved(&resume(&both, 1, &keys, 1).unwrap());
        assert_eq!(keys, [public(1), public(3)]);
        // The same version is accepted again, an older one is not.
        assert!(resume(&both, 1, &keys, 2).is_ok());
        assert_eq!(resume(&first, 1, &keys, 2).err(), Some(Error::Rollback));
        let keys = saved(&resume(&last, 3, &keys, 2).unwrap());
        assert_eq!(keys, [public(3)]);
        // The removed key signs nothing more, at the same or a later version.
        for version in [3, 4] {
            let forged = rotation_json(version, &[&key(1), &key(3)], &key(5));
            assert_eq!(
                resume(&forged, 1, &keys, 3).err(),
                Some(Error::InvalidSignature)
            );
        }
        // A saved key cannot take the repository role.
        let reused = root_json(4, &key(3), &key(1));
        let keys = [public(1), public(3)];
        assert_eq!(
            resume(&reused, 3, &keys, 3).err(),
            Some(Error::Unauthorized)
        );
    }

    #[cfg(feature = "presentation")]
    #[test]
    fn presentations_need_the_repository_key_and_their_domain() {
        let trusted = trusted();
        let presentation = manifest::Presentation {
            schema: None,
            format_version: manifest::PRESENTATION_FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            version: "0.1.0".into(),
            readme: None,
            icon: Some(manifest::presentation::Icon {
                text: "Cl".into(),
                color: alloc::vec![1, 2, 3],
            }),
        };
        let encoded = manifest::encode_presentation(&presentation).unwrap();
        let bytes = encoded.as_bytes();
        let domain = manifest::PRESENTATION_DOMAIN;
        assert_eq!(
            trusted.verify_presentation(
                bytes,
                &sign(&key(2), domain, bytes),
                "dev.xila.clock",
                "0.1.0"
            ),
            Ok(presentation)
        );
        // A signed document of another version or package is not a replay
        // target.
        for (name, version) in [("dev.xila.clock", "0.2.0"), ("dev.xila.other", "0.1.0")] {
            assert_eq!(
                trusted.verify_presentation(bytes, &sign(&key(2), domain, bytes), name, version),
                Err(Error::Metadata(manifest::Error::RegistryMismatch))
            );
        }
        for signature in [
            sign(&key(3), domain, bytes),
            sign(&key(2), ENTRY_DOMAIN, bytes),
        ] {
            assert_eq!(
                trusted.verify_presentation(bytes, &signature, "dev.xila.clock", "0.1.0"),
                Err(Error::InvalidSignature)
            );
        }
        let big = alloc::vec![b' '; manifest::presentation::MAX_PRESENTATION_BYTES + 1];
        assert_eq!(
            trusted.verify_presentation(&big, &[0; 64], "dev.xila.clock", "0.1.0"),
            Err(Error::Metadata(manifest::Error::TooLarge))
        );
    }

    #[test]
    fn entries_need_the_repository_key_and_the_entry_domain() {
        let trusted = trusted();
        let entry = entry();
        let encoded = encode_registry_entry(&entry).unwrap();
        let bytes = encoded.as_bytes();
        assert_eq!(
            trusted.verify_entry(bytes, &sign(&key(2), ENTRY_DOMAIN, bytes)),
            Ok(entry)
        );
        for signature in [
            sign(&key(3), ENTRY_DOMAIN, bytes),
            sign(&key(2), INDEX_DOMAIN, bytes),
        ] {
            assert_eq!(
                trusted.verify_entry(bytes, &signature),
                Err(Error::InvalidSignature)
            );
        }
        let repository_entry = RegistryEntry {
            package_key: PackageKey::new(
                1,
                &xila_package_manifest::SuitePublicKey::from_ed25519(
                    &key(2).verifying_key().to_bytes(),
                ),
            )
            .unwrap(),
            ..self::entry()
        };
        let encoded = encode_registry_entry(&repository_entry).unwrap();
        let bytes = encoded.as_bytes();
        assert_eq!(
            trusted.verify_entry(bytes, &sign(&key(2), ENTRY_DOMAIN, bytes)),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn index_rejects_rollback_expiry_and_unlisted_files() {
        let trusted = trusted();
        let entry = encode_registry_entry(&entry()).unwrap();
        let path = entry_path("dev.xila.clock", "0.1.0");
        assert_eq!(path, "packages/dev/xila/clock/0.1.0.json");
        let index = encode_index(&Index {
            schema: Some(INDEX_SCHEMA_URL.into()),
            format_version: INDEX_FORMAT_VERSION,
            version: 100,
            expires: 200,
            files: vec![IndexFile {
                path: path.clone(),
                sha256: sha256_hex(entry.as_bytes()),
                size: entry.len() as u64,
                withdrawn: None,
            }],
        })
        .unwrap();
        let sig = sign(&key(2), INDEX_DOMAIN, index.as_bytes());
        let index_bytes = index.as_bytes();
        let accepted = trusted
            .verify_index(index_bytes, &sig, 100, Some(150))
            .unwrap();
        assert!(trusted.verify_index(index_bytes, &sig, 0, None).is_ok());
        assert_eq!(
            trusted.verify_index(index_bytes, &sig, 101, None).err(),
            Some(Error::Rollback)
        );
        assert_eq!(
            trusted.verify_index(index_bytes, &sig, 0, Some(200)).err(),
            Some(Error::Expired)
        );
        assert_eq!(
            trusted
                .verify_index(
                    index_bytes,
                    &sign(&key(2), ENTRY_DOMAIN, index_bytes),
                    0,
                    None
                )
                .err(),
            Some(Error::InvalidSignature)
        );

        assert!(check_listed(&accepted, &path, entry.as_bytes()).is_ok());
        let mut changed = entry.clone().into_bytes();
        changed[0] = b' ';
        assert_eq!(
            check_listed(&accepted, &path, &changed).err(),
            Some(Error::NotListed)
        );
        assert_eq!(
            check_listed(
                &accepted,
                &rotation_path("example.xila.other", 2),
                entry.as_bytes()
            )
            .err(),
            Some(Error::NotListed)
        );
    }

    #[test]
    fn first_use_requires_a_self_consistent_root_and_reports_its_key() {
        let root = root_json(1, &key(1), &key(2));
        let (trusted, signer) = TrustedRoot::first_use(
            root.as_bytes(),
            &sign(&key(1), ROOT_DOMAIN, root.as_bytes()),
        )
        .unwrap();
        assert_eq!(
            signer,
            SuitePublicKey::from_ed25519(key(1).verifying_key().as_bytes())
        );
        assert_eq!(trusted.version(), 1);
        // Signed by its repository key (or anyone else): refused.
        assert_eq!(
            TrustedRoot::first_use(
                root.as_bytes(),
                &sign(&key(2), ROOT_DOMAIN, root.as_bytes())
            )
            .err(),
            Some(Error::InvalidSignature)
        );
        let print = fingerprint(&signer);
        assert_eq!(print.len(), 39);
        assert_eq!(print.split(' ').count(), 8);
        assert_ne!(
            print,
            fingerprint(&SuitePublicKey::from_ed25519(
                key(2).verifying_key().as_bytes()
            ))
        );
    }

    /// `text` with an added member in its first object and one at its end.
    fn extended(text: &str) -> String {
        let (start, end) = (text.find('{').unwrap() + 1, text.rfind('}').unwrap());
        let (first, members, last) = (&text[..start], &text[start..end], &text[end..]);
        format!("{first}\"added\":{{\"x\":[1]}},{members},\"later\":true{last}")
    }

    #[test]
    fn signed_documents_can_have_members_that_the_device_does_not_know() {
        let trusted = trusted();
        let pinned = [trusted.root().root_keys[0].public_key_bytes().unwrap()];
        let floor = PolicyFloor::default();
        let root = extended(&root_json(2, &key(1), &key(2)));
        let bytes = root.as_bytes();
        let sig = sign(&key(1), ROOT_DOMAIN, bytes);
        assert_eq!(trusted.update(bytes, &sig).unwrap().version(), 2);
        assert!(TrustedRoot::bootstrap(bytes, &sig, &pinned, 0, floor).is_ok());
        assert!(TrustedRoot::resume(bytes, &sig, &pinned, 0, floor).is_ok());
        assert_eq!(
            TrustedRoot::first_use(bytes, &sig).err(),
            Some(Error::Metadata(manifest::Error::NoncanonicalDocument))
        );

        let entry = entry();
        let text = extended(&encode_registry_entry(&entry).unwrap());
        let bytes = text.as_bytes();
        let sig = sign(&key(2), ENTRY_DOMAIN, bytes);
        assert_eq!(trusted.verify_entry(bytes, &sig), Ok(entry));
        // The signature covers the added members.
        let altered = text.replacen("\"later\":true", "\"later\":null", 1);
        assert_eq!(
            trusted.verify_entry(altered.as_bytes(), &sig),
            Err(Error::InvalidSignature)
        );
        let read = |from: &str, to: &str| {
            assert!(text.contains(from), "{from}");
            let text = text.replacen(from, to, 1);
            let sig = sign(&key(2), ENTRY_DOMAIN, text.as_bytes());
            trusted.verify_entry(text.as_bytes(), &sig)
        };
        assert!(read(":null", ":\"https://example.com\"").is_ok());
        // A change that a device must not ignore has another version.
        assert_eq!(
            read("\"format_version\":5", "\"format_version\":6"),
            Err(Error::Metadata(manifest::Error::UnsupportedVersion))
        );
        // The last repeated member counts. A host refuses it before it signs.
        let repeated = read("\"0.1.0\"", "\"0.1.0\",\"version\":\"0.2.0\"");
        assert_eq!(repeated.unwrap().version, "0.2.0");
    }

    #[test]
    fn candidates_are_ordered_and_can_select_a_version() {
        let file = |path: &str| IndexFile {
            path: path.into(),
            sha256: "a".repeat(64),
            size: 1,
            withdrawn: None,
        };
        let index = Index {
            schema: Some(INDEX_SCHEMA_URL.into()),
            format_version: INDEX_FORMAT_VERSION,
            version: 1,
            expires: 2,
            files: vec![
                file("packages/dev/xila/clock/0.1.0.json"),
                file("packages/dev/xila/clock/0.2.0.json"),
                file("packages/dev/xila/clock/nightly.json"),
            ],
        };
        assert_eq!(
            candidates(&index, "dev.xila.clock", None).unwrap(),
            [
                "packages/dev/xila/clock/0.2.0.json",
                "packages/dev/xila/clock/0.1.0.json"
            ]
        );
        assert_eq!(
            candidates(&index, "dev.xila.clock", Some("nightly")).unwrap(),
            ["packages/dev/xila/clock/nightly.json"]
        );
        assert_eq!(
            candidates(&index, "dev.xila.clock", Some("9.9.9")).err(),
            Some(Error::NotListed)
        );
    }

    #[test]
    fn a_withdrawn_version_is_refused_and_an_old_index_cannot_hide_it() {
        let trusted = trusted();
        let entry = encode_registry_entry(&entry()).unwrap();
        let name = "dev.xila.clock";
        let path = entry_path(name, "0.1.0");
        let publish = |version: u64, withdrawn: &[Option<&str>]| {
            let files = withdrawn
                .iter()
                .enumerate()
                .map(|(index, reason)| IndexFile {
                    path: entry_path(name, &format!("0.{}.0", index + 1)),
                    sha256: sha256_hex(entry.as_bytes()),
                    size: entry.len() as u64,
                    withdrawn: reason.map(Into::into),
                })
                .collect();
            let index = encode_index(&Index {
                schema: Some(INDEX_SCHEMA_URL.into()),
                format_version: INDEX_FORMAT_VERSION,
                version,
                expires: version + 100,
                files,
            })
            .unwrap();
            let sig = sign(&key(2), INDEX_DOMAIN, index.as_bytes());
            (index, sig)
        };
        let accept = |(bytes, sig): &(String, Vec<u8>), floor, now| {
            trusted.verify_index(bytes.as_bytes(), sig, floor, now)
        };
        let reason = "unsafe parser";
        let before = publish(100, &[None, None]);
        let after = publish(110, &[Some(reason), None]);

        let index = accept(&after, 100, Some(120)).unwrap();
        assert_eq!(withdrawal(&index, name, "0.1.0"), Some(reason));
        assert_eq!(withdrawal(&index, name, "0.2.0"), None);
        assert_eq!(withdrawal(&index, name, "9.9.9"), None);
        let find = |version| candidates(&index, name, version);
        assert_eq!(find(Some("0.1.0")), Err(Error::Withdrawn));
        assert_eq!(find(None), Ok(vec![entry_path(name, "0.2.0")]));
        assert_eq!(manifest::index_packages(&index), [name]);
        // The bytes are the published ones, but nobody can install them.
        let listed = check_listed(&index, &path, entry.as_bytes());
        assert_eq!(listed, Err(Error::Withdrawn));
        assert_eq!(check_file(&index.files[0], entry.as_bytes()), Ok(()));
        assert_eq!(check_file(&index.files[0], b"{}"), Err(Error::NotListed));

        // Every version withdrawn: not the same as a package that is missing.
        let all = accept(&publish(120, &[Some(reason), Some(reason)]), 110, None).unwrap();
        assert_eq!(candidates(&all, name, None), Err(Error::Withdrawn));
        assert!(manifest::index_packages(&all).is_empty());
        assert_eq!(candidates(&all, "dev.xila.notes", None), Ok(vec![]));

        // A replayed index is refused by the version floor, and by its expiry
        // on a device that never accepted the later index.
        assert_eq!(accept(&before, 110, None).err(), Some(Error::Rollback));
        assert_eq!(accept(&before, 0, Some(200)).err(), Some(Error::Expired));
        // Until then, such a device accepts it: the limit in record 0035.
        assert!(accept(&before, 0, Some(199)).is_ok());

        // An index without the state, or with another one, is not authentic.
        let (bytes, sig) = &after;
        for altered in [
            bytes.replace(",\"withdrawn\":\"unsafe parser\"", ""),
            bytes.replace(reason, "unsafe Parser"),
        ] {
            assert_ne!(altered, *bytes);
            assert_eq!(
                accept(&(altered, sig.clone()), 0, None).err(),
                Some(Error::InvalidSignature)
            );
        }
        // Signed, but malformed.
        for (replacement, error) in [
            ("null", manifest::Error::NoncanonicalDocument),
            ("\"\"", manifest::Error::InvalidIndex),
            ("true", manifest::Error::NoncanonicalDocument),
        ] {
            let altered = bytes.replace("\"unsafe parser\"", replacement);
            let sig = sign(&key(2), INDEX_DOMAIN, altered.as_bytes());
            assert_eq!(
                accept(&(altered, sig), 0, None).err(),
                Some(Error::Metadata(error))
            );
        }
    }

    #[test]
    fn entry_compatibility_checks_target_and_running_xila_version() {
        let mut entry = entry();
        assert!(compatible(&entry, "wasm32-wasip1", XilaVersion::new(0, 1)));
        assert!(!compatible(&entry, "wasm32-wasip1", XilaVersion::new(0, 2)));
        assert!(!compatible(
            &entry,
            "thumbv7em-none-eabi",
            XilaVersion::new(0, 1)
        ));
        entry.xila_version = XilaVersion::new(1, 3);
        assert!(compatible(&entry, "wasm32-wasip1", XilaVersion::new(1, 9)));
        entry.target = "riscv32imc-unknown-none-elf".into();
        assert!(compatible(
            &entry,
            "riscv32imac-unknown-none-elf",
            XilaVersion::new(1, 3)
        ));
        assert!(!compatible(
            &entry,
            "riscv32imac-unknown-none-elf",
            XilaVersion::new(2, 0)
        ));
        assert!(!compatible(&entry, "wasm32-wasip1", XilaVersion::new(1, 3)));
    }
    const PACKAGE_NAME: &str = "dev.xila.clock";

    fn pin(generation: u32, seed: u8) -> PackageKey {
        PackageKey::new(
            generation,
            &xila_package_manifest::SuitePublicKey::from_ed25519(
                &key(seed).verifying_key().to_bytes(),
            ),
        )
        .unwrap()
    }

    fn rotation(name: &str, generation: u32, previous: u8, next: u8) -> (String, Vec<u8>) {
        let record = manifest::Rotation {
            schema: None,
            format_version: manifest::ROTATION_FORMAT_VERSION,
            name: name.into(),
            generation,
            previous_key: pin(generation - 1, previous).public_key,
            new_key: pin(generation, next).public_key,
        };
        let bytes = manifest::encode_rotation(&record).unwrap();
        let signature = sign(&key(previous), ROTATION_DOMAIN, bytes.as_bytes());
        (bytes, signature)
    }

    fn signed(record: &(String, Vec<u8>)) -> SignedRotation<'_> {
        SignedRotation {
            bytes: record.0.as_bytes(),
            signature: &record.1,
        }
    }

    #[test]
    fn rotations_require_authentication_before_json_parsing() {
        let current = pin(1, 3);
        let rotation = rotation(PACKAGE_NAME, 2, 3, 4);
        for bytes in [rotation.0.as_bytes(), b"{"] {
            assert_eq!(
                verify_rotation(
                    PACKAGE_NAME,
                    &current,
                    SignedRotation {
                        bytes,
                        signature: &[],
                    }
                ),
                Err(Error::InvalidSignature)
            );
        }
        let invalid = ("{".into(), sign(&key(3), ROTATION_DOMAIN, b"{"));
        assert_eq!(
            verify_rotation(PACKAGE_NAME, &current, signed(&invalid)),
            Err(Error::Metadata(manifest::Error::InvalidJson))
        );
        let oversized = [b' '; manifest::MAX_ROTATION_BYTES + 1];
        assert_eq!(
            verify_rotation(
                PACKAGE_NAME,
                &current,
                SignedRotation {
                    bytes: &oversized,
                    signature: &[],
                }
            ),
            Err(Error::Metadata(manifest::Error::TooLarge))
        );
    }

    #[test]
    fn a_rotation_of_an_unknown_suite_is_refused_with_its_own_error() {
        let current = pin(1, 3);
        let offered = pin(2, 4);
        let (valid, valid_signature) = rotation(PACKAGE_NAME, 2, 3, 4);
        for old in [&current.public_key, &offered.public_key] {
            for (new, expected) in [
                ("future-suite:AAAA", Error::UnsupportedSuite),
                (
                    "ed25519:AAAA",
                    Error::Metadata(manifest::Error::InvalidRotation),
                ),
            ] {
                let bytes = valid.replacen(old.as_str(), new, 1);
                assert_ne!(bytes, valid);
                let signature = sign(&key(3), ROTATION_DOMAIN, bytes.as_bytes());
                let record = (bytes, signature);
                assert_eq!(
                    verify_rotation(PACKAGE_NAME, &current, signed(&record)),
                    Err(expected.clone())
                );
                assert_eq!(
                    verify_key_continuity(PACKAGE_NAME, &current, &offered, &[signed(&record)]),
                    Err(expected)
                );
                let other = sign(&key(9), ROTATION_DOMAIN, record.0.as_bytes());
                assert_eq!(
                    verify_rotation(PACKAGE_NAME, &current, signed(&(record.0, other))),
                    Err(Error::InvalidSignature)
                );
            }
        }
        let mut later = (valid, valid_signature);
        later.1[0] = 9;
        assert_eq!(
            verify_rotation(PACKAGE_NAME, &current, signed(&later)),
            Err(Error::UnsupportedSuite)
        );
        // The installed key and the offered key of a continuity check.
        let changed = |public_key: &str| PackageKey {
            generation: 1,
            public_key: public_key.into(),
        };
        for (new, expected) in [
            ("future-suite:AAAA", Error::UnsupportedSuite),
            (
                "ed25519:AAAA",
                Error::Metadata(manifest::Error::InvalidPackageKey),
            ),
        ] {
            for (installed, offered) in [
                (&changed(new), &current),
                (&current, &changed(new)),
                (&changed(new), &changed(new)),
            ] {
                assert_eq!(
                    verify_key_continuity(PACKAGE_NAME, installed, offered, &[]),
                    Err(expected.clone())
                );
            }
        }
    }

    #[test]
    fn rotation_chain_rejects_old_repeated_and_reordered_records() {
        let first = rotation(PACKAGE_NAME, 2, 3, 4);
        let second = rotation(PACKAGE_NAME, 3, 4, 5);
        let first = signed(&first);
        let second = signed(&second);
        let generation_one = pin(1, 3);
        let generation_three = pin(3, 5);
        assert!(
            verify_key_continuity(
                PACKAGE_NAME,
                &generation_one,
                &generation_three,
                &[first, second]
            )
            .is_ok()
        );

        for current in [pin(2, 4), generation_three.clone()] {
            assert_eq!(
                verify_rotation(PACKAGE_NAME, &current, first),
                Err(Error::InvalidSignature)
            );
        }
        for records in [[first, first], [second, first]] {
            assert_eq!(
                verify_key_continuity(PACKAGE_NAME, &generation_one, &generation_three, &records),
                Err(Error::InvalidSignature)
            );
        }

        // A signature made by the current key cannot change the generation in the record.
        let signature = sign(&key(4), ROTATION_DOMAIN, first.bytes);
        assert_eq!(
            verify_rotation(
                PACKAGE_NAME,
                &pin(2, 4),
                SignedRotation {
                    bytes: first.bytes,
                    signature: &signature,
                }
            ),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn a_chain_has_at_most_32_records_and_a_key_has_no_last_generation() {
        // Generation 100 has the key of seed 10, and each next one the next seed.
        let chain: Vec<_> = (0..33_u8)
            .map(|index| rotation(PACKAGE_NAME, 101 + u32::from(index), 10 + index, 11 + index))
            .collect();
        let records: Vec<_> = chain.iter().map(signed).collect();
        let check = |count: usize| {
            let offered = pin(100 + count as u32, 10 + count as u8);
            verify_key_continuity(PACKAGE_NAME, &pin(100, 10), &offered, &records[..count])
        };
        assert_eq!(check(32), Ok(()));
        assert_eq!(check(33), Err(Error::Unauthorized));

        let generations = |installed, offered| {
            rotation_generations(installed, offered).map(|records| records.collect::<Vec<_>>())
        };
        assert_eq!(generations(100, 102), Ok(vec![101, 102]));
        assert_eq!(generations(u32::MAX - 1, u32::MAX), Ok(vec![u32::MAX]));
        assert_eq!(generations(u32::MAX, u32::MAX), Ok(vec![]));
        assert_eq!(generations(5, 3), Ok(vec![]));
        assert_eq!(generations(1, 33).unwrap().len(), 32);
        for (installed, offered) in [(1, 34), (0, u32::MAX)] {
            assert_eq!(generations(installed, offered), Err(Error::Unauthorized));
        }

        // The generation after the last number is not the first one again.
        let record = rotation(PACKAGE_NAME, 2, 3, 4);
        assert_eq!(
            verify_rotation(PACKAGE_NAME, &pin(u32::MAX, 3), signed(&record)),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn rotations_reject_key_loops_and_other_identifiers() {
        let current = pin(1, 3);
        let first = rotation(PACKAGE_NAME, 2, 3, 4);
        let second = rotation(PACKAGE_NAME, 3, 4, 3);
        assert_eq!(
            verify_key_continuity(
                PACKAGE_NAME,
                &current,
                &pin(3, 3),
                &[signed(&first), signed(&second)]
            ),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            verify_rotation("dev.xila.weather", &current, signed(&first)),
            Err(Error::Unauthorized)
        );

        let self_rotation = first.0.replace(&pin(2, 4).public_key, &current.public_key);
        let signature = sign(&key(3), ROTATION_DOMAIN, self_rotation.as_bytes());
        assert_eq!(
            verify_rotation(PACKAGE_NAME, &current, signed(&(self_rotation, signature))),
            Err(Error::Metadata(manifest::Error::InvalidRotation))
        );
    }
}
