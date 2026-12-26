//! Generate and load suite-tagged signing keys.

use ed25519_dalek::SigningKey as Ed25519SigningKey;
use slh_dsa::signature::{Keypair, MultipartSigner};
use slh_dsa::{Sha2_128s, SigningKey as SlhDsaSigningKey};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
};
use xila_package_verification::{PublicKey, Suite, SuitePublicKey};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const SEED_HEADER: &[u8] = b"XILA-SEED-V1\0";
/// Header of the seed of a TLS trust anchor publisher. No other role accepts
/// it, and the anchors command accepts no other header, so one key cannot
/// serve both the anchor role and the package, registry or firmware role.
#[cfg(feature = "trust-anchors")]
pub(crate) const ANCHOR_SEED_HEADER: &[u8] = b"XILA-TLS-ANCHOR-SEED-V1\0";
/// Limit of a seed file and of an external signer file.
const MAX_KEY_FILE_BYTES: u64 = 4096;

fn seed_length(suite: Suite) -> Result<usize> {
    match suite {
        Suite::Ed25519 => Ok(32),
        Suite::SlhDsaSha2_128s => Ok(48),
        Suite::Ed25519SlhDsaSha2_128s => Ok(80),
        _ => Err(invalid("unsupported signing key suite").into()),
    }
}

/// A program that signs, so that the private key can stay in a key server.
/// It receives the exact message on its standard input and the suite name in
/// `XILA_SIGNATURE_SUITE`. It writes the signature without the suite byte.
#[derive(miniserde::Deserialize)]
struct ExternalSigner {
    /// The seed header with `SIGNER` in place of `SEED`: it keeps the roles
    /// of the keys separate, as the headers of the seed files do.
    format: String,
    public_key: String,
    /// The program and its arguments. No shell reads them.
    command: Vec<String>,
}

impl ExternalSigner {
    fn parse(bytes: &[u8], header: &[u8]) -> Result<SigningKey> {
        let signer: Self = std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| miniserde::json::from_str(text).ok())
            .ok_or_else(|| invalid("invalid external signer file"))?;
        let expected =
            String::from_utf8_lossy(&header[..header.len() - 1]).replace("SEED", "SIGNER");
        if signer.format != expected {
            return Err(invalid(&format!(
                "unsupported external signer format {:?}, expected {expected}",
                signer.format
            ))
            .into());
        }
        let public_key = xila_package_manifest::decode_public_key(&signer.public_key)
            .filter(|key| key.validate().is_ok())
            .ok_or_else(|| invalid("invalid public key of the external signer"))?;
        if signer.command.is_empty() {
            return Err(invalid("the command of the external signer is empty").into());
        }
        Ok(SigningKey {
            suite: public_key.suite(),
            ed25519: None,
            slh_dsa: None,
            external: Some((public_key, signer.command)),
        })
    }
}

/// Run `command` with the message `parts` on its standard input, and return its
/// output: `length` bytes. The caller must verify them.
fn run_signer(suite: Suite, command: &[String], parts: &[&[u8]], length: usize) -> Result<Vec<u8>> {
    let program = &command[0];
    let failure = |detail: &str| invalid(&format!("external signer {program}: {detail}"));
    let mut child = Command::new(program)
        .args(&command[1..])
        .env("XILA_SIGNATURE_SUITE", suite.name())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| failure(&error.to_string()))?;
    let mut input = child.stdin.take().expect("piped standard input");
    let output = child.stdout.take().expect("piped standard output");
    let mut signature = Vec::with_capacity(length + 1);
    // A program can write before it reads the complete message, so one thread
    // writes while this one reads.
    let read = std::thread::scope(|scope| {
        // A program that does not read the complete message ends the write.
        // Its signature then does not verify.
        scope.spawn(move || parts.iter().try_for_each(|part| input.write_all(part)));
        // The pipe closes after one byte too many, so the output has a limit.
        output.take(length as u64 + 1).read_to_end(&mut signature)
    });
    let status = child.wait()?;
    read?;
    if signature.len() > length {
        return Err(failure(&format!("the signature has more than {length} bytes")).into());
    }
    if !status.success() {
        return Err(failure(&status.to_string()).into());
    }
    if signature.len() < length {
        return Err(failure(&format!(
            "expected a signature of {length} bytes, received {}",
            signature.len()
        ))
        .into());
    }
    Ok(signature)
}

fn refused(error: xila_package_verification::Error) -> io::Error {
    invalid(&format!(
        "the answer of the external signer does not verify with its public key: {error}"
    ))
}

pub struct SigningKey {
    suite: Suite,
    ed25519: Option<Ed25519SigningKey>,
    slh_dsa: Option<SlhDsaSigningKey<Sha2_128s>>,
    /// Replaces the private components.
    external: Option<(SuitePublicKey, Vec<String>)>,
}

impl SigningKey {
    pub(crate) fn from_seed(suite: Suite, seed: &[u8]) -> Result<Self> {
        if seed.len() != seed_length(suite)? {
            return Err(invalid("invalid signing key seed length").into());
        }
        let ed25519 = matches!(suite, Suite::Ed25519 | Suite::Ed25519SlhDsaSha2_128s)
            .then(|| Ed25519SigningKey::from_bytes(seed[..32].try_into().expect("checked seed")));
        let slh_dsa = matches!(
            suite,
            Suite::SlhDsaSha2_128s | Suite::Ed25519SlhDsaSha2_128s
        )
        .then(|| {
            let seeds = &seed[seed.len() - 48..];
            SlhDsaSigningKey::slh_keygen_internal(&seeds[..16], &seeds[16..32], &seeds[32..])
        });
        Ok(Self {
            suite,
            ed25519,
            slh_dsa,
            external: None,
        })
    }

    pub fn public_key(&self) -> SuitePublicKey {
        if let Some((key, _)) = &self.external {
            return *key;
        }
        let mut payload = [0; 64];
        if let Some(key) = &self.ed25519 {
            payload[..32].copy_from_slice(key.verifying_key().as_bytes());
        }
        let length = self
            .suite
            .public_key_bytes()
            .expect("supported signing suite")
            - 1;
        if let Some(key) = &self.slh_dsa {
            payload[length - 32..length].copy_from_slice(key.verifying_key().to_bytes().as_slice());
        }
        SuitePublicKey::from_payload(self.suite, &payload[..length]).expect("assembled public key")
    }

    pub fn sign_document(&self, domain: &[u8], bytes: &[u8]) -> Result<Vec<u8>> {
        let key = self.public_key();
        let message = key.document(domain, bytes)?;
        let parts = message.parts();
        let mut signature = Vec::with_capacity(self.suite.signature_bytes()?);
        signature.push(self.suite as u8);
        if let Some((key, command)) = &self.external {
            let length = self.suite.signature_bytes()? - 1;
            signature.extend(run_signer(self.suite, command, &parts, length)?);
            key.verify_document(domain, bytes, &signature)
                .map_err(refused)?;
            return Ok(signature);
        }
        if let Some(key) = &self.ed25519 {
            signature.extend_from_slice(&key.try_multipart_sign(&parts)?.to_bytes());
        }
        if let Some(key) = &self.slh_dsa {
            signature.extend_from_slice(key.try_multipart_sign(&parts)?.to_bytes().as_slice());
        }
        Ok(signature)
    }

    /// Sign a firmware manifest body with an Ed25519 firmware signing key.
    #[cfg(feature = "firmware-update")]
    pub fn sign_firmware(
        &self,
        body: &[u8; xila_firmware_manifest::BODY_LENGTH],
    ) -> Result<[u8; xila_firmware_manifest::SIGNATURE_LENGTH]> {
        if self.suite != xila_firmware_manifest::SIGNATURE_SUITE {
            return Err(invalid("the firmware manifest requires an Ed25519 signing key").into());
        }
        let key = self.public_key();
        let public_key = key.as_bytes()[1..].try_into().expect("an Ed25519 key");
        let message = xila_firmware_manifest::signed_message(public_key, body);
        self.sign_ed25519(&[message.as_slice()])
    }

    /// Sign the concatenation of `parts` with plain Ed25519, without suite
    /// framing. Formats that fix their own algorithm and domain use it.
    #[cfg(any(feature = "firmware-update", feature = "trust-anchors"))]
    pub(crate) fn sign_ed25519(&self, parts: &[&[u8]]) -> Result<[u8; 64]> {
        if self.suite != Suite::Ed25519 {
            return Err(invalid("expected an Ed25519 signing key").into());
        }
        if let Some((key, command)) = &self.external {
            let signature = run_signer(self.suite, command, parts, 64)?;
            let signature = signature.try_into().expect("checked signature length");
            PublicKey::from_slice(&key.as_bytes()[1..])?
                .verify_parts(parts, &signature)
                .map_err(refused)?;
            return Ok(signature);
        }
        let key = self.ed25519.as_ref().expect("an Ed25519 seed");
        Ok(key.try_multipart_sign(parts)?.to_bytes())
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Create a new file, never replacing an existing one. Private seeds are
/// created owner-only on Unix before any byte is written.
fn create_new(path: &Path, private: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    options.open(path).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => io::Error::new(
            error.kind(),
            format!("{} already exists; refusing to overwrite", path.display()),
        ),
        _ => error,
    })
}

pub(super) fn write_new(path: &Path, bytes: &[u8], private: bool) -> io::Result<()> {
    let mut file = create_new(path, private)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    if result.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    result
}

/// Read the signing key of the package, registry, root and firmware roles: a
/// seed file or an external signer file.
pub fn read_signing_key(path: &Path) -> Result<SigningKey> {
    read_signing_key_with_header(path, SEED_HEADER)
}

/// Read a tagged seed file that starts with `header`, or the external signer
/// file of the same role. Symlinks, special files and trailing bytes are
/// refused.
pub(crate) fn read_signing_key_with_header(path: &Path, header: &[u8]) -> Result<SigningKey> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("signing key must be a regular file").into());
    }
    let mut buffer = Zeroizing::new(Vec::new());
    File::open(path)?
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buffer)?;
    if buffer.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(invalid("signing key file is too large").into());
    }
    if buffer.starts_with(b"{") {
        return ExternalSigner::parse(&buffer, header);
    }
    let (suite, seed) = buffer
        .strip_prefix(header)
        .and_then(<[u8]>::split_first)
        .ok_or_else(|| {
            invalid(&format!(
                "unsupported signing key format, expected {}",
                String::from_utf8_lossy(&header[..header.len() - 1])
            ))
        })?;
    SigningKey::from_seed(Suite::from_byte(*suite)?, seed)
}

fn read_bounded(path: &Path, maximum: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn read_public_key(path: &Path) -> Result<SuitePublicKey> {
    let bytes = read_bounded(path, xila_package_verification::MAX_PUBLIC_KEY_BYTES)?;
    if bytes.len() == 32 {
        return Err(invalid("unsupported public key format, expected a suite-tagged key").into());
    }
    let key = SuitePublicKey::from_bytes(&bytes)?;
    key.validate()?;
    Ok(key)
}

pub fn read_signature(path: &Path) -> Result<Vec<u8>> {
    let bytes = read_bounded(path, xila_package_verification::MAX_SIGNATURE_BYTES)?;
    if bytes.len() == 64 {
        return Err(
            invalid("unsupported signature format, expected a suite-tagged signature").into(),
        );
    }
    Suite::from_signature(&bytes)?;
    Ok(bytes)
}

fn distinct(seed: &Path, public_key: &Path) -> Result<()> {
    if seed == public_key {
        return Err(invalid("seed and public key paths must differ").into());
    }
    Ok(())
}

/// Print a public key file as the text that JSON documents and devices use.
pub fn print(path: &Path) -> Result<()> {
    println!(
        "{}",
        xila_package_manifest::encode_public_key(&read_public_key(path)?)
    );
    Ok(())
}

/// Generate a fresh key pair from the operating system's CSPRNG.
pub fn generate(seed_path: &Path, public_key_path: &Path, suite: Suite) -> Result<()> {
    generate_encoded(seed_path, public_key_path, suite, SEED_HEADER, |key| {
        key.as_bytes().to_vec()
    })
}

/// Generate a key pair, write the seed after `header` and write the public key
/// as `encode` formats it.
pub(crate) fn generate_encoded(
    seed_path: &Path,
    public_key_path: &Path,
    suite: Suite,
    header: &[u8],
    encode: impl FnOnce(&SuitePublicKey) -> Vec<u8>,
) -> Result<()> {
    distinct(seed_path, public_key_path)?;
    if fs::symlink_metadata(public_key_path).is_ok() {
        return Err(invalid("public key output already exists").into());
    }
    let length = header.len() + 1 + seed_length(suite)?;
    let mut encoded = Zeroizing::new(vec![0; length]);
    encoded[..header.len()].copy_from_slice(header);
    encoded[header.len()] = suite as u8;
    let seed = &mut encoded[header.len() + 1..];
    getrandom::fill(seed).map_err(|_| invalid("operating system randomness unavailable"))?;
    let key = SigningKey::from_seed(suite, seed)?;
    write_new(seed_path, &encoded, true)?;
    if let Err(error) = write_new(public_key_path, &encode(&key.public_key()), false) {
        let _ = fs::remove_file(seed_path);
        return Err(error.into());
    }
    Ok(())
}

/// Write the tagged public key of a seed file or an external signer file.
pub fn public(seed_path: &Path, public_key_path: &Path) -> Result<()> {
    distinct(seed_path, public_key_path)?;
    let key = read_signing_key(seed_path)?;
    write_new(public_key_path, key.public_key().as_bytes(), false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_pair_signs_and_verifies() {
        let temp = tempfile::tempdir().unwrap();
        let (seed, public_key) = (temp.path().join("dev.seed"), temp.path().join("dev.pub"));
        generate(&seed, &public_key, Suite::Ed25519SlhDsaSha2_128s).unwrap();

        let signer = read_signing_key(&seed).unwrap();
        let verifier = read_public_key(&public_key).unwrap();
        let signature = signer.sign_document(b"domain", b"payload").unwrap();
        assert!(
            verifier
                .verify_document(b"domain", b"payload", &signature)
                .is_ok()
        );
        assert!(
            verifier
                .verify_document(b"domain", b"tampered", &signature)
                .is_err()
        );
    }

    #[test]
    fn hybrid_requires_both_signatures_for_the_full_key_and_document() {
        use xila_package_verification::Error;

        let suite = Suite::Ed25519SlhDsaSha2_128s;
        let signer = SigningKey::from_seed(suite, &[42; 80]).unwrap();
        let other = SigningKey::from_seed(suite, &[43; 80])
            .unwrap()
            .public_key();
        let key = signer.public_key();
        let mut signature = signer.sign_document(b"domain", b"document").unwrap();
        let verify = |signature: &[u8]| key.verify_document(b"domain", b"document", signature);
        assert!(verify(&signature).is_ok());
        assert_eq!(verify(&signature[..65]), Err(Error::InvalidEncodingLength));
        assert_eq!(
            verify(&signature[..signature.len() - 64]),
            Err(Error::InvalidEncodingLength)
        );
        signature.push(0);
        assert_eq!(verify(&signature), Err(Error::InvalidEncodingLength));
        signature.pop();

        let edwards = SuitePublicKey::from_ed25519(key.as_bytes()[1..33].try_into().unwrap());
        assert_eq!(
            edwards.verify_document(b"domain", b"document", &signature),
            Err(Error::SuiteMismatch)
        );
        let mut substituted = key.as_bytes().to_vec();
        substituted[33..].copy_from_slice(&other.as_bytes()[33..]);
        let substituted = SuitePublicKey::from_bytes(&substituted).unwrap();
        assert_eq!(
            substituted.verify_document(b"domain", b"document", &signature),
            Err(Error::InvalidSignature)
        );

        for offset in [1, 65] {
            signature[offset] ^= 1;
            assert_eq!(verify(&signature), Err(Error::InvalidSignature));
            signature[offset] ^= 1;
        }
    }

    #[test]
    fn hybrid_role_policies_reject_downgrades_and_component_reuse() {
        use xila_package_manager::trust::{self, Error, PolicyFloor, SignedRotation, TrustedRoot};
        use xila_package_manifest::{
            NamedKey, PackageKey, ROOT_DOMAIN, ROTATION_DOMAIN, ROTATION_FORMAT_VERSION, Root,
            Rotation, SuitePolicy, TRUST_FORMAT_VERSION, encode_public_key, encode_root,
            encode_rotation,
        };

        let hybrid = Suite::Ed25519SlhDsaSha2_128s;
        let root_signer = SigningKey::from_seed(hybrid, &[1; 80]).unwrap();
        let package_signer = SigningKey::from_seed(hybrid, &[2; 80]).unwrap();
        let repository_key = SigningKey::from_seed(hybrid, &[3; 80])
            .unwrap()
            .public_key();
        let classical_key = SigningKey::from_seed(Suite::Ed25519, &[4; 32])
            .unwrap()
            .public_key();
        let named = |id: &str, key: &SuitePublicKey| NamedKey {
            id: id.into(),
            public_key: encode_public_key(key),
        };
        let mut root = Root {
            schema: None,
            format_version: TRUST_FORMAT_VERSION,
            firmware_keys: vec![],
            version: 1,
            root_keys: vec![named("root", &root_signer.public_key())],
            root_policy: SuitePolicy::HybridRequired,
            repository_keys: vec![named("repository", &repository_key)],
            repository_policy: SuitePolicy::HybridRequired,
            package_policy: SuitePolicy::HybridRequired,
        };
        let raw = encode_root(&root).unwrap();
        let signature = root_signer
            .sign_document(ROOT_DOMAIN, raw.as_bytes())
            .unwrap();
        let trusted = TrustedRoot::bootstrap(
            raw.as_bytes(),
            &signature,
            &[root_signer.public_key()],
            0,
            PolicyFloor::default(),
        )
        .unwrap();
        assert_eq!(trusted.repository_signature_limit(), 7921);
        assert!(
            trusted
                .check_package_role(&package_signer.public_key())
                .is_ok()
        );

        let mut reused = repository_key.as_bytes().to_vec();
        reused[1..33].copy_from_slice(&root_signer.public_key().as_bytes()[1..33]);
        let reused = SuitePublicKey::from_bytes(&reused).unwrap();
        assert_eq!(
            trusted.check_package_role(&reused),
            Err(Error::Unauthorized)
        );
        root.repository_keys[0] = named("repository", &reused);
        assert!(encode_root(&root).is_err());

        let current = PackageKey::new(1, &package_signer.public_key()).unwrap();
        let next = PackageKey::new(2, &classical_key).unwrap();
        let rotation = Rotation {
            schema: None,
            format_version: ROTATION_FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            generation: 2,
            previous_key: current.public_key.clone(),
            new_key: next.public_key.clone(),
        };
        let raw = encode_rotation(&rotation).unwrap();
        let signature = package_signer
            .sign_document(ROTATION_DOMAIN, raw.as_bytes())
            .unwrap();
        let signed = SignedRotation {
            bytes: raw.as_bytes(),
            signature: &signature,
        };
        assert_eq!(
            trust::verify_rotation(&rotation.name, &current, signed),
            Err(Error::Unauthorized)
        );
        assert_eq!(
            trusted.verify_key_continuity(&rotation.name, &current, &next, &[signed]),
            Err(Error::Unauthorized)
        );
    }

    #[test]
    fn bootstrap_preserves_each_role_policy_across_restart() {
        use xila_package_manager::trust::{Error, PolicyFloor, TrustedRoot};
        use xila_package_manifest::{
            NamedKey, ROOT_DOMAIN, Root, SuitePolicy, TRUST_FORMAT_VERSION, encode_public_key,
            encode_root,
        };

        let hybrid = Suite::Ed25519SlhDsaSha2_128s;
        let root_signer = SigningKey::from_seed(hybrid, &[1; 80]).unwrap();
        let repository = SigningKey::from_seed(hybrid, &[2; 80])
            .unwrap()
            .public_key();
        let classical_signer = SigningKey::from_seed(Suite::Ed25519, &[3; 32]).unwrap();
        let classical = classical_signer.public_key();
        let hybrid_pin = root_signer.public_key();
        let named = |id: &str, public_key: &SuitePublicKey| NamedKey {
            id: id.into(),
            public_key: encode_public_key(public_key),
        };
        let root = Root {
            schema: None,
            format_version: TRUST_FORMAT_VERSION,
            firmware_keys: vec![],
            version: 1,
            root_keys: vec![named("root", &hybrid_pin)],
            root_policy: SuitePolicy::HybridRequired,
            repository_keys: vec![named("repository", &repository)],
            repository_policy: SuitePolicy::HybridRequired,
            package_policy: SuitePolicy::HybridRequired,
        };
        let raw = encode_root(&root).unwrap();
        let signature = root_signer
            .sign_document(ROOT_DOMAIN, raw.as_bytes())
            .unwrap();
        let classical_signature = classical_signer
            .sign_document(ROOT_DOMAIN, raw.as_bytes())
            .unwrap();
        let pins = [classical, hybrid_pin];
        let trusted =
            TrustedRoot::bootstrap(raw.as_bytes(), &signature, &pins, 0, PolicyFloor::default())
                .unwrap();
        let version = trusted.version();
        let floor = trusted.policy_floor();
        assert!(TrustedRoot::bootstrap(raw.as_bytes(), &signature, &pins, version, floor).is_ok());

        for pins in [&[hybrid_pin][..], &pins] {
            assert!(matches!(
                TrustedRoot::bootstrap(
                    raw.as_bytes(),
                    &classical_signature,
                    pins,
                    0,
                    PolicyFloor::default()
                ),
                Err(Error::InvalidSignature)
            ));
        }
        assert!(matches!(
            TrustedRoot::bootstrap(
                raw.as_bytes(),
                &classical_signature,
                &[classical],
                version,
                floor
            ),
            Err(Error::InvalidSignature)
        ));

        let mut weaker_root = root.clone();
        weaker_root.root_keys[0] = named("root", &classical);
        weaker_root.root_policy = SuitePolicy::Ed25519;
        let mut weaker_repository = root.clone();
        let classical_repository = SigningKey::from_seed(Suite::Ed25519, &[4; 32])
            .unwrap()
            .public_key();
        weaker_repository.repository_keys[0] = named("repository", &classical_repository);
        weaker_repository.repository_policy = SuitePolicy::Ed25519;
        let mut weaker_package = root;
        weaker_package.package_policy = SuitePolicy::Ed25519;
        for mut weaker in [weaker_root, weaker_repository, weaker_package] {
            weaker.version = version + 1;
            let raw = encode_root(&weaker).unwrap();
            let signature = root_signer
                .sign_document(ROOT_DOMAIN, raw.as_bytes())
                .unwrap();
            let fresh = TrustedRoot::bootstrap(
                raw.as_bytes(),
                &signature,
                &pins,
                0,
                PolicyFloor::default(),
            );
            if weaker.root_policy == SuitePolicy::Ed25519 {
                assert!(matches!(fresh, Err(Error::Unauthorized)));
            } else {
                assert!(fresh.is_ok());
            }
            assert!(matches!(
                TrustedRoot::bootstrap(raw.as_bytes(), &signature, &pins, version, floor),
                Err(Error::Unauthorized)
            ));
            assert!(matches!(
                trusted.update(raw.as_bytes(), &signature),
                Err(Error::Unauthorized)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn seed_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let seed = temp.path().join("dev.seed");
        generate(&seed, &temp.path().join("dev.pub"), Suite::Ed25519).unwrap();
        assert_eq!(
            fs::metadata(&seed).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn generation_is_random() {
        let temp = tempfile::tempdir().unwrap();
        for name in ["a", "b"] {
            generate(
                &temp.path().join(name),
                &temp.path().join(format!("{name}.pub")),
                Suite::Ed25519,
            )
            .unwrap();
        }
        assert_ne!(
            fs::read(temp.path().join("a")).unwrap(),
            fs::read(temp.path().join("b")).unwrap()
        );
    }

    #[test]
    fn public_matches_generated_key() {
        let temp = tempfile::tempdir().unwrap();
        let (seed, generated) = (temp.path().join("dev.seed"), temp.path().join("dev.pub"));
        generate(&seed, &generated, Suite::Ed25519).unwrap();
        let derived = temp.path().join("derived.pub");
        public(&seed, &derived).unwrap();
        assert_eq!(fs::read(generated).unwrap(), fs::read(derived).unwrap());
    }

    #[test]
    fn never_overwrites_existing_files() {
        let temp = tempfile::tempdir().unwrap();
        let (seed, public_key) = (temp.path().join("dev.seed"), temp.path().join("dev.pub"));
        fs::write(&seed, b"keep").unwrap();
        assert!(generate(&seed, &public_key, Suite::Ed25519).is_err());
        assert_eq!(fs::read(&seed).unwrap(), b"keep");
        assert!(!public_key.exists());

        fs::remove_file(&seed).unwrap();
        fs::write(&public_key, b"keep").unwrap();
        assert!(generate(&seed, &public_key, Suite::Ed25519).is_err());
        assert!(
            !seed.exists(),
            "seed must not be left without its public key"
        );
        assert_eq!(fs::read(&public_key).unwrap(), b"keep");
    }

    /// An external signer file of `format` that runs `script` with `sh`. The
    /// first argument of the script is the test directory.
    #[cfg(unix)]
    fn external(
        directory: &Path,
        format: &str,
        key: &SuitePublicKey,
        script: &str,
    ) -> Result<SigningKey> {
        let path = directory.join("signer.json");
        fs::write(
            &path,
            format!(
                r#"{{"format":"{format}","public_key":"{}","command":["sh","-c","{script}","sh","{}"]}}"#,
                xila_package_manifest::encode_public_key(key),
                directory.display()
            ),
        )?;
        read_signing_key(&path)
    }

    #[cfg(unix)]
    #[test]
    fn external_signer_gives_the_signature_of_the_seed() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path();
        let (domain, bytes) = (b"XILA-TEST-V1\0", b"document");
        for suite in [Suite::Ed25519, Suite::Ed25519SlhDsaSha2_128s] {
            let seed =
                SigningKey::from_seed(suite, &[42; 80][..seed_length(suite).unwrap()]).unwrap();
            let expected = seed.sign_document(domain, bytes).unwrap();
            fs::write(directory.join("signature"), &expected[1..]).unwrap();
            let signer = external(
                directory,
                "XILA-SIGNER-V1",
                &seed.public_key(),
                "cat > $1/message; printf %s $XILA_SIGNATURE_SUITE > $1/suite; cat $1/signature",
            )
            .unwrap();
            assert_eq!(signer.public_key(), seed.public_key());
            assert_eq!(signer.sign_document(domain, bytes).unwrap(), expected);
            assert_eq!(
                fs::read(directory.join("message")).unwrap(),
                xila_package_manifest::signed_message(domain, &seed.public_key(), bytes).unwrap()
            );
            assert_eq!(
                fs::read_to_string(directory.join("suite")).unwrap(),
                suite.name()
            );
            // The signature is correct, but for a different document.
            let error = signer.sign_document(domain, b"other").unwrap_err();
            assert!(error.to_string().contains("does not verify"), "{error}");
        }
    }

    #[cfg(any(feature = "firmware-update", feature = "trust-anchors"))]
    #[cfg(unix)]
    #[test]
    fn external_signer_signs_without_suite_framing() {
        let temp = tempfile::tempdir().unwrap();
        let seed = SigningKey::from_seed(Suite::Ed25519, &[42; 32]).unwrap();
        let expected = seed.sign_ed25519(&[b"first", b"second"]).unwrap();
        fs::write(temp.path().join("signature"), expected).unwrap();
        let script = "cat > /dev/null; cat $1/signature";
        let signer = external(temp.path(), "XILA-SIGNER-V1", &seed.public_key(), script).unwrap();
        assert_eq!(signer.sign_ed25519(&[b"firstsecond"]).unwrap(), expected);
        assert!(signer.sign_ed25519(&[b"other"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn external_signer_failures_stop_the_signature() {
        let temp = tempfile::tempdir().unwrap();
        let key = SigningKey::from_seed(Suite::Ed25519, &[42; 32])
            .unwrap()
            .public_key();
        for (script, expected) in [
            ("exit 3", "exit status: 3"),
            ("cat > /dev/null; printf short", "received 5"),
            // Both processes write more than one pipe holds before they read.
            ("head -c 300000 /dev/zero; cat > /dev/null", "more than 64"),
            ("cat /dev/zero", "more than 64"),
            // The program does not read the message.
            ("head -c 64 /dev/zero", "does not verify"),
        ] {
            let signer = external(temp.path(), "XILA-SIGNER-V1", &key, script).unwrap();
            // The message is larger than the buffer of a pipe.
            let error = signer.sign_document(b"D\0", &[0; 200_000]).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn external_signer_gives_the_exact_length_of_the_suite() {
        let temp = tempfile::tempdir().unwrap();
        for (suite, length) in [
            (Suite::Ed25519, 64),
            (Suite::SlhDsaSha2_128s, 7856),
            (Suite::Ed25519SlhDsaSha2_128s, 7920),
        ] {
            let seed = &[42; 80][..seed_length(suite).unwrap()];
            let key = SigningKey::from_seed(suite, seed).unwrap().public_key();
            for (written, expected) in [
                (
                    length - 1,
                    format!("expected a signature of {length} bytes"),
                ),
                (length, "does not verify".into()),
                (length + 1, format!("more than {length} bytes")),
            ] {
                let script = format!("cat > /dev/null; head -c {written} /dev/zero");
                let signer = external(temp.path(), "XILA-SIGNER-V1", &key, &script).unwrap();
                let error = signer.sign_document(b"D\0", b"{}").unwrap_err();
                assert!(error.to_string().contains(&expected), "{error}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn external_signer_files_keep_the_roles_separate() {
        let temp = tempfile::tempdir().unwrap();
        let key = |suite, length| {
            SigningKey::from_seed(suite, &[42; 80][..length])
                .unwrap()
                .public_key()
        };
        let classical = key(Suite::Ed25519, 32);
        let hybrid = key(Suite::Ed25519SlhDsaSha2_128s, 80);
        for (format, key) in [
            ("XILA-TLS-ANCHOR-SIGNER-V1", &classical),
            ("XILA-SEED-V1", &hybrid),
        ] {
            assert!(external(temp.path(), format, key, "true").is_err());
        }
        #[cfg(feature = "trust-anchors")]
        {
            let _ = external(temp.path(), "XILA-TLS-ANCHOR-SIGNER-V1", &classical, "true");
            let path = temp.path().join("signer.json");
            assert!(read_signing_key_with_header(&path, ANCHOR_SEED_HEADER).is_ok());
        }
        let path = temp.path().join("large.json");
        fs::write(&path, [b'{'; 5000]).unwrap();
        assert!(read_signing_key(&path).is_err());
    }

    #[test]
    fn rejects_malformed_seeds() {
        let temp = tempfile::tempdir().unwrap();
        let seed = temp.path().join("short.seed");
        fs::write(&seed, [0u8; 31]).unwrap();
        assert!(public(&seed, &temp.path().join("out.pub")).is_err());
        assert!(public(&seed, &seed).is_err());
        assert!(read_signing_key(temp.path()).is_err());
    }
}
