//! Fleet lists of a device: which exact packages it must run.
//!
//! The fleet key selects packages. It authorizes nothing: an installation
//! still needs the trust chain of [`crate::trust`]. Only one decoded list is in
//! memory at a time: [`Fleet::floor`] releases the saved list and keeps its
//! version and digest, then [`Fleet::verify_list`] decodes the new list.

use alloc::vec::Vec;

use xila_package_manifest::{
    self as manifest, FLEET_LIST_DOMAIN, FleetList, MAX_FLEET_LIST_BYTES, PackageKey, Suite,
    SuitePublicKey, decode_fleet_list,
};
use xila_package_verification::{MAX_SIGNATURE_BYTES, Sha256Verifier};

use crate::trust::{Error, Result, signer, verification_error};

/// Maximum length of a list file that this build can verify: the largest
/// signature, then the document. Use it as the limit of the download.
pub const MAX_LIST_FILE_BYTES: usize = MAX_FLEET_LIST_BYTES
    + if cfg!(feature = "slh-dsa-sha2-128s") {
        MAX_SIGNATURE_BYTES
    } else {
        ED25519_SIGNATURE_BYTES
    };
const ED25519_SIGNATURE_BYTES: usize = 65;

/// The fleet, the group and the fleet key that root accepted on this device.
#[derive(Clone, Copy)]
pub struct Fleet<'a> {
    pub name: &'a str,
    pub group: &'a str,
    /// The only key that can sign a list. The device stores no recovery key.
    pub key: &'a PackageKey,
}

/// The version and the digest of the last accepted list. An older list, or
/// another list with the same version, is refused.
pub struct Floor {
    generation: u32,
    version: u64,
    digest: [u8; 32],
}

impl Fleet<'_> {
    /// Verify a downloaded list file: its signature, then its fleet, its group,
    /// its key generation and its version. Save the file before the first
    /// change of a package.
    ///
    /// [`Error::InvalidSignature`] can mean that the fleet key changed. Each
    /// other error refuses the list.
    pub fn verify_list(&self, file: &[u8], floor: Option<&Floor>) -> Result<FleetList> {
        let (list, document) = self.open(file)?;
        // A new key starts a new floor. The holder of the previous key can have
        // signed a very high version.
        if let Some(floor) = floor.filter(|floor| floor.generation == list.key_generation)
            && (list.version < floor.version
                || (list.version == floor.version && digest(document)? != floor.digest))
        {
            return Err(Error::Rollback);
        }
        Ok(list)
    }

    /// Read the floor from the saved list file and release the file.
    ///
    /// An error means that the saved list is damaged, or that another key
    /// signed it, or that it is for another fleet or group. Write the error to
    /// the log and continue without a floor. Otherwise, a damaged file would
    /// block the device.
    pub fn floor(&self, saved: Vec<u8>) -> Result<Floor> {
        let (list, document) = self.open(&saved)?;
        Ok(Floor {
            generation: list.key_generation,
            version: list.version,
            digest: digest(document)?,
        })
    }

    fn open<'f>(&self, file: &'f [u8]) -> Result<(FleetList, &'f [u8])> {
        self.key.validate()?;
        let (list, document) = open(self.name, self.group, &self.key.public_key_bytes()?, file)?;
        if list.key_generation != self.key.generation {
            return Err(Error::OtherFleet);
        }
        Ok((list, document))
    }
}

/// Verify the first list of a device, which knows the public key but not its
/// generation. Store the returned key: the signed list gives its generation.
///
/// Nothing shows the age of this list. Show its version to the person.
pub fn first_list(
    name: &str,
    group: &str,
    key: &SuitePublicKey,
    file: &[u8],
) -> Result<(FleetList, PackageKey)> {
    let (list, _) = open(name, group, key, file)?;
    let key = PackageKey::new(list.key_generation, key)?;
    Ok((list, key))
}

/// Authenticate a list file and decode it only after this. Return the list and
/// the bytes of its document.
fn open<'f>(
    name: &str,
    group: &str,
    key: &SuitePublicKey,
    file: &'f [u8],
) -> Result<(FleetList, &'f [u8])> {
    let suite = file.first().ok_or(Error::InvalidSignature)?;
    let length = Suite::from_byte(*suite)
        .and_then(Suite::signature_bytes)
        .map_err(verification_error)?;
    let (signature, document) = file
        .split_at_checked(length)
        .ok_or(Error::InvalidSignature)?;
    if document.len() > MAX_FLEET_LIST_BYTES {
        return Err(manifest::Error::TooLarge.into());
    }
    signer([Ok(*key)], FLEET_LIST_DOMAIN, document, signature)?;
    let list = decode_fleet_list(document)?;
    if list.fleet != name || list.group != group {
        return Err(Error::OtherFleet);
    }
    Ok((list, document))
}

fn digest(document: &[u8]) -> Result<[u8; 32]> {
    let mut hasher = Sha256Verifier::new();
    hasher
        .update(document)
        .and_then(|()| hasher.finalize())
        .map_err(verification_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String, vec};
    use ed25519_dalek::{Signer, SigningKey};
    use xila_package_manifest::{
        FLEET_LIST_FORMAT_VERSION, FleetPackage, FleetRegistry, INDEX_DOMAIN, ROTATION_DOMAIN,
        encode_fleet_list, signed_message,
    };

    const FLEET: &str = "com.example.greenhouses";

    fn public(seed: u8) -> SuitePublicKey {
        SuitePublicKey::from_ed25519(
            &SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
        )
    }

    fn key(generation: u32, seed: u8) -> PackageKey {
        PackageKey::new(generation, &public(seed)).unwrap()
    }

    fn signature(seed: u8, domain: &[u8], document: &[u8]) -> Vec<u8> {
        let message = signed_message(domain, &public(seed), document).unwrap();
        let signature = SigningKey::from_bytes(&[seed; 32]).sign(&message);
        [&[1][..], &signature.to_bytes()].concat()
    }

    /// A list file that the key of `seed` signed.
    fn file(seed: u8, document: &str) -> Vec<u8> {
        let mut file = signature(seed, FLEET_LIST_DOMAIN, document.as_bytes());
        file.extend_from_slice(document.as_bytes());
        file
    }

    fn list(version: u64) -> FleetList {
        FleetList {
            format_version: FLEET_LIST_FORMAT_VERSION,
            fleet: FLEET.into(),
            group: "north".into(),
            key_generation: 1,
            version,
            registries: vec![FleetRegistry {
                url: "https://registry.example.com".into(),
                packages: (0..3)
                    .map(|index| FleetPackage {
                        name: format!("com.example.p{index}"),
                        version: "1.4.0".into(),
                        archive_sha256: "a".repeat(64),
                    })
                    .collect(),
            }],
            remove: vec!["com.example.old".into()],
        }
    }

    fn text(list: &FleetList) -> String {
        encode_fleet_list(list).unwrap()
    }

    /// Verify `file` on a device of group `north` with the key 1 of `seed` 7.
    fn verify(file: &[u8], saved: Option<&[u8]>) -> Result<FleetList> {
        let key = key(1, 7);
        let fleet = Fleet {
            name: FLEET,
            group: "north",
            key: &key,
        };
        let floor = saved.map(|saved| fleet.floor(saved.to_vec()).unwrap());
        fleet.verify_list(file, floor.as_ref())
    }

    #[test]
    fn accepts_a_list_of_the_group() {
        let first = file(7, &text(&list(12)));
        assert_eq!(verify(&first, None), Ok(list(12)));
        // The same file again, then a higher version.
        assert_eq!(verify(&first, Some(&first)), Ok(list(12)));
        assert_eq!(
            verify(&file(7, &text(&list(13))), Some(&first)),
            Ok(list(13))
        );
    }

    #[test]
    fn refuses_a_list_of_another_group() {
        let mut other = list(12);
        other.group = "south".into();
        assert_eq!(
            verify(&file(7, &text(&other)), None),
            Err(Error::OtherFleet)
        );
        assert_eq!(
            format!("{}", Error::OtherFleet),
            "list is for another fleet, group or generation of the fleet key"
        );
    }

    /// One key for two fleets is an error of the owner. The list still names
    /// its fleet.
    #[test]
    fn refuses_a_list_of_another_fleet_with_the_same_key() {
        let mut other = list(12);
        other.fleet = "com.example.offices".into();
        assert_eq!(
            verify(&file(7, &text(&other)), None),
            Err(Error::OtherFleet)
        );
    }

    #[test]
    fn refuses_a_list_of_another_key_generation() {
        let mut other = list(12);
        other.key_generation = 2;
        assert_eq!(
            verify(&file(7, &text(&other)), None),
            Err(Error::OtherFleet)
        );
    }

    #[test]
    fn refuses_another_key_and_another_domain() {
        let document = text(&list(12));
        let unsigned = |signature: Vec<u8>| [&signature, document.as_bytes()].concat();
        for file in [
            file(8, &document),
            unsigned(signature(7, INDEX_DOMAIN, document.as_bytes())),
            unsigned(signature(7, ROTATION_DOMAIN, document.as_bytes())),
        ] {
            assert_eq!(verify(&file, None), Err(Error::InvalidSignature));
        }
    }

    /// A change of the fleet key can also change the suite. The error is the
    /// one of another key, also in a build that cannot verify the suite.
    #[test]
    fn refuses_a_list_of_another_suite() {
        let document = text(&list(12));
        for suite in [Suite::SlhDsaSha2_128s, Suite::Ed25519SlhDsaSha2_128s] {
            let mut file = vec![0; suite.signature_bytes().unwrap()];
            file[0] = suite as u8;
            file.extend_from_slice(document.as_bytes());
            assert_eq!(verify(&file, None), Err(Error::InvalidSignature));
        }
        let mut unknown = file(7, &document);
        unknown[0] = 9;
        assert_eq!(verify(&unknown, None), Err(Error::UnsupportedSuite));
    }

    #[test]
    fn refuses_a_changed_byte_and_a_shorter_file() {
        let file = file(7, &text(&list(12)));
        let last = file.len() - 1;
        // The suite byte, the two halves of the signature, then the document.
        for index in [0, 1, 32, 33, 64, 65, 66, last / 2, last - 1, last] {
            let mut changed = file.clone();
            changed[index] ^= 1;
            assert!(
                matches!(
                    verify(&changed, None),
                    Err(Error::InvalidSignature | Error::UnsupportedSuite)
                ),
                "byte {index}"
            );
        }
        for length in [0, 1, 64, 65, 66, last] {
            assert_eq!(
                verify(&file[..length], None),
                Err(Error::InvalidSignature),
                "length {length}"
            );
        }
    }

    #[test]
    fn refuses_an_older_list() {
        let saved = file(7, &text(&list(12)));
        assert_eq!(
            verify(&file(7, &text(&list(11))), Some(&saved)),
            Err(Error::Rollback)
        );
    }

    #[test]
    fn refuses_the_same_version_with_other_bytes() {
        let saved = file(7, &text(&list(12)));
        let mut other = list(12);
        other.remove.clear();
        assert_eq!(
            verify(&file(7, &text(&other)), Some(&saved)),
            Err(Error::Rollback)
        );
    }

    /// A list that `encode_fleet_list` refuses, with a correct signature.
    #[test]
    fn refuses_a_signed_list_that_is_not_valid() {
        let document = text(&list(12));
        let package = |name: &str| {
            format!(
                r#"{{"name":"{name}","version":"1","archive_sha256":"{}"}}"#,
                "a".repeat(64)
            )
        };
        let mut names = list(12);
        names.registries.clear();
        names.remove = (0..32)
            .map(|index| format!("com.example.r{index}"))
            .collect();
        for invalid in [
            // A name two times.
            document.replacen("com.example.p1", "com.example.p0", 1),
            document.replacen("com.example.old", "com.example.p0", 1),
            // A registry two times.
            document.replacen(
                r#"],"remove""#,
                &format!(
                    r#",{{"url":"https://registry.example.com","packages":[{}]}}],"remove""#,
                    package("com.example.p9")
                ),
                1,
            ),
            // 33 names.
            text(&names).replacen(r#""remove":["#, r#""remove":["com.example.last","#, 1),
        ] {
            assert_ne!(invalid, document);
            assert_eq!(
                verify(&file(7, &invalid), None),
                Err(Error::Metadata(manifest::Error::InvalidFleetList)),
                "{invalid}"
            );
        }
        let spaced = document.replacen(":12", ": 12", 1);
        assert_eq!(
            verify(&file(7, &spaced), None),
            Err(Error::Metadata(manifest::Error::NoncanonicalDocument))
        );
    }

    #[test]
    fn refuses_a_list_above_the_size_limit() {
        let mut large = list(12);
        let package = large.registries[0].packages[0].clone();
        large.registries[0].packages = (0..30)
            .map(|index| FleetPackage {
                name: format!("com.example.p{index}"),
                ..package.clone()
            })
            .collect();
        let padding = MAX_FLEET_LIST_BYTES - text(&large).len();
        large.registries[0].url.push_str(&"a".repeat(padding));
        let document = text(&large);
        assert_eq!(document.len(), MAX_FLEET_LIST_BYTES);
        let complete = file(7, &document);
        assert_eq!(verify(&complete, None), Ok(large));
        assert_eq!(
            ED25519_SIGNATURE_BYTES,
            Suite::Ed25519.signature_bytes().unwrap()
        );
        assert!(complete.len() <= MAX_LIST_FILE_BYTES);
        // The size is refused before the signature: this signature is wrong.
        let mut larger = complete;
        larger.push(b' ');
        assert_eq!(
            verify(&larger, None),
            Err(Error::Metadata(manifest::Error::TooLarge))
        );
    }

    #[test]
    fn a_saved_list_that_is_not_of_this_device_gives_no_floor() {
        let key = key(1, 7);
        let fleet = Fleet {
            name: FLEET,
            group: "north",
            key: &key,
        };
        let document = text(&list(12));
        let mut damaged = file(7, &document);
        damaged[100] ^= 1;
        let error = |saved: Vec<u8>| fleet.floor(saved).err();
        assert_eq!(error(damaged), Some(Error::InvalidSignature));
        assert_eq!(error(file(8, &document)), Some(Error::InvalidSignature));
        for length in [0, 1, 65, 200] {
            let mut cut = file(7, &document);
            cut.truncate(length);
            assert_eq!(error(cut), Some(Error::InvalidSignature), "{length}");
        }
        let mut other = list(u64::MAX);
        other.group = "south".into();
        assert_eq!(error(file(7, &text(&other))), Some(Error::OtherFleet));
        let mut other = list(u64::MAX);
        other.fleet = "com.example.offices".into();
        assert_eq!(error(file(7, &text(&other))), Some(Error::OtherFleet));
        let mut other = list(u64::MAX);
        other.key_generation = 2;
        assert_eq!(error(file(7, &text(&other))), Some(Error::OtherFleet));
    }

    #[test]
    fn the_first_list_gives_the_generation_of_the_key() {
        let mut first = list(12);
        first.key_generation = 3;
        let file = file(7, &text(&first));
        let join =
            |fleet: &str, group: &str, seed: u8| first_list(fleet, group, &public(seed), &file);
        assert_eq!(join(FLEET, "north", 7), Ok((first.clone(), key(3, 7))));
        assert_eq!(join(FLEET, "south", 7).err(), Some(Error::OtherFleet));
        assert_eq!(
            join("com.example.offices", "north", 7).err(),
            Some(Error::OtherFleet)
        );
        assert_eq!(join(FLEET, "north", 8).err(), Some(Error::InvalidSignature));
    }
}
