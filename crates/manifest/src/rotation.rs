//! Package key pins and changes authorized by the preceding key.

use alloc::{format, string::String};
use miniserde::{Deserialize, Serialize};

use crate::{
    Error, decode_versioned, encode_public_key, public_key::read_public_key, valid_identifier,
};

pub const ROTATION_SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/registry-rotation.schema.json";
pub const ROTATION_FORMAT_VERSION: u32 = 2;
pub const ROTATION_DOMAIN: &[u8] = b"XILA-PACKAGE-KEY-ROTATION-V2\0";
pub const MAX_ROTATION_BYTES: usize = 1024;
/// Maximum number of rotation records that a device reads in one synchronization.
/// A key has no maximum generation: generation 1 is the first key.
pub const MAX_ROTATION_RECORDS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageKey {
    pub generation: u32,
    /// Suite name and canonical Base64 key payload.
    pub public_key: String,
}

impl PackageKey {
    pub fn new(generation: u32, public_key: &crate::SuitePublicKey) -> Result<Self, Error> {
        if generation == 0 || !crate::SuitePolicy::Ed25519OrHybrid.allows(public_key.suite()) {
            return Err(Error::InvalidPackageKey);
        }
        Ok(Self {
            generation,
            public_key: encode_public_key(public_key),
        })
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.generation == 0 {
            return Err(Error::InvalidPackageKey);
        }
        let key = self.public_key_bytes()?;
        if !crate::SuitePolicy::Ed25519OrHybrid.allows(key.suite()) {
            return Err(Error::InvalidPackageKey);
        }
        Ok(())
    }

    pub fn public_key_bytes(&self) -> Result<crate::SuitePublicKey, Error> {
        read_public_key(&self.public_key, Error::InvalidPackageKey)
    }
}

/// A rotation from generation `generation - 1` to `generation` for one identifier.
/// Its detached signature must come from `previous_key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    pub name: String,
    pub generation: u32,
    pub previous_key: String,
    pub new_key: String,
}

impl Rotation {
    /// Check the content. Only [`encode_rotation`] checks `$schema`.
    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != ROTATION_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if !valid_identifier(&self.name)
            || self.generation < 2
            || self.previous_key_bytes()? == read_public_key(&self.new_key, Error::InvalidRotation)?
        {
            return Err(Error::InvalidRotation);
        }
        Ok(())
    }

    /// Decode the key that must authorize this rotation.
    pub fn previous_key_bytes(&self) -> Result<crate::SuitePublicKey, Error> {
        read_public_key(&self.previous_key, Error::InvalidRotation)
    }
}

/// Registry-relative path of the rotation to `generation`.
pub fn rotation_path(name: &str, generation: u32) -> String {
    format!("rotations/{}/{generation}.json", name.replace('.', "/"))
}

pub fn decode_rotation(bytes: &[u8]) -> Result<Rotation, Error> {
    if bytes.len() > MAX_ROTATION_BYTES {
        return Err(Error::TooLarge);
    }
    let rotation: Rotation = decode_versioned(bytes, ROTATION_FORMAT_VERSION)?;
    rotation.validate()?;
    Ok(rotation)
}

pub fn encode_rotation(rotation: &Rotation) -> Result<String, Error> {
    crate::require_schema(rotation.schema.as_deref(), ROTATION_SCHEMA_URL)?;
    rotation.validate()?;
    Ok(miniserde::json::to_string(rotation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn rotation() -> Rotation {
        Rotation {
            schema: Some(ROTATION_SCHEMA_URL.into()),
            format_version: ROTATION_FORMAT_VERSION,
            name: "dev.xila.clock".into(),
            generation: 2,
            previous_key: encode_public_key(&crate::SuitePublicKey::from_ed25519(&[1; 32])),
            new_key: encode_public_key(&crate::SuitePublicKey::from_ed25519(&[2; 32])),
        }
    }

    #[test]
    fn package_keys_validate_their_generation_and_encoding() {
        let mut pin = PackageKey::new(1, &crate::SuitePublicKey::from_ed25519(&[7; 32])).unwrap();
        assert_eq!(pin.validate(), Ok(()));
        pin.generation = u32::MAX;
        assert_eq!(pin.validate(), Ok(()));
        pin.generation = 0;
        assert_eq!(pin.validate(), Err(Error::InvalidPackageKey));
        pin.generation = 1;
        pin.public_key = "too short".into();
        assert_eq!(pin.validate(), Err(Error::InvalidPackageKey));
        pin.public_key = "future-suite:AAAA".into();
        assert_eq!(pin.validate(), Err(Error::UnsupportedSuite));
        pin.generation = 0;
        assert_eq!(pin.validate(), Err(Error::InvalidPackageKey));
    }

    #[test]
    fn rotations_tell_an_unknown_suite_from_a_damaged_key() {
        let valid = encode_rotation(&rotation()).unwrap();
        for key in [rotation().previous_key, rotation().new_key] {
            for (replacement, error) in [
                ("future-suite:AAAA", Error::UnsupportedSuite),
                ("ml-dsa-44:AAAA", Error::UnsupportedSuite),
                ("ed25519:AAAA", Error::InvalidRotation),
                ("future-suite", Error::InvalidRotation),
            ] {
                let changed = valid.replace(&key, replacement);
                assert_ne!(changed, valid);
                assert_eq!(decode_rotation(changed.as_bytes()), Err(error));
            }
        }
    }

    #[test]
    fn rotations_validate_schema_version_name_and_keys() {
        let mut record = rotation();
        assert_eq!(record.validate(), Ok(()));
        record.schema = Some("https://example.invalid/schema.json".into());
        assert_eq!(record.validate(), Ok(()));
        assert_eq!(encode_rotation(&record), Err(Error::InvalidSchema));
        record.schema = None;
        record.format_version += 1;
        assert_eq!(record.validate(), Err(Error::UnsupportedVersion));
        record.format_version = ROTATION_FORMAT_VERSION;
        record.generation = 1;
        assert_eq!(record.validate(), Err(Error::InvalidRotation));
        record.generation = 2;
        record.name = "xila".into();
        assert_eq!(record.validate(), Err(Error::InvalidRotation));
        record.name = "dev.xila.clock".into();
        record.new_key = record.previous_key.clone();
        assert_eq!(record.validate(), Err(Error::InvalidRotation));
    }

    #[test]
    fn decode_rotation_rejects_oversized_documents() {
        assert_eq!(
            decode_rotation(&vec![b' '; MAX_ROTATION_BYTES + 1]),
            Err(Error::TooLarge)
        );
    }
}
