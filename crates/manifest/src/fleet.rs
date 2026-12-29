//! Fleet lists: the exact packages that a group of devices must run.
//!
//! The fleet key signs a list under [`FLEET_LIST_DOMAIN`]. A registry does not
//! know a fleet. See decision record 0033 and the workspace decision record
//! 0025.

use alloc::{format, string::String, vec::Vec};
use miniserde::{Deserialize, Serialize};

use crate::{
    Error, PackageKey, decode_versioned, registry::valid_key_identifier,
    repository::valid_registry_url, require_canonical, trust::valid_digest, valid_identifier,
    valid_version,
};

/// Format version of a fleet list. The path of a list contains it.
pub const FLEET_LIST_FORMAT_VERSION: u32 = 1;
/// Signature domain of a fleet list.
pub const FLEET_LIST_DOMAIN: &[u8] = b"XILA-FLEET-LIST-V1\0";
/// Signature domain of a change of the fleet key. The document is a
/// [`crate::Rotation`] with the name of the fleet. A record of a package key
/// has another domain.
pub const FLEET_KEY_ROTATION_DOMAIN: &[u8] = b"XILA-FLEET-KEY-ROTATION-V1\0";
/// Maximum length of the canonical JSON document, without its signature. A list
/// usually reaches this limit before [`MAX_FLEET_LIST_NAMES`].
pub const MAX_FLEET_LIST_BYTES: usize = 4096;
/// Maximum number of names in the packages and in `remove` together.
pub const MAX_FLEET_LIST_NAMES: usize = 32;

/// One package that each device of the group must have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetPackage {
    pub name: String,
    /// The exact version. A list has no version ranges.
    pub version: String,
    /// The `archive.sha256` of the registry entry of this version.
    pub archive_sha256: String,
}

/// The packages that come from one registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetRegistry {
    /// The same text as `url` in the repository file of the device.
    pub url: String,
    /// In the order of installation. Not empty.
    pub packages: Vec<FleetPackage>,
}

/// The document of `1/<group>.list`. The signature comes before it in the file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetList {
    pub format_version: u32,
    /// The devices of one owner, in the form of a package identifier.
    pub fleet: String,
    /// 1 to 64 characters of `a`-`z`, `0`-`9` and `-`, without `-` at the
    /// start or the end.
    pub group: String,
    /// The generation of the fleet key that signed the list.
    pub key_generation: u32,
    /// One more than the previous list of this group. It does not use a clock.
    pub version: u64,
    /// The device handles the registries in this order.
    pub registries: Vec<FleetRegistry>,
    /// Identifiers of the packages to remove.
    pub remove: Vec<String>,
}

impl FleetList {
    /// The packages of all the registries, in the order of installation.
    pub fn packages(&self) -> impl Iterator<Item = &FleetPackage> {
        self.registries
            .iter()
            .flat_map(|registry| &registry.packages)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != FLEET_LIST_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let names = || {
            self.packages()
                .map(|package| &package.name)
                .chain(&self.remove)
        };
        if !valid_identifier(&self.fleet)
            || !valid_key_identifier(&self.group)
            || self.key_generation == 0
            || self.version == 0
            || names().count() > MAX_FLEET_LIST_NAMES
            || !self.registries.iter().enumerate().all(|(index, registry)| {
                valid_registry_url(&registry.url)
                    && !registry.packages.is_empty()
                    && self.registries[..index]
                        .iter()
                        .all(|other| other.url != registry.url)
            })
            || !self.packages().all(|package| {
                valid_version(&package.version) && valid_digest(&package.archive_sha256)
            })
            || !names().enumerate().all(|(index, name)| {
                valid_identifier(name) && names().take(index).all(|other| other != name)
            })
        {
            return Err(Error::InvalidFleetList);
        }
        Ok(())
    }
}

/// Format version of the fleet file of a device.
pub const FLEET_FORMAT_VERSION: u32 = 1;

/// `fleet.json` of a device: the fleet that root accepted. Only root can write
/// it, so it has no signature. It contains no credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetConfiguration {
    pub format_version: u32,
    /// HTTPS address of the fleet source, without a slash at the end.
    pub address: String,
    pub fleet: String,
    pub group: String,
    /// The fleet key and its generation. It is the only key that can sign the
    /// lists and the change to the next key.
    pub key: PackageKey,
    /// Whether root approved the services of the listed packages. They start at
    /// each boot without a login.
    pub allow_services: bool,
    /// Whether the device restarts after a change of a package with services.
    pub restart: bool,
}

impl FleetConfiguration {
    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != FLEET_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        self.key.validate()?;
        if !valid_registry_url(&self.address)
            || !valid_identifier(&self.fleet)
            || !valid_key_identifier(&self.group)
        {
            return Err(Error::InvalidFleetConfiguration);
        }
        Ok(())
    }
}

pub fn decode_fleet_configuration(bytes: &[u8]) -> Result<FleetConfiguration, Error> {
    let configuration: FleetConfiguration = decode_versioned(bytes, FLEET_FORMAT_VERSION)?;
    configuration.validate()?;
    Ok(configuration)
}

pub fn encode_fleet_configuration(configuration: &FleetConfiguration) -> Result<String, Error> {
    configuration.validate()?;
    Ok(miniserde::json::to_string(configuration))
}

/// Path of the list of `group` below the address of the fleet source.
pub fn fleet_list_path(group: &str) -> Result<String, Error> {
    if !valid_key_identifier(group) {
        return Err(Error::InvalidFleetList);
    }
    Ok(format!("{FLEET_LIST_FORMAT_VERSION}/{group}.list"))
}

/// Path of the record that changes the fleet key to `generation`, below the
/// address of the fleet source. Its signature is at the same path plus `.sig`.
pub fn fleet_rotation_path(generation: u32) -> String {
    format!("rotations/{generation}.json")
}

/// Decode a canonical fleet list. This does not authenticate it.
pub fn decode_fleet_list(document: &[u8]) -> Result<FleetList, Error> {
    if document.len() > MAX_FLEET_LIST_BYTES {
        return Err(Error::TooLarge);
    }
    let list: FleetList = decode_versioned(document, FLEET_LIST_FORMAT_VERSION)?;
    list.validate()?;
    require_canonical(&list, document)?;
    Ok(list)
}

/// Encode a fleet list in its canonical form.
pub fn encode_fleet_list(list: &FleetList) -> Result<String, Error> {
    list.validate()?;
    let text = miniserde::json::to_string(list);
    if text.len() > MAX_FLEET_LIST_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn package(name: &str) -> FleetPackage {
        FleetPackage {
            name: name.into(),
            version: "1.4.0".into(),
            archive_sha256: "a".repeat(64),
        }
    }

    fn list() -> FleetList {
        FleetList {
            format_version: FLEET_LIST_FORMAT_VERSION,
            fleet: "com.example.greenhouses".into(),
            group: "north".into(),
            key_generation: 1,
            version: 12,
            registries: vec![
                FleetRegistry {
                    url: "https://registry.example.com".into(),
                    packages: vec![package("com.example.gateway"), package("com.example.a")],
                },
                FleetRegistry {
                    url: "https://other.example.com/registry".into(),
                    packages: vec![package("org.example.clock")],
                },
            ],
            remove: vec!["com.example.old".into()],
        }
    }

    #[test]
    fn round_trips_and_keeps_the_order_of_installation() {
        let text = encode_fleet_list(&list()).unwrap();
        assert_eq!(decode_fleet_list(text.as_bytes()).unwrap(), list());
        let names: Vec<_> = list().packages().map(|p| p.name.clone()).collect();
        assert_eq!(
            names,
            ["com.example.gateway", "com.example.a", "org.example.clock"]
        );
        for changed in [
            text.replace("\"version\":12", "\"version\": 12"),
            // An unknown field needs a new format version.
            text.replace("\"remove\"", "\"expires\":1,\"remove\""),
        ] {
            assert_eq!(
                decode_fleet_list(changed.as_bytes()),
                Err(Error::NoncanonicalDocument)
            );
        }
        // An empty list is valid: the devices keep their packages.
        let mut empty = list();
        empty.registries.clear();
        empty.remove.clear();
        assert!(encode_fleet_list(&empty).is_ok());
    }

    #[test]
    fn rejects_invalid_lists() {
        for change in [
            |l: &mut FleetList| l.fleet = "greenhouses".into(),
            |l: &mut FleetList| l.group = String::new(),
            |l: &mut FleetList| l.group = "../north".into(),
            |l: &mut FleetList| l.group = "North".into(),
            |l: &mut FleetList| l.group = "a".repeat(65),
            |l: &mut FleetList| l.key_generation = 0,
            |l: &mut FleetList| l.version = 0,
            |l: &mut FleetList| l.registries[0].url = "http://registry.example.com".into(),
            |l: &mut FleetList| l.registries[0].url = "https://registry.example.com/".into(),
            |l: &mut FleetList| l.registries[0].url = "https:///registry".into(),
            |l: &mut FleetList| l.registries[0].url = "https://registry.example.com?a".into(),
            |l: &mut FleetList| l.registries[0].url = "https://registry.example.com#a".into(),
            |l: &mut FleetList| l.registries[1].url = l.registries[0].url.clone(),
            |l: &mut FleetList| l.registries[1].packages.clear(),
            |l: &mut FleetList| l.registries[0].packages[0].name = "gateway".into(),
            |l: &mut FleetList| l.registries[0].packages[0].version = ">=1.0.0".into(),
            |l: &mut FleetList| l.registries[0].packages[0].archive_sha256 = "A".repeat(64),
            |l: &mut FleetList| l.registries[0].packages[1] = l.registries[0].packages[0].clone(),
            |l: &mut FleetList| l.registries[1].packages[0] = l.registries[0].packages[0].clone(),
            |l: &mut FleetList| l.remove.push(l.registries[1].packages[0].name.clone()),
            |l: &mut FleetList| l.remove.push(l.remove[0].clone()),
            |l: &mut FleetList| l.remove[0] = "old".into(),
        ] {
            let mut value = list();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidFleetList), "{value:?}");
            // The two functions check the list, not only `validate`.
            assert_eq!(encode_fleet_list(&value), Err(Error::InvalidFleetList));
            let text = miniserde::json::to_string(&value);
            assert_eq!(
                decode_fleet_list(text.as_bytes()),
                Err(Error::InvalidFleetList),
                "{text}"
            );
        }
        let mut value = list();
        value.format_version = 2;
        assert_eq!(value.validate(), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn rejects_a_document_that_is_not_a_list() {
        let text = encode_fleet_list(&list()).unwrap();
        let replace = |from: &str, to: &str| {
            let changed = text.replacen(from, to, 1);
            assert_ne!(changed, text);
            changed.into_bytes()
        };
        for (document, error) in [
            (vec![], Error::InvalidJson),
            (vec![0xff], Error::InvalidJson),
            (
                text.as_bytes()[..text.len() - 1].to_vec(),
                Error::InvalidJson,
            ),
            // A field of another type, at each level, and a missing field.
            (b"[]".to_vec(), Error::InvalidJson),
            (
                replace(r#""version":12"#, r#""version":-1"#),
                Error::InvalidJson,
            ),
            (
                replace(r#""registries":[{"#, r#""registries":[1,{"#),
                Error::InvalidJson,
            ),
            (
                replace(r#""packages":[{"#, r#""packages":[1,{"#),
                Error::InvalidJson,
            ),
            (replace(r#""group":"north","#, ""), Error::InvalidJson),
            (
                replace(r#""format_version":1"#, r#""format_version":2"#),
                Error::UnsupportedVersion,
            ),
            // A later format can have other fields.
            (
                br#"{"format_version":2}"#.to_vec(),
                Error::UnsupportedVersion,
            ),
        ] {
            assert_eq!(decode_fleet_list(&document), Err(error), "{document:?}");
        }
    }

    #[test]
    fn limits_the_number_of_names_and_the_size() {
        let names = |packages: usize, remove: usize, length: usize| {
            let name = |prefix: &str, index: usize| {
                let start = format!("com.example.{prefix}{index:02}");
                format!("{start}{}", "a".repeat(length - start.len()))
            };
            let mut value = list();
            value.registries.truncate(1);
            value.registries[0].packages = (0..packages)
                .map(|index| package(&name("p", index)))
                .collect();
            value.remove = (0..remove).map(|index| name("r", index)).collect();
            value
        };
        assert!(names(16, 16, 15).validate().is_ok());
        assert_eq!(names(16, 17, 15).validate(), Err(Error::InvalidFleetList));
        assert_eq!(names(33, 0, 15).validate(), Err(Error::InvalidFleetList));

        // The byte limit applies first for a list with many digests.
        assert!(encode_fleet_list(&names(28, 0, 24)).is_ok());
        assert_eq!(encode_fleet_list(&names(32, 0, 24)), Err(Error::TooLarge));
        let mut value = names(28, 0, 24);
        let padding = MAX_FLEET_LIST_BYTES - encode_fleet_list(&value).unwrap().len();
        value.registries[0].url.push_str(&"a".repeat(padding));
        let text = encode_fleet_list(&value).unwrap();
        assert_eq!(text.len(), MAX_FLEET_LIST_BYTES);
        assert!(decode_fleet_list(text.as_bytes()).is_ok());
        let larger = text.replace("https://", "https://a");
        assert_eq!(decode_fleet_list(larger.as_bytes()), Err(Error::TooLarge));
    }

    #[test]
    fn a_configuration_round_trips_and_validates() {
        let key = |generation| PackageKey {
            generation,
            public_key: crate::encode_public_key(&crate::SuitePublicKey::from_ed25519(&[7; 32])),
        };
        let configuration = FleetConfiguration {
            format_version: FLEET_FORMAT_VERSION,
            address: "https://fleet.example.com".into(),
            fleet: "com.example.greenhouses".into(),
            group: "north".into(),
            key: key(1),
            allow_services: false,
            restart: true,
        };
        let text = encode_fleet_configuration(&configuration).unwrap();
        assert_eq!(
            decode_fleet_configuration(text.as_bytes()).as_ref(),
            Ok(&configuration)
        );
        for change in [
            |c: &mut FleetConfiguration| c.address = "http://fleet.example.com".into(),
            |c: &mut FleetConfiguration| c.address.push('/'),
            |c: &mut FleetConfiguration| c.fleet = "greenhouses".into(),
            |c: &mut FleetConfiguration| c.group = "../north".into(),
        ] {
            let mut value = configuration.clone();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidFleetConfiguration));
        }
        let mut value = configuration.clone();
        value.key = key(0);
        assert_eq!(value.validate(), Err(Error::InvalidPackageKey));
        value.key = key(1);
        value.key.public_key = "future-suite:AAAA".into();
        assert_eq!(value.validate(), Err(Error::UnsupportedSuite));
        value = configuration;
        value.format_version = 2;
        assert_eq!(value.validate(), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn the_path_of_a_list_stays_below_the_source() {
        assert_eq!(fleet_list_path("north").unwrap(), "1/north.list");
        for group in ["", "../north", "a/b", "North"] {
            assert_eq!(fleet_list_path(group), Err(Error::InvalidFleetList));
        }
        assert_eq!(fleet_rotation_path(2), "rotations/2.json");
    }
}
