//! Names of the directories and devices that a package can ask for.
//!
//! An entry of `capabilities` is a name, or a name and `?` when the package
//! also works without it. The names are a request. The installer asks the
//! administrator for an approval, and the WebAssembly runner opens only the
//! directories of the installed manifest (decision record 0039).

use alloc::string::String;

use crate::Error;

/// Private storage of the application. It needs no approval.
pub const STORAGE: &str = "storage";
/// The files of the package, to read. It needs no approval.
pub const RESOURCES: &str = "resources";
/// The documents of the user.
pub const DOCUMENTS: &str = "documents";
/// Prefix of the network rights.
pub const NETWORK_PREFIX: &str = "network.";
/// Prefix of the device classes. `devices.audio` is the directory
/// `/devices/audio`.
pub const DEVICES_PREFIX: &str = "devices.";

/// Every capability that this version defines. A name without its device class
/// is not in the list on purpose, for example raw storage and firmware slots.
pub const CAPABILITIES: [&str; 20] = [
    STORAGE,
    RESOURCES,
    DOCUMENTS,
    "network.connect",
    "network.listen",
    "network.resolve",
    "devices.adc",
    "devices.audio",
    "devices.can",
    "devices.dac",
    "devices.gpio",
    "devices.human_interface",
    "devices.i2c",
    "devices.i2s",
    "devices.nn",
    "devices.one_wire",
    "devices.pwm",
    "devices.sensors",
    "devices.spi",
    "devices.uart",
];

/// The bits of [`STORAGE`] and [`RESOURCES`] in a [`CapabilitySet`].
const WITHOUT_APPROVAL: u32 = 0b11;

const MAX_CAPABILITIES: usize = 32;
const MAX_CAPABILITY_BYTES: usize = 64;

/// The name of an entry, and whether the package needs it.
fn split(entry: &str) -> (&str, bool) {
    match entry.strip_suffix('?') {
        Some(name) => (name, false),
        None => (entry, true),
    }
}

/// Check the form of the entries, not whether this version defines them.
pub(crate) fn validate(entries: &[String]) -> Result<(), Error> {
    let valid = entries.len() <= MAX_CAPABILITIES
        && entries.iter().enumerate().all(|(index, entry)| {
            let (name, _) = split(entry);
            entry.len() <= MAX_CAPABILITY_BYTES
                && name.split('.').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
                })
                && entries[..index]
                    .iter()
                    .all(|previous| split(previous).0 != name)
        });
    valid.then_some(()).ok_or(Error::InvalidCapability)
}

/// The names of the optional entries that this version does not define.
///
/// An installer shows them and does not store them, see
/// [`IndexedManifest::bytes_without_unknown_capabilities`](crate::IndexedManifest::bytes_without_unknown_capabilities).
pub fn unknown_optional(entries: &[String]) -> impl Iterator<Item = &str> {
    entries
        .iter()
        .map(|entry| split(entry))
        .filter(|(name, required)| !required && !CAPABILITIES.contains(name))
        .map(|(name, _)| name)
}

/// The known capabilities of a package, as two masks. It keeps no text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapabilitySet {
    required: u32,
    optional: u32,
}

impl CapabilitySet {
    /// Read the entries of a manifest. An optional entry that this version does
    /// not define is left out, see [`unknown_optional`].
    ///
    /// # Errors
    ///
    /// The first required name that this version does not define.
    pub fn new<'a>(entries: impl IntoIterator<Item = &'a str>) -> Result<Self, &'a str> {
        let mut set = Self::default();
        for entry in entries {
            let (name, required) = split(entry);
            match CAPABILITIES.iter().position(|known| *known == name) {
                Some(index) if required => set.required |= 1 << index,
                Some(index) => set.optional |= 1 << index,
                None if required => return Err(name),
                None => {}
            }
        }
        Ok(set)
    }

    const fn all(self) -> u32 {
        self.required | self.optional
    }

    pub const fn is_empty(self) -> bool {
        self.all() == 0
    }

    /// The capabilities that an administrator must approve.
    pub const fn needing_approval(self) -> Self {
        Self {
            required: self.required & !WITHOUT_APPROVAL,
            optional: self.optional & !WITHOUT_APPROVAL,
        }
    }

    /// Whether this set has each name of `other`, required or optional.
    pub const fn contains(self, other: Self) -> bool {
        other.all() & !self.all() == 0
    }

    /// The names, each with whether the package needs it.
    pub fn iter(self) -> impl Iterator<Item = (&'static str, bool)> {
        CAPABILITIES
            .iter()
            .enumerate()
            .filter(move |(index, _)| self.all() & (1 << index) != 0)
            .map(move |(index, name)| (*name, self.required & (1 << index) != 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::ToString, vec, vec::Vec};

    fn check(entries: &[&str]) -> Result<(), Error> {
        validate(&entries.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    #[test]
    fn accepts_each_defined_name_required_and_optional() {
        assert_eq!(check(&CAPABILITIES), Ok(()));
        for name in CAPABILITIES {
            let optional = format!("{name}?");
            assert_eq!(check(&[&optional]), Ok(()));
            assert!(
                CapabilitySet::new([name])
                    .unwrap()
                    .iter()
                    .eq([(name, true)])
            );
            let set = CapabilitySet::new([optional.as_str()]).unwrap();
            assert!(set.iter().eq([(name, false)]));
        }
        assert!(CAPABILITIES.len() <= MAX_CAPABILITIES);
    }

    #[test]
    fn rejects_a_wrong_form_and_a_repeated_name() {
        let long = "a".repeat(MAX_CAPABILITY_BYTES + 1);
        for entries in [
            vec![""],
            vec!["?"],
            vec!["storage??"],
            vec!["Storage"],
            vec!["devices."],
            vec!["devices..audio"],
            vec!["devices/audio"],
            vec!["devices.audio\u{1b}[2J"],
            vec![&long],
            vec!["storage", "storage"],
            vec!["storage", "storage?"],
            vec!["a"; MAX_CAPABILITIES + 1],
        ] {
            assert_eq!(
                check(&entries),
                Err(Error::InvalidCapability),
                "{entries:?}"
            );
        }
        assert_eq!(check(&["later.name"]), Ok(()));
    }

    #[test]
    fn an_unknown_name_is_an_error_only_when_it_is_required() {
        assert_eq!(CapabilitySet::new(["storage", "later"]), Err("later"));
        assert_eq!(
            CapabilitySet::new(["storage", "later?"]),
            CapabilitySet::new(["storage"])
        );
        let entries = ["storage?", "later?", "other"].map(String::from);
        assert!(unknown_optional(&entries).eq(["later"]));
    }

    #[test]
    fn approval_ignores_the_own_files_and_the_optional_mark() {
        let own = CapabilitySet::new(["storage", "resources?"]).unwrap();
        assert!(own.needing_approval().is_empty());
        let old = CapabilitySet::new(["storage", "devices.audio?"]).unwrap();
        let same = CapabilitySet::new(["devices.audio"]).unwrap();
        let wider = CapabilitySet::new(["devices.audio", "devices.gpio?"]).unwrap();
        assert!(old.needing_approval().contains(same));
        assert!(!old.contains(wider));
        assert!(wider.contains(old.needing_approval()));
    }
}
