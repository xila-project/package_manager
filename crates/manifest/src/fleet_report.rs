//! The report of a device to the owner of its fleet.
//!
//! A device sends it after a check of its list. It has no signature: it gives
//! information only, and nothing is installed because of it. See decision
//! record 0045.

use alloc::{format, string::String, vec::Vec};
use core::fmt;
use miniserde::{Deserialize, Serialize};

use crate::{
    Error, decode_versioned, fleet::MAX_FLEET_LIST_NAMES, registry::valid_key_identifier,
    repository::valid_registry_url, trust::valid_digest, valid_identifier, valid_version,
    validate_target,
};

/// Format version of a report. A new member keeps it.
pub const FLEET_REPORT_FORMAT_VERSION: u32 = 1;
/// Maximum length of the report that this version of a device writes.
pub const MAX_FLEET_REPORT_BYTES: usize = 2048;
/// Maximum length of the report that a receiver accepts. It is longer, because
/// a later device can send more members to a receiver that did not change.
pub const MAX_RECEIVED_FLEET_REPORT_BYTES: usize = 8192;
/// Maximum length of the word of a result or of a reason.
pub const MAX_FLEET_REPORT_WORD_BYTES: usize = 32;

/// Space for the members after the differences, with the longest numbers.
const TAIL_BYTES: usize = 64;

/// Define an enumeration with one fixed word for each value.
macro_rules! words {
    ($(#[$attribute:meta])* $name:ident { $($(#[$text:meta])* $value:ident = $word:literal,)+ }) => {
        $(#[$attribute])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$text])* $value,)+ }

        impl $name {
            pub const ALL: &[Self] = &[$(Self::$value,)+];

            /// The word in a report.
            pub const fn word(self) -> &'static str {
                match self { $(Self::$value => $word,)+ }
            }

            /// `None` for a word that this version does not know.
            pub fn from_word(word: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|value| value.word() == word)
            }
        }
    };
}

words! {
    /// The result of the last check of a device.
    FleetReportResult {
        /// Each package is the one of the saved list.
        Complete = "complete",
        /// A minimum of one package differs from the saved list.
        Incomplete = "incomplete",
        /// The packages are correct. A service still runs its previous program.
        RestartNeeded = "restart-needed",
        /// The device refused the list of the fleet source, for example because
        /// of its signature or its version. It then compares no package.
        ListRefused = "list-refused",
        /// The fleet source gave no list. The device then compares no package.
        ListUnavailable = "list-unavailable",
        /// The check stopped because of a problem of the device itself, for
        /// example its storage. It then compares no package. The device has the
        /// complete message.
        Failed = "failed",
    }
}

words! {
    /// Why a package differs from the list.
    FleetReportReason {
        /// The device does not have the registry of the list.
        RegistryUnknown = "registry-unknown",
        /// The registry has no such version for this device, or withdrew it.
        NotListed = "not-listed",
        /// The archive is for another target or another version of Xila.
        Incompatible = "incompatible",
        /// The registry, the entry or the archive is not authentic, or the
        /// archive is not the one of the list.
        VerificationFailed = "verification-failed",
        /// The installed package is from another registry or a local file.
        OtherSource = "other-source",
        /// The package key does not continue the key of the installed version.
        KeyRefused = "key-refused",
        /// The package has services, and the device does not approve them.
        ServicesRefused = "services-refused",
        /// The connection failed, or the server did not give the file.
        DownloadFailed = "download-failed",
        /// The file system is full or gave an error.
        StorageFailed = "storage-failed",
        /// The device removes the package after each installation is correct.
        RemovalPending = "removal-pending",
        /// Another problem. The device has the complete message.
        Failed = "failed",
    }
}

/// The list that a device saved, for the encoder.
#[derive(Clone, Copy)]
pub struct SavedFleetList<'a> {
    pub key_generation: u32,
    pub version: u64,
    /// SHA-256 of the document, without its signature.
    pub sha256: &'a [u8; 32],
}

/// Write a report without a copy of its values in memory.
///
/// Call [`Self::difference`] for each package that differs, then
/// [`Self::finish`].
pub struct FleetReportEncoder {
    text: String,
    has_list: bool,
    differences: usize,
    more_packages: u32,
}

/// A package that is not installed, or without a known version, has an empty one.
fn valid_installed_version(version: &str) -> bool {
    version.is_empty() || valid_version(version)
}

impl FleetReportEncoder {
    /// `target` is the Rust target triple of the firmware, and `version` is its
    /// version of Xila. `list` is `None` if the device has no usable list.
    pub fn new(
        fleet: &str,
        group: &str,
        target: &str,
        version: &str,
        list: Option<SavedFleetList<'_>>,
    ) -> Result<Self, Error> {
        if !valid_identifier(fleet)
            || !valid_key_identifier(group)
            || validate_target(target).is_err()
            || !valid_version(version)
        {
            return Err(Error::InvalidFleetReport);
        }
        let mut text = format!(
            "{{\"format_version\":{FLEET_REPORT_FORMAT_VERSION},\"fleet\":\"{fleet}\",\
             \"group\":\"{group}\",\"target\":\"{target}\",\"version\":\"{version}\",\"list\":"
        );
        match &list {
            Some(list) => {
                text += &format!(
                    "{{\"key_generation\":{},\"version\":{},\"sha256\":\"",
                    list.key_generation, list.version
                );
                for byte in list.sha256 {
                    for digit in [byte >> 4, byte & 15] {
                        text.push(char::from(b"0123456789abcdef"[usize::from(digit)]));
                    }
                }
                text += "\"}";
            }
            None => text += "null",
        }
        text += ",\"packages\":[";
        Ok(Self {
            text,
            has_list: list.is_some(),
            differences: 0,
            more_packages: 0,
        })
    }

    /// Add a package that differs from the list. `version` is the installed
    /// version, or empty. A report without space for it, and for each later
    /// package, has only their number.
    pub fn difference(
        &mut self,
        name: &str,
        version: &str,
        reason: FleetReportReason,
    ) -> Result<(), Error> {
        if !valid_identifier(name) || !valid_installed_version(version) {
            return Err(Error::InvalidFleetReport);
        }
        let separator = if self.differences == 0 { "" } else { "," };
        let difference = format!(
            "{separator}{{\"name\":\"{name}\",\"version\":\"{version}\",\"reason\":\"{}\"}}",
            reason.word()
        );
        if self.more_packages != 0
            || self.differences == MAX_FLEET_LIST_NAMES
            || self.text.len() + difference.len() + TAIL_BYTES > MAX_FLEET_REPORT_BYTES
        {
            self.more_packages += 1;
        } else {
            self.text += &difference;
            self.differences += 1;
        }
        Ok(())
    }

    /// Write the members after the differences.
    pub fn finish(mut self, result: FleetReportResult) -> Result<String, Error> {
        let differs = self.differences != 0;
        if !agrees(result, self.has_list, differs) {
            return Err(Error::InvalidFleetReport);
        }
        self.text += &format!(
            "],\"more_packages\":{},\"result\":\"{}\"}}",
            self.more_packages,
            result.word()
        );
        Ok(self.text)
    }
}

/// Whether the other members agree with `result`.
const fn agrees(result: FleetReportResult, has_list: bool, differs: bool) -> bool {
    match result {
        FleetReportResult::Complete | FleetReportResult::RestartNeeded => has_list && !differs,
        FleetReportResult::Incomplete => has_list && differs,
        FleetReportResult::ListRefused
        | FleetReportResult::ListUnavailable
        | FleetReportResult::Failed => true,
    }
}

/// A report that a receiver decoded. Its sender can be another program than a
/// device, so do not use a value without an escape in a page or a command.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct FleetReport {
    pub format_version: u32,
    pub fleet: String,
    pub group: String,
    /// The Rust target triple of the firmware.
    pub target: String,
    /// The version of Xila.
    pub version: String,
    pub list: Option<ReportedFleetList>,
    /// The packages that differ from the saved list.
    pub packages: Vec<ReportedFleetPackage>,
    /// Number of differences without a place in `packages`.
    pub more_packages: u32,
    /// A word of [`FleetReportResult`], or a later one.
    pub result: String,
}

/// The list that the device saved.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ReportedFleetList {
    pub key_generation: u32,
    pub version: u64,
    /// SHA-256 of the document, in lower case.
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ReportedFleetPackage {
    pub name: String,
    /// The installed version. Empty if the package is not installed, or if the
    /// device does not know its version.
    pub version: String,
    /// A word of [`FleetReportReason`], or a later one.
    pub reason: String,
}

impl FleetReport {
    pub fn validate(&self) -> Result<(), Error> {
        let word = |word: &str| {
            (1..=MAX_FLEET_REPORT_WORD_BYTES).contains(&word.len())
                && word
                    .bytes()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        };
        if self.format_version != FLEET_REPORT_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let differs = !self.packages.is_empty();
        if !valid_identifier(&self.fleet)
            || !valid_key_identifier(&self.group)
            || validate_target(&self.target).is_err()
            || !valid_version(&self.version)
            || !self.list.as_ref().is_none_or(|list| {
                list.key_generation != 0 && list.version != 0 && valid_digest(&list.sha256)
            })
            || (self.more_packages != 0 && !differs)
            || !self.packages.iter().all(|package| {
                valid_identifier(&package.name)
                    && valid_installed_version(&package.version)
                    && word(&package.reason)
            })
            || !word(&self.result)
            || !FleetReportResult::from_word(&self.result)
                .is_none_or(|result| agrees(result, self.list.is_some(), differs))
        {
            return Err(Error::InvalidFleetReport);
        }
        Ok(())
    }
}

/// Decode a report. It ignores the members that it does not know, and accepts
/// a result and a reason that it does not know.
pub fn decode_fleet_report(bytes: &[u8]) -> Result<FleetReport, Error> {
    if bytes.len() > MAX_RECEIVED_FLEET_REPORT_BYTES {
        return Err(Error::TooLarge);
    }
    let report: FleetReport = decode_versioned(bytes, FLEET_REPORT_FORMAT_VERSION)?;
    report.validate()?;
    Ok(report)
}

/// Format version of the file [`FleetReportDestination`].
pub const FLEET_REPORT_DESTINATION_FORMAT_VERSION: u32 = 1;
const MAX_CREDENTIAL_BYTES: usize = 1024;

/// `fleet.report` of a device: where it sends its report. Without this file, it
/// sends nothing. A fleet list cannot set or change it. Only root must be able
/// to read it, because it contains a credential.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetReportDestination {
    pub format_version: u32,
    /// The complete HTTPS address of the request. It is not a secret: a message
    /// can contain it. A user name or a password in it is refused.
    pub address: String,
    /// The value of the `Authorization` header. Empty for no header.
    pub credential: String,
}

/// The output does not contain the credential.
impl fmt::Debug for FleetReportDestination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FleetReportDestination")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl FleetReportDestination {
    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != FLEET_REPORT_DESTINATION_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let mut parts = self.address.split('/');
        // A line break would add a header to the request.
        if !valid_registry_url(&self.address)
            || parts.nth(2).is_none_or(|host| host.contains('@'))
            || self.credential.len() > MAX_CREDENTIAL_BYTES
            || !self
                .credential
                .bytes()
                .all(|byte| matches!(byte, b' '..=b'~'))
        {
            return Err(Error::InvalidFleetReportDestination);
        }
        Ok(())
    }
}

pub fn decode_fleet_report_destination(bytes: &[u8]) -> Result<FleetReportDestination, Error> {
    let destination: FleetReportDestination =
        decode_versioned(bytes, FLEET_REPORT_DESTINATION_FORMAT_VERSION)?;
    destination.validate()?;
    Ok(destination)
}

pub fn encode_fleet_report_destination(
    destination: &FleetReportDestination,
) -> Result<String, Error> {
    destination.validate()?;
    Ok(miniserde::json::to_string(destination))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: SavedFleetList<'_> = SavedFleetList {
        key_generation: 1,
        version: 12,
        sha256: &[0xa5; 32],
    };
    const TARGET: &str = "riscv32imac-unknown-none-elf";
    /// The same bytes are a fixture for the other programs that read a report.
    const GOLDEN: &str = include_str!("../../../tests/fixtures/golden/fleet/report.json");

    fn encoder() -> FleetReportEncoder {
        let (fleet, list) = ("com.example.greenhouses", Some(LIST));
        FleetReportEncoder::new(fleet, "north", TARGET, "0.1", list).unwrap()
    }

    fn complete() -> String {
        encoder().finish(FleetReportResult::Complete).unwrap()
    }

    fn golden() -> String {
        let mut encoder = encoder();
        for (name, version, reason) in [
            ("com.example.gateway", "1.3.0", FleetReportReason::NotListed),
            ("com.example.clock", "", FleetReportReason::DownloadFailed),
        ] {
            encoder.difference(name, version, reason).unwrap();
        }
        encoder.finish(FleetReportResult::Incomplete).unwrap()
    }

    #[test]
    fn the_golden_report_has_the_bytes_of_the_encoder() {
        assert_eq!(golden(), GOLDEN);
        let report = decode_fleet_report(GOLDEN.as_bytes()).unwrap();
        assert_eq!(report.fleet, "com.example.greenhouses");
        assert_eq!(report.group, "north");
        assert_eq!((&*report.target, &*report.version), (TARGET, "0.1"));
        let list = report.list.unwrap();
        assert_eq!((list.key_generation, list.version), (1, 12));
        assert_eq!(list.sha256, "a5".repeat(32));
        assert_eq!(report.packages.len(), 2);
        assert_eq!(report.packages[0].version, "1.3.0");
        assert_eq!(report.packages[1].name, "com.example.clock");
        assert_eq!(report.packages[1].reason, "download-failed");
        assert_eq!(report.more_packages, 0);
        assert_eq!(report.result, "incomplete");
    }

    #[test]
    fn each_word_has_a_correct_form_and_one_value() {
        for (index, reason) in FleetReportReason::ALL.iter().enumerate() {
            assert_eq!(FleetReportReason::from_word(reason.word()), Some(*reason));
            assert_eq!(FleetReportReason::ALL[index], *reason);
            let mut encoder = encoder();
            encoder
                .difference("com.example.a", "1.0.0", *reason)
                .unwrap();
            let text = encoder.finish(FleetReportResult::Incomplete).unwrap();
            assert!(decode_fleet_report(text.as_bytes()).is_ok(), "{text}");
        }
        for result in FleetReportResult::ALL {
            assert_eq!(FleetReportResult::from_word(result.word()), Some(*result));
        }
        assert_eq!(FleetReportReason::from_word("later"), None);
    }

    #[test]
    fn a_reader_accepts_later_members_and_words() {
        let expected = decode_fleet_report(GOLDEN.as_bytes()).unwrap();
        // The place that decision record 0045 reserves for the settings.
        let settings = r#","settings":{"sha256":"00","result":"applied"}}"#;
        for text in [
            format!("{}{settings}", &GOLDEN[..GOLDEN.len() - 1]),
            GOLDEN.replace(r#""version":12"#, r#""version":12,"later":[{"a":null}]"#),
            GOLDEN.replace(r#""name""#, r#""later":true,"name""#),
        ] {
            assert_ne!(text, GOLDEN);
            assert_eq!(decode_fleet_report(text.as_bytes()).as_ref(), Ok(&expected));
        }
        let text = GOLDEN
            .replace("not-listed", "later-reason-2")
            .replace("incomplete", "later-result");
        let report = decode_fleet_report(text.as_bytes()).unwrap();
        assert_eq!(report.packages[0].reason, "later-reason-2");
        assert_eq!(report.result, "later-result");

        // A later device can send a longer report and more differences.
        let package = r#"{"name":"com.example.a","version":"","reason":"failed"},"#;
        let start = r#""packages":["#;
        let packages = GOLDEN.replace(start, &format!("{start}{}", package.repeat(40)));
        assert!(packages.len() > MAX_FLEET_REPORT_BYTES);
        let report = decode_fleet_report(packages.as_bytes()).unwrap();
        assert_eq!(report.packages.len(), 42);
    }

    #[test]
    fn a_long_report_has_the_number_of_the_other_differences() {
        let long = |index: usize| format!("com.{}.a{index:02}{}", "a".repeat(50), "a".repeat(38));
        assert_eq!(long(0).len(), 96);
        let (group, text) = ("g".repeat(64), "w".repeat(64));
        let list = SavedFleetList {
            key_generation: u32::MAX,
            version: u64::MAX,
            ..LIST
        };
        let mut encoder =
            FleetReportEncoder::new(&long(0), &group, &text, &text, Some(list)).unwrap();
        for index in 0..MAX_FLEET_LIST_NAMES {
            let reason = FleetReportReason::VerificationFailed;
            encoder
                .difference(&long(index), "12.34.56", reason)
                .unwrap();
        }
        // A short one after a refused one keeps the order of the list.
        let reason = FleetReportReason::Failed;
        encoder.difference("com.example.a", "", reason).unwrap();
        let text = encoder.finish(FleetReportResult::Incomplete).unwrap();
        assert!(text.len() <= MAX_FLEET_REPORT_BYTES);
        let report = decode_fleet_report(text.as_bytes()).unwrap();
        assert_eq!(report.packages.len(), 9);
        assert_eq!(report.more_packages, 24);

        // The names have a limit too.
        let mut encoder = self::encoder();
        for _ in 0..=MAX_FLEET_LIST_NAMES {
            encoder.difference("a.b.c", "", reason).unwrap();
        }
        let text = encoder.finish(FleetReportResult::Incomplete).unwrap();
        assert!(text.contains(r#""more_packages":1,"#), "{text}");
    }

    #[test]
    fn the_reserved_space_holds_the_longest_end() {
        for result in FleetReportResult::ALL {
            let start = FleetReportEncoder {
                text: String::new(),
                has_list: true,
                differences: usize::from(*result == FleetReportResult::Incomplete),
                more_packages: u32::MAX,
            };
            assert!(start.finish(*result).unwrap().len() <= TAIL_BYTES);
        }
    }

    #[test]
    fn the_result_agrees_with_the_list_and_the_differences() {
        use FleetReportResult::{
            Complete, Failed, Incomplete, ListRefused, ListUnavailable, RestartNeeded,
        };
        for (result, has_list, differs, valid) in [
            (Complete, true, false, true),
            (Complete, true, true, false),
            (Complete, false, false, false),
            (RestartNeeded, true, true, false),
            (Incomplete, true, false, false),
            (Incomplete, false, true, false),
            (ListRefused, false, false, true),
            (ListUnavailable, true, true, true),
            (Failed, false, false, true),
            (Failed, true, false, true),
        ] {
            let list = has_list.then_some(LIST);
            let mut encoder =
                FleetReportEncoder::new("a.b.c", "north", TARGET, "0.1", list).unwrap();
            if differs {
                let reason = FleetReportReason::Failed;
                encoder.difference("com.example.a", "", reason).unwrap();
            }
            let text = encoder.finish(result);
            assert_eq!(text.is_ok(), valid, "{result:?} {has_list} {differs}");
            if let Ok(text) = text {
                assert!(decode_fleet_report(text.as_bytes()).is_ok(), "{text}");
            }
        }
    }

    #[test]
    fn the_encoder_refuses_a_value_that_is_not_valid() {
        for (fleet, group, target, version) in [
            ("greenhouses", "north", TARGET, "0.1"),
            ("com.example.a", "North", TARGET, "0.1"),
            ("com.example.a", "north", "a\"b", "0.1"),
            ("com.example.a", "north", "", "0.1"),
            ("com.example.a", "north", TARGET, "0.1\n"),
            ("com.example.a", "north", TARGET, ""),
        ] {
            assert!(FleetReportEncoder::new(fleet, group, target, version, None).is_err());
        }
        let long = format!("1.0.0-{}", "a".repeat(64));
        for (name, version) in [
            ("a", ""),
            ("com.example.a", "1 0"),
            ("com.example.a", &long),
        ] {
            let reason = FleetReportReason::Failed;
            assert!(encoder().difference(name, version, reason).is_err());
        }
    }

    #[test]
    fn the_decoder_refuses_a_value_that_is_not_valid() {
        for (from, to, error) in [
            (
                r#""format_version":1"#,
                r#""format_version":2"#,
                Error::UnsupportedVersion,
            ),
            (
                "com.example.greenhouses",
                "greenhouses",
                Error::InvalidFleetReport,
            ),
            ("north", "../north", Error::InvalidFleetReport),
            ("riscv32imac", "a b", Error::InvalidFleetReport),
            (
                r#""key_generation":1"#,
                r#""key_generation":0"#,
                Error::InvalidFleetReport,
            ),
            (
                r#""version":12"#,
                r#""version":0"#,
                Error::InvalidFleetReport,
            ),
            ("a5a5", "A5a5", Error::InvalidFleetReport),
            ("com.example.gateway", "gateway", Error::InvalidFleetReport),
            ("1.3.0", "<b>\\u0000", Error::InvalidFleetReport),
            ("not-listed", "Two words", Error::InvalidFleetReport),
            ("not-listed", "", Error::InvalidFleetReport),
            (
                r#""incomplete""#,
                r#""complete""#,
                Error::InvalidFleetReport,
            ),
            (r#""incomplete""#, r#""""#, Error::InvalidFleetReport),
            (
                r#""more_packages":0"#,
                r#""more_packages":-2"#,
                Error::InvalidJson,
            ),
            (r#""group":"north","#, "", Error::InvalidJson),
        ] {
            let text = GOLDEN.replacen(from, to, 1);
            assert_ne!(text, GOLDEN);
            assert_eq!(decode_fleet_report(text.as_bytes()), Err(error), "{text}");
        }
        let text = complete().replace(r#""more_packages":0"#, r#""more_packages":1"#);
        let error = Err(Error::InvalidFleetReport);
        assert_eq!(decode_fleet_report(text.as_bytes()), error);
        let long = format!("{GOLDEN}{}", " ".repeat(MAX_RECEIVED_FLEET_REPORT_BYTES));
        assert_eq!(decode_fleet_report(long.as_bytes()), Err(Error::TooLarge));
        assert_eq!(decode_fleet_report(&[0xff]), Err(Error::InvalidJson));
    }

    #[test]
    fn a_destination_round_trips_and_hides_its_credential() {
        let destination = FleetReportDestination {
            format_version: FLEET_REPORT_DESTINATION_FORMAT_VERSION,
            address: "https://fleet.example.com/reports".into(),
            credential: "Bearer example".into(),
        };
        let text = encode_fleet_report_destination(&destination).unwrap();
        assert_eq!(
            decode_fleet_report_destination(text.as_bytes()).as_ref(),
            Ok(&destination)
        );
        assert!(!format!("{destination:?}").contains("Bearer"));
        let mut path = destination.clone();
        path.address = "https://fleet.example.com/a@b".into();
        assert_eq!(path.validate(), Ok(()));
        for change in [
            |d: &mut FleetReportDestination| d.address = "http://fleet.example.com".into(),
            |d: &mut FleetReportDestination| d.address = "https://a:b@fleet.example.com/a".into(),
            |d: &mut FleetReportDestination| d.credential = "a\r\nHost: b".into(),
            |d: &mut FleetReportDestination| d.credential = "a".repeat(1025),
        ] {
            let mut value = destination.clone();
            change(&mut value);
            assert_eq!(value.validate(), Err(Error::InvalidFleetReportDestination));
        }
        let mut value = destination;
        value.format_version = 2;
        assert_eq!(value.validate(), Err(Error::UnsupportedVersion));
    }
}
