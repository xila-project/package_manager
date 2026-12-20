//! Presentation documents: the README and the desk icon that catalogs show
//! for one package version.
//!
//! A device never reads a presentation document to install or update a
//! package. The registry signs each document with the repository key under
//! [`PRESENTATION_DOMAIN`] and publishes it beside the entries, but not in the
//! index. The document pins the README by size and SHA-256. The README stays
//! in the source repository at the released revision: its URL names the
//! revision, so the relative links and images in the README resolve to files
//! of that revision. See decision record 0027.

use alloc::{format, string::String, vec::Vec};
use miniserde::{Deserialize, Serialize};

use crate::{
    Error, decode_versioned, metadata::is_https_url, require_canonical, trust::valid_digest,
    valid_identifier,
};

/// Editor-facing JSON Schema; a tooling hint, never a trust anchor.
pub const PRESENTATION_SCHEMA_URL: &str = "https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/package-presentation.schema.json";
/// Current experimental presentation document format version.
pub const PRESENTATION_FORMAT_VERSION: u32 = 1;
/// Signature domain of a presentation document signed by the repository key.
pub const PRESENTATION_DOMAIN: &[u8] = b"XILA-REGISTRY-PRESENTATION-V1\0";
/// Maximum length of the canonical JSON document.
pub const MAX_PRESENTATION_BYTES: usize = 1024;
/// Maximum size of the README file.
pub const MAX_README_BYTES: u64 = 32 * 1024;
/// Maximum number of characters of the desk icon text, as for shortcuts.
pub const MAX_ICON_CHARACTERS: usize = 8;

/// The README of a package version: CommonMark in UTF-8.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readme {
    /// HTTPS URL of the file at the released revision. One path segment is
    /// the full commit identifier (40 or 64 lowercase hexadecimal digits).
    /// The URL has no query and no fragment.
    pub url: String,
    /// Exact file size in bytes.
    pub size: u64,
    /// Lowercase hexadecimal SHA-256 of the file.
    pub sha256: String,
}

/// The desk icon of the package, as the graphical shell draws it: text on a
/// solid colour. It is copied from a shortcut of the package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Icon {
    /// One to [`MAX_ICON_CHARACTERS`] characters.
    pub text: String,
    /// Red, green and blue components.
    pub color: Vec<u8>,
}

/// The catalog presentation of one package version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Presentation {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub format_version: u32,
    /// Package identifier. It must equal the registry entry.
    pub name: String,
    /// Package version. It must equal the registry entry.
    pub version: String,
    pub readme: Option<Readme>,
    pub icon: Option<Icon>,
}

/// Whether one path segment of `url` is a full Git commit identifier: 40
/// (SHA-1) or 64 (SHA-256) lowercase hexadecimal digits.
pub fn names_revision(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|rest| {
        rest.split('/').skip(1).any(|segment| {
            matches!(segment.len(), 40 | 64)
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    })
}

impl Presentation {
    pub fn validate(&self) -> Result<(), Error> {
        if self
            .schema
            .as_deref()
            .is_some_and(|url| url != PRESENTATION_SCHEMA_URL)
        {
            return Err(Error::InvalidSchema);
        }
        if self.format_version != PRESENTATION_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if !valid_identifier(&self.name) || !crate::valid_version(&self.version) {
            return Err(Error::InvalidIdentifier);
        }
        let readme = self.readme.as_ref().is_none_or(|readme| {
            is_https_url(&readme.url)
                && !readme.url.contains(['?', '#', '\\'])
                && names_revision(&readme.url)
                && (1..=MAX_README_BYTES).contains(&readme.size)
                && valid_digest(&readme.sha256)
        });
        let icon = self.icon.as_ref().is_none_or(|icon| {
            icon.color.len() == 3
                && icon.text.chars().count() <= MAX_ICON_CHARACTERS
                && !icon.text.trim().is_empty()
                && !icon.text.chars().any(char::is_control)
        });
        if readme && icon {
            Ok(())
        } else {
            Err(Error::InvalidPresentation)
        }
    }
}

/// Registry-relative path of the presentation document of one version.
pub fn presentation_path(name: &str, version: &str) -> String {
    format!("presentation/{}/{version}.json", name.replace('.', "/"))
}

/// Decode a canonical presentation document.
pub fn decode_presentation(bytes: &[u8]) -> Result<Presentation, Error> {
    if bytes.len() > MAX_PRESENTATION_BYTES {
        return Err(Error::TooLarge);
    }
    let presentation: Presentation = decode_versioned(bytes, PRESENTATION_FORMAT_VERSION)?;
    presentation.validate()?;
    require_canonical(&presentation, bytes)?;
    Ok(presentation)
}

/// Encode a presentation document in its canonical form.
pub fn encode_presentation(presentation: &Presentation) -> Result<String, Error> {
    presentation.validate()?;
    let text = miniserde::json::to_string(presentation);
    if text.len() > MAX_PRESENTATION_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec};

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    fn presentation() -> Presentation {
        Presentation {
            schema: Some(PRESENTATION_SCHEMA_URL.into()),
            format_version: PRESENTATION_FORMAT_VERSION,
            name: "dev.xila.calculator".into(),
            version: "0.6.0".into(),
            readme: Some(Readme {
                url: format!(
                    "https://raw.githubusercontent.com/xila-project/applications/{COMMIT}/executables/calculator/README.md"
                ),
                size: 900,
                sha256: "a".repeat(64),
            }),
            icon: Some(Icon {
                text: "Ca".into(),
                color: vec![255, 152, 0],
            }),
        }
    }

    #[test]
    fn round_trips_in_canonical_form() {
        let encoded = encode_presentation(&presentation()).unwrap();
        assert_eq!(decode_presentation(encoded.as_bytes()), Ok(presentation()));
        let spaced = encoded.replacen(",\"name\"", ", \"name\"", 1);
        assert_eq!(
            decode_presentation(spaced.as_bytes()),
            Err(Error::NoncanonicalDocument)
        );
    }

    #[test]
    fn decodes_the_schema_fixture() {
        let bytes = include_bytes!("../../../tests/fixtures/package-presentation.json");
        let decoded = decode_presentation(bytes).unwrap();
        assert_eq!(decoded.name, "dev.xila.calculator");
        assert_eq!(encode_presentation(&decoded).unwrap().as_bytes(), bytes);
    }

    #[test]
    fn accepts_an_empty_presentation() {
        let mut value = presentation();
        value.readme = None;
        value.icon = None;
        assert_eq!(value.validate(), Ok(()));
    }

    #[test]
    fn accepts_sha256_revisions() {
        let mut value = presentation();
        value.readme.as_mut().unwrap().url = format!(
            "https://git.example/applications/raw/{}/README.md",
            "f".repeat(64)
        );
        assert_eq!(value.validate(), Ok(()));
    }

    #[test]
    fn rejects_values_outside_the_limits() {
        type Change = fn(&mut Presentation);
        let changes: [Change; 12] = [
            |p| p.readme.as_mut().unwrap().size = MAX_README_BYTES + 1,
            |p| p.readme.as_mut().unwrap().size = 0,
            |p| p.readme.as_mut().unwrap().sha256 = "A".repeat(64),
            |p| {
                p.readme.as_mut().unwrap().url =
                    "https://raw.githubusercontent.com/xila-project/applications/main/README.md"
                        .into()
            },
            |p| p.readme.as_mut().unwrap().url = format!("http://example.com/{COMMIT}/README.md"),
            |p| {
                p.readme.as_mut().unwrap().url =
                    format!("https://example.com/{COMMIT}/README.md?ref=main")
            },
            |p| p.readme.as_mut().unwrap().url = format!("https://{COMMIT}/README.md"),
            |p| {
                p.readme.as_mut().unwrap().url =
                    format!("https://example.com/{}/README.md", &COMMIT[1..])
            },
            |p| p.icon.as_mut().unwrap().text = "123456789".into(),
            |p| p.icon.as_mut().unwrap().text = " ".into(),
            |p| p.icon.as_mut().unwrap().text = "a\nb".into(),
            |p| p.icon.as_mut().unwrap().color = vec![1, 2],
        ];
        for change in changes {
            let mut value = presentation();
            change(&mut value);
            assert_eq!(
                value.validate(),
                Err(Error::InvalidPresentation),
                "{value:?}"
            );
        }
    }

    #[test]
    fn rejects_identity_schema_and_version_errors() {
        let mut value = presentation();
        value.name = "calculator".into();
        assert_eq!(value.validate(), Err(Error::InvalidIdentifier));
        let mut value = presentation();
        value.version = "1 0".into();
        assert_eq!(value.validate(), Err(Error::InvalidIdentifier));
        let mut value = presentation();
        value.schema = Some("https://example.com/schema.json".into());
        assert_eq!(value.validate(), Err(Error::InvalidSchema));
        let mut value = presentation();
        value.format_version = 2;
        assert_eq!(value.validate(), Err(Error::UnsupportedVersion));
    }

    #[test]
    fn rejects_oversized_input_before_parsing() {
        let bytes = vec![b' '; MAX_PRESENTATION_BYTES + 1];
        assert_eq!(decode_presentation(&bytes), Err(Error::TooLarge));
    }

    #[test]
    fn places_documents_beside_the_entries() {
        assert_eq!(
            presentation_path("dev.xila.calculator", "0.6.0"),
            "presentation/dev/xila/calculator/0.6.0.json".to_string()
        );
    }
}
