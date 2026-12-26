//! Presentation documents: the README and the desk icon that catalogs show
//! for one package version.
//!
//! A device never reads a presentation document to install or update a
//! package. The registry signs each document with the repository key under
//! [`PRESENTATION_DOMAIN`] and publishes it beside the entries, but not in the
//! index. The document pins the README by size and SHA-256. The README stays
//! in the source repository at the released revision, and its URL names the
//! revision. A relative path below the README directory resolves to a file
//! of that revision. A reference with `..` or a leading `/` can leave it, so
//! catalogs load only images below `https://<host>/<owner>/<repository>/<commit>/`.
//! See decision record 0027.

use alloc::{format, string::String, vec::Vec};
use miniserde::{Deserialize, Serialize};

use crate::{Error, decode_versioned, trust::valid_digest, valid_identifier};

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
    /// HTTPS URL of the file at the released revision, in the form
    /// `https://<host>/<owner>/<repository>/<commit>/<path>` (see
    /// [`is_pinned_url`]).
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

/// Whether `segment` is a full Git commit identifier: 40 lowercase
/// hexadecimal digits. GitHub refuses branch and tag names of 40 hexadecimal
/// digits, but not of 64, so a 64-digit segment can name a branch. SHA-256
/// commits can come later with a host that needs them.
fn is_revision(segment: &str) -> bool {
    segment.len() == 40
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether every client requests `segment` as written: it is not empty, not
/// a dot segment, and holds only unreserved characters and sub-delimiters of
/// RFC 3986. A percent sign is refused, so `%2e%2e` cannot become `..`.
fn is_literal_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte))
}

/// Check `https://<host>/<owner>/<repository>/<commit>/<path>`. `minimum`
/// is the smallest number of path segments.
fn is_pinned(url: &str, minimum: usize) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let mut count = 0;
    let segments = path.split('/').enumerate().all(|(index, segment)| {
        count = index + 1;
        is_literal_segment(segment) && (index != 2 || is_revision(segment))
    });
    url.len() <= crate::metadata::MAX_URL_LENGTH
        && !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte))
        && segments
        && count >= minimum
}

/// Whether `url` names a file of one Git revision and resolves to the same
/// file for every client: `https://<host>/<owner>/<repository>/<commit>/<path>`,
/// the form of `raw.githubusercontent.com`. The commit is the full 40-digit
/// identifier and directly follows the repository. The URL has at most 256
/// bytes, a lowercase host, no port, query, fragment, percent-encoding,
/// backslash, whitespace, empty segment or dot segment. The URL alone cannot
/// prove that the host serves files by commit at this path: that is an
/// assumption about the host.
pub fn is_pinned_url(url: &str) -> bool {
    is_pinned(url, 4)
}

/// Whether `base` is a directory URL that [`is_pinned_url`] accepts after a
/// file name: it ends with `/`, and the commit may be its last segment.
pub fn is_pinned_base_url(base: &str) -> bool {
    base.strip_suffix('/')
        .is_some_and(|base| is_pinned(base, 3))
}

impl Presentation {
    /// Check the content. Only [`encode_presentation`] checks `$schema`.
    pub fn validate(&self) -> Result<(), Error> {
        if self.format_version != PRESENTATION_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        if !valid_identifier(&self.name) || !crate::valid_version(&self.version) {
            return Err(Error::InvalidIdentifier);
        }
        let readme = self.readme.as_ref().is_none_or(|readme| {
            is_pinned_url(&readme.url)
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

/// Decode a presentation document. This accepts members that it does not know,
/// so a host must also compare the bytes with [`encode_presentation`].
pub fn decode_presentation(bytes: &[u8]) -> Result<Presentation, Error> {
    if bytes.len() > MAX_PRESENTATION_BYTES {
        return Err(Error::TooLarge);
    }
    let presentation: Presentation = decode_versioned(bytes, PRESENTATION_FORMAT_VERSION)?;
    presentation.validate()?;
    Ok(presentation)
}

/// Encode a presentation document in its canonical form.
pub fn encode_presentation(presentation: &Presentation) -> Result<String, Error> {
    crate::require_schema(presentation.schema.as_deref(), PRESENTATION_SCHEMA_URL)?;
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
        let added = encoded.replacen(",\"name\"", ",\"x\":[], \"name\"", 1);
        assert_eq!(decode_presentation(added.as_bytes()), Ok(presentation()));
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
    fn refuses_64_digit_revisions() {
        // GitHub allows a branch or a tag with a 64-digit name.
        let mut value = presentation();
        value.readme.as_mut().unwrap().url = format!(
            "https://raw.githubusercontent.com/o/r/{}/README.md",
            "f".repeat(64)
        );
        assert_eq!(value.validate(), Err(Error::InvalidPresentation));
        assert!(!is_pinned_base_url(&format!(
            "https://raw.githubusercontent.com/o/r/{}/",
            "f".repeat(64)
        )));
    }

    #[test]
    fn accepts_only_urls_that_name_a_file_of_one_revision() {
        let accepted = [
            format!("https://h.example/o/r/{COMMIT}/README.md"),
            format!("https://h.example/o/r/{COMMIT}/docs/Read_me-1.md"),
        ];
        for url in &accepted {
            assert!(is_pinned_url(url), "{url}");
        }
        let long = format!("https://h.example/o/r/{COMMIT}/{}.md", "a".repeat(200));
        let refused = [
            format!("https://h.example/o/r/{COMMIT}/../main/README.md"),
            format!("https://h.example/o/r/{COMMIT}/%2e%2e/main/README.md"),
            format!("https://h.example/o/r/{COMMIT}/%2E%2E/main/README.md"),
            format!("https://h.example/o/r/{COMMIT}/./README.md"),
            format!("https://h.example/o/r/main/{COMMIT}"),
            format!("https://h.example/o/{COMMIT}/README.md"),
            format!("https://h.example/o/r/{COMMIT}"),
            format!("https://h.example/o/r/{COMMIT}/"),
            format!("https://h.example/o/r/{COMMIT}//README.md"),
            format!("https:///o/r/{COMMIT}/README.md"),
            format!("https://h.example:8443/o/r/{COMMIT}/README.md"),
            format!("https://H.example/o/r/{COMMIT}/README.md"),
            format!("https://h.example/o/r/{COMMIT}/README.md#top"),
            format!("https://h.example/o/r/{COMMIT}/README.md?raw=1"),
            format!("https://h.example/o/r/{COMMIT}/docs\\README.md"),
            format!("https://h.example/o/r/{COMMIT}/READ ME.md"),
            format!("https://h.example/o/r/{COMMIT}/{{a,b}}.md"),
            format!("https://h.example/o/r/{COMMIT}/[1-9].md"),
            format!("http://h.example/o/r/{COMMIT}/README.md"),
            long.clone(),
        ];
        assert!(long.len() > 256);
        for url in &refused {
            assert!(!is_pinned_url(url), "{url}");
        }
        assert!(is_pinned_base_url(&format!(
            "https://h.example/o/r/{COMMIT}/"
        )));
        assert!(is_pinned_base_url(&format!(
            "https://h.example/o/r/{COMMIT}/docs/"
        )));
        assert!(!is_pinned_base_url(&format!(
            "https://h.example/o/r/{COMMIT}"
        )));
        assert!(!is_pinned_base_url(&format!(
            "https://h.example/o/r/{COMMIT}/../"
        )));
    }

    #[test]
    fn rejects_values_outside_the_limits() {
        type Change = fn(&mut Presentation);
        let changes: [Change; 20] = [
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
                    format!("https://example.com/o/r/{COMMIT}/../main/README.md")
            },
            |p| {
                p.readme.as_mut().unwrap().url =
                    format!("https://example.com/o/r/{COMMIT}/%2e%2e/main/README.md")
            },
            |p| p.readme.as_mut().unwrap().url = format!("https://example.com/o/r/main/{COMMIT}"),
            |p| p.readme.as_mut().unwrap().url = format!("https:///o/r/{COMMIT}/README.md"),
            |p| {
                p.readme.as_mut().unwrap().url =
                    format!("https://example.com/o/r/{COMMIT}/README.md#top")
            },
            |p| {
                p.readme.as_mut().unwrap().url =
                    format!("https://example.com/o/r/{COMMIT}/a\\README.md")
            },
            |p| {
                p.readme.as_mut().unwrap().url =
                    format!("https://example.com/o/r/{COMMIT}/READ ME.md")
            },
            |p| {
                p.readme.as_mut().unwrap().url =
                    format!("https://example.com/o/r/{COMMIT}/{}.md", "a".repeat(256))
            },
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
        assert_eq!(value.validate(), Ok(()));
        assert_eq!(encode_presentation(&value), Err(Error::InvalidSchema));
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
