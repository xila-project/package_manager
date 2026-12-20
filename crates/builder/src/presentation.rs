//! Build, check and inspect package presentation documents
//! (decision record 0027).
//!
//! The developer manifest names the README and the shortcut that gives the
//! desk icon in a host-only `presentation` section. `build` reads them from
//! the source directory and writes the canonical document. The README URL is
//! the base URL of the source directory at the released revision, followed by
//! the README path.

use std::path::Path;

use miniserde::{Deserialize, json};
use xila_package_manifest::{
    MAX_SHORTCUT_BYTES, Presentation, decode_developer, decode_presentation, encode_presentation,
    presentation::{
        Icon, MAX_PRESENTATION_BYTES, MAX_README_BYTES, PRESENTATION_FORMAT_VERSION,
        PRESENTATION_SCHEMA_URL, Readme, names_revision,
    },
};

use crate::{
    Result, invalid, manifest_error,
    registry::{read_bounded, sha256_hex, write_new_file},
    safe_file,
    shortcut::Shortcut,
};

/// Largest developer manifest that `build` reads.
const MAX_DEVELOPER_MANIFEST_BYTES: usize = 64 * 1024;

/// Host-only `presentation` section of the developer manifest. Paths are
/// relative to the source directory given to `build`.
#[derive(Deserialize)]
struct PresentationSource {
    readme: Option<String>,
    icon: Option<String>,
}

#[derive(Deserialize)]
struct DeveloperPresentation {
    presentation: Option<PresentationSource>,
}

fn readme_digest(path: &Path) -> Result<(u64, String)> {
    let bytes = read_bounded(path, MAX_README_BYTES as usize)?;
    if bytes.is_empty() || std::str::from_utf8(&bytes).is_err() {
        return Err(invalid(&format!(
            "{}: README must be non-empty UTF-8",
            path.display()
        ))
        .into());
    }
    Ok((bytes.len() as u64, sha256_hex(&bytes)))
}

fn read_icon(path: &Path) -> Result<Icon> {
    let bytes = read_bounded(path, MAX_SHORTCUT_BYTES as usize)?;
    let shortcut: Shortcut = json::from_str(std::str::from_utf8(&bytes)?)
        .map_err(|_| invalid("invalid Shell shortcut JSON"))?;
    Ok(Icon {
        text: shortcut.icon_string,
        color: shortcut.icon_color,
    })
}

/// Write the presentation document of `manifest` to the new file `output`.
///
/// `base_url` is the HTTPS URL of `source` at the released revision and ends
/// with `/`. One of its path segments is the full commit identifier.
pub fn build(manifest: &Path, source: &Path, base_url: &str, output: &Path) -> Result<()> {
    if !base_url.ends_with('/') || !names_revision(base_url) {
        return Err(invalid(
            "the base URL must end with / and name the full commit identifier of the release",
        )
        .into());
    }
    let bytes = read_bounded(manifest, MAX_DEVELOPER_MANIFEST_BYTES)?;
    let developer = decode_developer(&bytes)
        .map_err(|error| manifest_error("invalid developer manifest", error))?;
    let section: DeveloperPresentation = json::from_str(std::str::from_utf8(&bytes)?)
        .map_err(|_| invalid("invalid presentation section"))?;
    let section = section
        .presentation
        .ok_or_else(|| invalid("the developer manifest has no presentation section"))?;

    let readme = match &section.readme {
        Some(path) => {
            let (size, sha256) = readme_digest(&safe_file(source, path)?)?;
            Some(Readme {
                url: format!("{base_url}{path}"),
                size,
                sha256,
            })
        }
        None => None,
    };
    let icon = match &section.icon {
        Some(path) => Some(read_icon(&safe_file(source, path)?)?),
        None => None,
    };
    let presentation = Presentation {
        schema: Some(PRESENTATION_SCHEMA_URL.into()),
        format_version: PRESENTATION_FORMAT_VERSION,
        name: developer.name,
        version: developer.version,
        readme,
        icon,
    };
    let document = encode_presentation(&presentation)
        .map_err(|error| manifest_error("invalid presentation", error))?;
    write_new_file(output, document.as_bytes())
}

pub(crate) fn read_document(document: &Path) -> Result<Presentation> {
    decode_presentation(&read_bounded(document, MAX_PRESENTATION_BYTES)?)
        .map_err(|error| manifest_error("invalid presentation document", error).into())
}

/// Check that `readme` is the README that `document` pins.
pub fn check(document: &Path, readme: &Path) -> Result<()> {
    let presentation = read_document(document)?;
    let expected = presentation
        .readme
        .ok_or_else(|| invalid("the presentation document has no README"))?;
    if readme_digest(readme)? != (expected.size, expected.sha256) {
        return Err(invalid("the README does not match the presentation document").into());
    }
    Ok(())
}

/// Print a summary of `document`.
pub fn inspect(document: &Path) -> Result<()> {
    let presentation = read_document(document)?;
    println!("{} {}", presentation.name, presentation.version);
    if let Some(readme) = &presentation.readme {
        println!(
            "readme {} {} bytes sha256:{}",
            readme.url, readme.size, readme.sha256
        );
    }
    if let Some(icon) = &presentation.icon {
        let [red, green, blue] = [icon.color[0], icon.color[1], icon.color[2]];
        println!("icon {:?} #{red:02x}{green:02x}{blue:02x}", icon.text);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const BASE: &str = "https://raw.githubusercontent.com/xila-project/applications/0123456789abcdef0123456789abcdef01234567/executables/calculator/";

    fn write(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn source() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        write(
            &root.join("xila-package.json"),
            br#"{"format_version":3,"name":"dev.xila.calculator","version":"0.6.0","target":"wasm32-wasip1","xila_version":"0.1","capabilities":[],"metadata":null,"presentation":{"readme":"README.md","icon":"shortcuts/main.json"}}"#,
        );
        write(
            &root.join("README.md"),
            b"# Calculator\n\n![Keypad](screenshots/keypad.png)\n",
        );
        write(
            &root.join("shortcuts/main.json"),
            br#"{"name":"Calculator","command":"/applications/executables/wasm","arguments":["@bundle/executables/calculator.wasm"],"terminal":false,"icon_string":"Ca","icon_color":[255,152,0]}"#,
        );
        directory
    }

    #[test]
    fn builds_checks_and_rejects_another_readme() {
        let source = source();
        let manifest = source.path().join("xila-package.json");
        let output = source.path().join("presentation.json");
        build(&manifest, source.path(), BASE, &output).unwrap();
        let presentation = read_document(&output).unwrap();
        assert_eq!(presentation.name, "dev.xila.calculator");
        assert_eq!(
            presentation.readme.as_ref().unwrap().url,
            format!("{BASE}README.md")
        );
        let icon = presentation.icon.as_ref().unwrap();
        assert_eq!(
            (icon.text.as_str(), icon.color.as_slice()),
            ("Ca", &[255, 152, 0][..])
        );
        check(&output, &source.path().join("README.md")).unwrap();
        inspect(&output).unwrap();

        fs::write(source.path().join("README.md"), b"# Changed\n").unwrap();
        assert!(check(&output, &source.path().join("README.md")).is_err());
        assert!(
            build(&manifest, source.path(), BASE, &output).is_err(),
            "the output file must be new"
        );
    }

    #[test]
    fn rejects_mutable_base_urls_and_unsafe_sources() {
        let source = source();
        let manifest = source.path().join("xila-package.json");
        let output = source.path().join("presentation.json");
        for base in [
            "https://raw.githubusercontent.com/xila-project/applications/main/",
            &BASE[..BASE.len() - 1],
        ] {
            assert!(
                build(&manifest, source.path(), base, &output).is_err(),
                "{base}"
            );
        }
        let text = fs::read_to_string(&manifest).unwrap();
        for (from, to) in [
            ("README.md", "../README.md"),
            ("shortcuts/main.json", "README.md"),
            (r#","presentation":{"#, r#","other":{"#),
        ] {
            fs::write(&manifest, text.replace(from, to)).unwrap();
            assert!(
                build(&manifest, source.path(), BASE, &output).is_err(),
                "{to}"
            );
        }
        fs::write(&manifest, &text).unwrap();
        fs::write(source.path().join("README.md"), [0xff, 0xfe]).unwrap();
        assert!(build(&manifest, source.path(), BASE, &output).is_err());
        assert!(!output.exists());
    }
}
