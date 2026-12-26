//! Build, check and inspect package presentation documents
//! (decision record 0027).
//!
//! The developer manifest names the README and the shortcut that gives the
//! desk icon in a host-only `presentation` section. `build` reads them from
//! the source directory and writes the canonical document. The README URL is
//! the base URL of the source directory at the released revision, followed by
//! the README path.

use std::{fs, path::Path};

use miniserde::{
    Deserialize,
    json::{self, Value},
};
use xila_package_manifest::{
    MAX_SHORTCUT_BYTES, Presentation, decode_developer, decode_presentation, encode_presentation,
    presentation::{
        Icon, MAX_PRESENTATION_BYTES, MAX_README_BYTES, PRESENTATION_FORMAT_VERSION,
        PRESENTATION_SCHEMA_URL, Readme, is_pinned_base_url, is_pinned_url,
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

/// The developer manifest, as far as `build` reads it beyond
/// [`decode_developer`].
#[derive(Deserialize)]
struct DeveloperPresentation {
    presentation: Option<Value>,
}

/// Read the host-only `presentation` section of the developer manifest: the
/// paths of the README and of the icon shortcut, relative to the source
/// directory. An unknown key is refused. A misspelled key would otherwise
/// give a document without a README, and a published document never changes.
fn read_section(section: Option<Value>) -> Result<(Option<String>, Option<String>)> {
    let Some(Value::Object(object)) = section else {
        return Err(invalid("the developer manifest has no presentation section").into());
    };
    let (mut readme, mut icon) = (None, None);
    for (key, value) in object {
        let Value::String(path) = value else {
            return Err(invalid(&format!("presentation.{key} must be a path")).into());
        };
        match key.as_str() {
            "readme" => readme = Some(path),
            "icon" => icon = Some(path),
            _ => return Err(invalid(&format!("unknown key presentation.{key}")).into()),
        }
    }
    if readme.is_none() && icon.is_none() {
        return Err(invalid("the presentation section names no README and no icon").into());
    }
    Ok((readme, icon))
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

/// Write the presentation document of `manifest` to the new file `output`,
/// and create its parent directories.
///
/// `base_url` is the HTTPS URL of `source` at the released revision and ends
/// with `/`: `https://<host>/<owner>/<repository>/<commit>/<directory>/`
/// (see [`is_pinned_base_url`]).
pub fn build(manifest: &Path, source: &Path, base_url: &str, output: &Path) -> Result<()> {
    if !is_pinned_base_url(base_url) {
        return Err(invalid(&format!(
            "base URL {base_url}: expected https://<host>/<owner>/<repository>/<commit>/<directory>/ with a lowercase host, the 40-digit commit identifier of the release, literal ASCII path segments and at most 256 bytes"
        ))
        .into());
    }
    let bytes = read_bounded(manifest, MAX_DEVELOPER_MANIFEST_BYTES)?;
    let developer = decode_developer(&bytes)
        .map_err(|error| manifest_error("invalid developer manifest", error))?;
    let section: DeveloperPresentation = json::from_str(std::str::from_utf8(&bytes)?)
        .map_err(|_| invalid("invalid presentation section"))?;
    let (readme_path, icon_path) = read_section(section.presentation)?;

    let readme = match &readme_path {
        Some(path) => {
            let url = format!("{base_url}{path}");
            if !is_pinned_url(&url) {
                return Err(invalid(&format!(
                    "README URL {url}: the README path {path} must use literal ASCII segments without spaces, `.` or `..`, and the URL must have at most 256 bytes"
                ))
                .into());
            }
            let (size, sha256) = readme_digest(&safe_file(source, path)?)?;
            Some(Readme { url, size, sha256 })
        }
        None => None,
    };
    let icon = match &icon_path {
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
    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    write_new_file(output, document.as_bytes())
        .map_err(|error| invalid(&format!("{}: {error}", output.display())).into())
}

pub(crate) fn read_document(document: &Path) -> Result<Presentation> {
    let bytes = read_bounded(document, MAX_PRESENTATION_BYTES)?;
    let presentation = decode_presentation(&bytes)
        .map_err(|error| manifest_error("invalid presentation document", error))?;
    let encoded = encode_presentation(&presentation);
    crate::require_exact(document.display(), encoded, &bytes)?;
    Ok(presentation)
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
        let commit = "https://raw.githubusercontent.com/xila-project/applications/0123456789abcdef0123456789abcdef01234567";
        for base in [
            "https://raw.githubusercontent.com/xila-project/applications/main/",
            &BASE[..BASE.len() - 1],
            &format!("{commit}/../main/"),
            &format!("{commit}/%2e%2e/main/"),
            &format!("{commit}/%2E%2E/main/"),
        ] {
            let error = build(&manifest, source.path(), base, &output)
                .unwrap_err()
                .to_string();
            assert!(error.contains(base), "{error}");
        }
        let text = fs::read_to_string(&manifest).unwrap();
        fs::write(source.path().join("Read me.md"), b"# Calculator\n").unwrap();
        fs::write(
            &manifest,
            text.replace(r#""readme":"README.md""#, r#""readme":"Read me.md""#),
        )
        .unwrap();
        let error = build(&manifest, source.path(), BASE, &output)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Read me.md") && error.contains("literal ASCII"),
            "{error}"
        );
        for (from, to) in [
            ("README.md", "../README.md"),
            ("shortcuts/main.json", "README.md"),
            (r#","presentation":{"#, r#","other":{"#),
            (r#""readme":"README.md""#, r#""raedme":"README.md""#),
            (
                r#"{"readme":"README.md","icon":"shortcuts/main.json"}"#,
                "{}",
            ),
            (r#""icon":"shortcuts/main.json""#, r#""icon":7"#),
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
        for readme in [Vec::new(), vec![b'#'; MAX_README_BYTES as usize + 1]] {
            fs::write(source.path().join("README.md"), readme).unwrap();
            assert!(build(&manifest, source.path(), BASE, &output).is_err());
        }
        fs::write(source.path().join("README.md"), b"# Calculator\n").unwrap();
        let shortcut = source.path().join("shortcuts/main.json");
        let shortcut_text = fs::read_to_string(&shortcut).unwrap();
        fs::write(
            &shortcut,
            shortcut_text.replace(r#""icon_string":"Ca""#, r#""icon_string":"""#),
        )
        .unwrap();
        assert!(build(&manifest, source.path(), BASE, &output).is_err());
        assert!(!output.exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symbolic_links_in_the_source_directory() {
        let source = source();
        let manifest = source.path().join("xila-package.json");
        let output = source.path().join("presentation.json");
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("README.md"), b"# Outside\n").unwrap();
        fs::remove_file(source.path().join("README.md")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("README.md"),
            source.path().join("README.md"),
        )
        .unwrap();
        assert!(build(&manifest, source.path(), BASE, &output).is_err());
        assert!(!output.exists());
    }

    #[test]
    fn creates_the_output_directory_and_checks_an_icon_only_document() {
        let source = source();
        let manifest = source.path().join("xila-package.json");
        let text = fs::read_to_string(&manifest).unwrap();
        fs::write(&manifest, text.replace(r#""readme":"README.md","#, "")).unwrap();
        let output = source
            .path()
            .join("presentation/dev/xila/calculator/0.6.0.json");
        build(&manifest, source.path(), BASE, &output).unwrap();
        let presentation = read_document(&output).unwrap();
        assert!(presentation.readme.is_none());
        assert!(presentation.icon.is_some());
        let error = check(&output, &source.path().join("README.md")).unwrap_err();
        assert!(error.to_string().contains("no README"), "{error}");
    }
}
