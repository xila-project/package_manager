//! Host-side validation of the Applications shortcut schema and bundle paths.

use std::{collections::BTreeSet, io::Read, path::Path};

use miniserde::{Deserialize, Serialize, json};
use xila_package_manifest::{
    MAX_SHORTCUT_BYTES, Manifest, PYTHON_RUNNER, PYTHON_TARGET, WEBASSEMBLY_RUNNER,
    is_bundle_shortcut, starts_own_program, validate_path,
};

use crate::{Result, invalid, safe_file};

pub use xila_package_manifest::SHORTCUTS_DIRECTORY as DIRECTORY;
const SCHEMA: &str = "https://raw.githubusercontent.com/xila-project/applications/main/schemas/shell-shortcut.schema.json";

#[derive(Deserialize, Serialize)]
pub struct Shortcut {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub name: String,
    pub command: String,
    pub arguments: Vec<String>,
    pub terminal: bool,
    pub icon_string: String,
    pub icon_color: Vec<u8>,
}

impl Shortcut {
    pub fn for_executable(name: &str, executable: &str, target: &str) -> Result<Self> {
        validate_path(executable).map_err(|_| invalid("invalid shortcut executable path"))?;
        let reference = format!("@bundle/{executable}");
        let (command, arguments) = match target {
            "wasm32-wasip1" => (WEBASSEMBLY_RUNNER.into(), vec![reference]),
            PYTHON_TARGET => (PYTHON_RUNNER.into(), vec![reference]),
            _ => (reference, vec![]),
        };
        let shortcut = Self {
            schema: Some(SCHEMA.into()),
            name: name.into(),
            command,
            arguments,
            // A script has no other interface than its standard streams.
            terminal: target == PYTHON_TARGET,
            icon_string: String::new(),
            icon_color: vec![125, 125, 125],
        };
        shortcut.validate_fields()?;
        if json::to_string(&shortcut).len() as u64 > MAX_SHORTCUT_BYTES {
            return Err(invalid("shortcut exceeds 2048 bytes").into());
        }
        Ok(shortcut)
    }

    fn validate_fields(&self) -> Result<()> {
        if self
            .schema
            .as_deref()
            .is_some_and(|schema| schema != SCHEMA)
            || self.name.trim().is_empty()
            || self.name.chars().count() > 128
            || self.command.chars().count() > 256
            || !(self.command.starts_with("@bundle/")
                || self
                    .command
                    .strip_prefix('/')
                    .is_some_and(|path| validate_path(path).is_ok()))
            || self.arguments.len() > 24
            || self
                .arguments
                .iter()
                .any(|argument| argument.chars().count() > 256)
            || self.icon_string.chars().count() > 8
            || self.icon_color.len() != 3
        {
            return Err(invalid("invalid Shell shortcut fields").into());
        }
        Ok(())
    }

    fn validate_references(&self, manifest: &Manifest) -> Result<()> {
        for value in core::iter::once(&self.command).chain(&self.arguments) {
            if let Some(path) = value.strip_prefix("@bundle/")
                && (validate_path(path).is_err() || manifest.file(path).is_none())
            {
                return Err(
                    invalid("shortcut references an invalid or missing bundle file").into(),
                );
            }
        }
        if !starts_own_program("@bundle/", &self.command, &self.arguments) {
            return Err(invalid(
                "a shortcut must start @bundle/<path>, or the WebAssembly or Python runner with \
                 @bundle/<path> as its first argument",
            )
            .into());
        }
        if (self.command == PYTHON_RUNNER) != (manifest.target == PYTHON_TARGET) {
            return Err(invalid(&format!(
                "a shortcut of a Python package, and no other shortcut, must start {PYTHON_RUNNER}"
            ))
            .into());
        }
        Ok(())
    }
}

/// The extensions of the files that the application opens: at most 16 different
/// ones, each with 1 to 16 lowercase ASCII letters or digits.
///
/// The value is not a member of [`Shortcut`], so that a generated shortcut does
/// not contain `null`.
fn validate_extensions(value: &json::Value) -> Result<()> {
    let mut extensions = BTreeSet::new();
    let valid = matches!(value, json::Value::Array(values) if values.len() <= 16
    && values.iter().all(|value| {
        matches!(value, json::Value::String(extension)
            if (1..=16).contains(&extension.len())
                && extension
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                && extensions.insert(extension.as_str()))
    }));
    if !valid {
        return Err(invalid("invalid Shell shortcut file extensions").into());
    }
    Ok(())
}

pub fn validate_paths<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<()> {
    let mut names = BTreeSet::new();
    for path in paths {
        if !is_bundle_shortcut(path) {
            return Err(invalid(&format!("expected shortcuts/<name>.json: {path}")).into());
        }
        if !names.insert(path.to_ascii_lowercase()) {
            return Err(invalid(&format!("duplicate shortcut filename: {path}")).into());
        }
    }
    Ok(())
}

pub fn validate_bundle(root: &Path, manifest: &Manifest) -> Result<()> {
    for file in manifest
        .files
        .iter()
        .filter(|file| is_bundle_shortcut(&file.path))
    {
        let path = safe_file(root, &file.path)?;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(MAX_SHORTCUT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_SHORTCUT_BYTES {
            return Err(invalid("shortcut exceeds 2048 bytes").into());
        }
        let text = std::str::from_utf8(&bytes)?;
        let object: json::Object =
            json::from_str(text).map_err(|_| invalid("invalid Shell shortcut JSON"))?;
        if object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "$schema"
                    | "name"
                    | "command"
                    | "arguments"
                    | "terminal"
                    | "icon_string"
                    | "icon_color"
                    | "file_extensions"
            )
        }) || matches!(object.get("$schema"), Some(json::Value::Null))
        {
            return Err(invalid("unexpected Shell shortcut field").into());
        }
        if let Some(extensions) = object.get("file_extensions") {
            validate_extensions(extensions)?;
        }
        let shortcut: Shortcut =
            json::from_str(text).map_err(|_| invalid("invalid Shell shortcut fields"))?;
        shortcut.validate_fields()?;
        shortcut.validate_references(manifest)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::bundle::{self, InitOptions};

    #[test]
    fn bundle_checks_the_file_extensions_of_a_shortcut() {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        bundle::init(InitOptions {
            directory: &source,
            name: "example.xila.greeting",
            version: "1.0.0",
            target: "wasm32-wasip1",
            xila_version: xila_package_manifest::XilaVersion::new(0, 1),
            entrypoint: None,
            display_name: None,
            standalone: false,
        })
        .unwrap();
        std::fs::write(source.join("executables/main.wasm"), b"wasm").unwrap();
        let path = source.join("shortcuts/main.json");
        let original = std::fs::read_to_string(&path).unwrap();
        let build = |extensions: &str| {
            let member = format!("{{\"file_extensions\":{extensions},");
            std::fs::write(&path, original.replacen('{', &member, 1)).unwrap();
            bundle::build(&source, &temporary.path().join("greeting.app"), None)
        };
        for extensions in [
            "null",
            r#""txt""#,
            "[7]",
            r#"[""]"#,
            r#"[".txt"]"#,
            r#"["TXT"]"#,
            r#"["txt","txt"]"#,
            r#"["aaaaaaaaaaaaaaaaa"]"#,
        ] {
            let error = build(extensions).unwrap_err();
            assert!(
                error.to_string().contains("file extensions"),
                "{extensions}"
            );
        }
        build(r#"["txt","md"]"#).unwrap();
    }

    #[test]
    fn bundle_rejects_shortcut_paths_outside_the_bundle() {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        bundle::init(InitOptions {
            directory: &source,
            name: "example.xila.greeting",
            version: "1.0.0",
            target: "wasm32-wasip1",
            xila_version: xila_package_manifest::XilaVersion::new(0, 1),
            entrypoint: None,
            display_name: None,
            standalone: false,
        })
        .unwrap();
        std::fs::write(source.join("executables/main.wasm"), b"wasm").unwrap();
        let path = source.join("shortcuts/main.json");
        let original = std::fs::read_to_string(&path).unwrap();
        let output = temporary.path().join("greeting.app");
        for reference in ["@bundle/../escape", "@bundle/executables/missing.wasm"] {
            std::fs::write(
                &path,
                original.replace("@bundle/executables/main.wasm", reference),
            )
            .unwrap();
            let error = bundle::build(&source, &output, None).unwrap_err();
            assert!(error.to_string().contains("invalid or missing bundle file"));
            assert!(!output.exists());
        }
    }
}
