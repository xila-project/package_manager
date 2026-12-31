//! Host-side rules of a Python package (decision record 0046).

use xila_package_manifest::{Manifest, PYTHON_TARGET, is_bundle_executable};

use crate::{Result, invalid};

/// The directory of the installed bundles on a device, with the final `/`.
const INSTALLED_BUNDLES: &str = "/applications/bundles/";
/// The longest path of a Python file that the interpreter accepts on a 32-bit processor.
const MAXIMUM_INSTALLED_PATH: usize = 127;

pub fn validate(manifest: &Manifest) -> Result<()> {
    if manifest.target != PYTHON_TARGET {
        return Ok(());
    }
    let paths = || manifest.files.iter().map(|file| file.path.as_str());
    let mut programs = paths().filter(|path| is_bundle_executable(path));
    if !programs.next().is_some_and(|path| path.ends_with(".py")) || programs.next().is_some() {
        return Err(invalid(
            "a Python package needs one file in executables/, the program <name>.py. \
             A module is in a directory: executables/<module>/__init__.py",
        )
        .into());
    }
    if paths().any(|path| path.starts_with("services/")) {
        return Err(invalid(
            "a Python package cannot have a service, because a device runs one Python script at a time",
        )
        .into());
    }
    if !manifest.capabilities.is_empty() {
        return Err(invalid(
            "a Python program has the rights of native code, and capabilities do not limit it: \
             remove the capabilities",
        )
        .into());
    }
    let limit = MAXIMUM_INSTALLED_PATH - INSTALLED_BUNDLES.len() - manifest.name.len() - 1;
    if let Some(path) = paths().find(|path| path.ends_with(".py") && path.len() > limit) {
        return Err(invalid(&format!(
            "{path}: the interpreter accepts paths of {MAXIMUM_INSTALLED_PATH} bytes, so a Python \
             file of the package {} can have at most {limit}",
            manifest.name
        ))
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{self, InitOptions};
    use xila_package_manifest::{PYTHON_RUNNER, WEBASSEMBLY_RUNNER, XilaVersion};

    const NAME: &str = "example.xila.sensor";

    /// Build a bundle that `init` prepares, after `change` in the source directory.
    fn build(target: &str, change: impl FnOnce(&std::path::Path)) -> Result<()> {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        bundle::init(InitOptions {
            directory: &source,
            name: NAME,
            version: "1.0.0",
            target,
            xila_version: XilaVersion::new(0, 1),
            entrypoint: None,
            display_name: None,
            standalone: false,
        })
        .unwrap();
        change(&source);
        bundle::build(&source, &temporary.path().join("sensor.app"), None)
    }

    fn write(source: &std::path::Path, path: &str, text: &str) {
        let path = source.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn a_package_has_one_program_and_modules_in_directories() {
        let files = |files: &'static [&'static str]| {
            build(PYTHON_TARGET, move |source| {
                files.iter().for_each(|path| write(source, path, "pass"));
            })
        };
        files(&["executables/main.py", "executables/units/__init__.py"]).unwrap();
        for refused in [
            &["executables/units/__init__.py"][..],
            &["executables/main"],
            &["executables/main.py", "executables/units.py"],
            &["executables/main.py", "executables/tool"],
        ] {
            let error = files(refused).unwrap_err().to_string();
            assert!(error.contains("needs one file"), "{refused:?}: {error}");
        }
        let error = files(&["executables/main.py", "services/sensor.json"]).unwrap_err();
        assert!(error.to_string().contains("cannot have a service"));
    }

    #[test]
    fn a_package_has_no_compiled_library() {
        let error = build(PYTHON_TARGET, |source| {
            write(source, "executables/main.py", "pass");
            write(source, "executables/units/fast", "\x7fELF");
        });
        assert!(error.unwrap_err().to_string().contains("ELF"));
    }

    #[test]
    fn a_package_asks_for_no_capability() {
        for capability in ["storage", "network.connect"] {
            let error = build(PYTHON_TARGET, |source| {
                write(source, "executables/main.py", "pass");
                let path = source.join("xila-package.json");
                let text = std::fs::read_to_string(&path).unwrap();
                let declared = format!("\"capabilities\":[\"{capability}\"]");
                let changed = text.replace("\"capabilities\":[]", &declared);
                assert_ne!(text, changed);
                std::fs::write(path, changed).unwrap();
            });
            assert!(error.unwrap_err().to_string().contains("do not limit it"));
        }
    }

    #[test]
    fn an_installed_path_fits_the_interpreter() {
        let file = |length: usize| {
            let start = "executables/units/";
            let path = format!("{start}{}.py", "a".repeat(length - start.len() - 3));
            build(PYTHON_TARGET, move |source| {
                write(source, "executables/main.py", "pass");
                write(source, &path, "pass");
            })
        };
        let limit = 127 - "/applications/bundles/example.xila.sensor/".len();
        file(limit).unwrap();
        let error = file(limit + 1).unwrap_err().to_string();
        assert!(error.contains("at most 85"), "{error}");
    }

    #[test]
    fn a_shortcut_starts_the_runner_of_its_target() {
        let shortcut = |target: &str, program: &'static str, runner: &'static str| {
            build(target, move |source| {
                write(source, program, "pass");
                let path = source.join("shortcuts/main.json");
                let text = std::fs::read_to_string(&path).unwrap();
                let changed = text
                    .replace(PYTHON_RUNNER, runner)
                    .replace(WEBASSEMBLY_RUNNER, runner);
                std::fs::write(path, changed).unwrap();
            })
        };
        let (python, webassembly) = ("executables/main.py", "executables/main.wasm");
        shortcut(PYTHON_TARGET, python, PYTHON_RUNNER).unwrap();
        shortcut("wasm32-wasip1", webassembly, WEBASSEMBLY_RUNNER).unwrap();
        for (target, program, runner) in [
            (PYTHON_TARGET, python, WEBASSEMBLY_RUNNER),
            (PYTHON_TARGET, python, "@bundle/executables/main.py"),
            ("wasm32-wasip1", webassembly, PYTHON_RUNNER),
        ] {
            let error = shortcut(target, program, runner).unwrap_err().to_string();
            assert!(error.contains("no other shortcut"), "{runner}: {error}");
        }
    }
}
