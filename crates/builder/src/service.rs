//! Host-side validation of packaged service files.
//!
//! Core starts a service from `/system/services/<name>.json`. It ignores a file
//! that it cannot use, and it only logs this. The builder therefore refuses
//! such a file before the package is signed. The format is the one of
//! `xila-services` in Core.

use std::{io::Read, path::Path};

use miniserde::{Deserialize, json};
use xila_package_manifest::{
    Manifest, PYTHON_RUNNER, is_webassembly, starts_own_program, validate_path,
};

use crate::{Result, invalid, safe_file};

const DIRECTORY: &str = "services/";
/// The largest service file that Core reads.
const MAXIMUM_SERVICE_BYTES: usize = 512;
/// The number of services that Core starts.
const MAXIMUM_SERVICES: usize = 8;
/// The longest service name that the installer accepts.
const MAXIMUM_NAME_BYTES: usize = 64;
/// The reference to a file of the bundle.
const BUNDLE_PREFIX: &str = "@bundle/";
/// The directory that holds the installed bundles on a device.
const INSTALLED_BUNDLES: &str = "/applications/bundles/";
/// A network right of a service needs the capability with this prefix.
const NETWORK_CAPABILITY_PREFIX: &str = "network.";

#[derive(Deserialize)]
struct Service {
    executable: String,
    arguments: Option<Vec<String>>,
    restart: Option<String>,
    network: Option<Vec<String>>,
}

/// The package ships `services/<name>.json`.
fn is_service(path: &str) -> bool {
    path.strip_prefix(DIRECTORY)
        .is_some_and(|name| !name.contains('/') && name.len() > 5 && name.ends_with(".json"))
}

pub fn validate_bundle(root: &Path, manifest: &Manifest) -> Result<()> {
    let services = manifest.files.iter().filter(|file| is_service(&file.path));
    if services.clone().count() > MAXIMUM_SERVICES {
        return Err(invalid("a package can ship at most 8 services").into());
    }
    for file in services {
        // The installer writes `<package identifier>.<name>.json`. The last
        // period separates the name from the identifier.
        if file.path.matches('.').count() > 1 {
            return Err(invalid(&format!(
                "{}: a service name cannot have a period",
                file.path
            ))
            .into());
        }
        // The file system of the device limits the length of the installed name.
        if file.path.len() > DIRECTORY.len() + MAXIMUM_NAME_BYTES + ".json".len() {
            return Err(invalid(&format!(
                "{}: a service name can have at most {MAXIMUM_NAME_BYTES} bytes",
                file.path
            ))
            .into());
        }
        let path = safe_file(root, &file.path)?;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(MAXIMUM_SERVICE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        validate(&bytes, manifest)
            .map_err(|message| invalid(&format!("{}: {message}", file.path)))?;
    }
    Ok(())
}

fn validate(bytes: &[u8], manifest: &Manifest) -> core::result::Result<(), String> {
    let text = core::str::from_utf8(bytes).map_err(|_| "the service file is not UTF-8")?;
    // The installed file holds absolute paths instead of the references.
    let bundle = INSTALLED_BUNDLES.len() + manifest.name.len() + 1;
    let installed = bytes.len()
        + text.matches(BUNDLE_PREFIX).count() * bundle.saturating_sub(BUNDLE_PREFIX.len());
    if installed > MAXIMUM_SERVICE_BYTES {
        return Err(format!(
            "the installed service file would exceed {MAXIMUM_SERVICE_BYTES} bytes"
        ));
    }
    let object: json::Object = json::from_str(text).map_err(|_| "invalid service JSON")?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "executable" | "arguments" | "restart" | "network"
        )
    }) {
        return Err("unexpected service field".into());
    }
    let service: Service = json::from_str(text).map_err(|_| "invalid service fields")?;

    let in_bundle = |path: &str| validate_path(path).is_ok() && manifest.file(path).is_some();
    let executable = match service.executable.strip_prefix(BUNDLE_PREFIX) {
        Some(path) => in_bundle(path),
        None => service
            .executable
            .strip_prefix('/')
            .is_some_and(|path| validate_path(path).is_ok()),
    };
    if !executable {
        return Err("the executable must be an absolute path or a file of the bundle".into());
    }
    if service
        .arguments
        .iter()
        .flatten()
        .filter_map(|argument| argument.strip_prefix(BUNDLE_PREFIX))
        .any(|path| !in_bundle(path))
    {
        return Err("an argument references a missing bundle file".into());
    }
    if !matches!(
        service.restart.as_deref(),
        None | Some("never" | "on_failure" | "always")
    ) {
        return Err("restart must be never, on_failure or always".into());
    }
    for right in service.network.iter().flatten() {
        if !matches!(right.as_str(), "connect" | "listen" | "resolve") {
            return Err("network accepts connect, listen and resolve".into());
        }
        let capability = format!("{NETWORK_CAPABILITY_PREFIX}{right}");
        if !manifest.capabilities.contains(&capability) {
            return Err(format!(
                "the manifest must declare the capability {capability}"
            ));
        }
    }
    // Native code has no limits, so another program gives it nothing more.
    if is_webassembly(&manifest.target)
        && (service.executable == PYTHON_RUNNER
            || !starts_own_program(
                BUNDLE_PREFIX,
                &service.executable,
                service.arguments.as_deref().unwrap_or_default(),
            ))
    {
        return Err(
            "a WebAssembly package must start its own program, as the first argument of the \
             WebAssembly runner"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{self, InitOptions};

    fn build(services: &[(&str, &str)], capabilities: &[&str]) -> Result<()> {
        let temporary = tempfile::tempdir().unwrap();
        let source = temporary.path().join("source");
        bundle::init(InitOptions {
            directory: &source,
            name: "example.xila.sensor",
            version: "1.0.0",
            target: "wasm32-wasip1",
            xila_version: xila_package_manifest::XilaVersion::new(0, 1),
            entrypoint: None,
            display_name: None,
            standalone: false,
        })
        .unwrap();
        std::fs::write(source.join("executables/main.wasm"), b"wasm").unwrap();
        std::fs::create_dir(source.join("services")).unwrap();
        for (name, text) in services {
            std::fs::write(source.join("services").join(name), text).unwrap();
        }
        let manifest = source.join("xila-package.json");
        let declared = capabilities
            .iter()
            .map(|capability| format!("\"{capability}\""))
            .collect::<Vec<_>>()
            .join(",");
        let text = std::fs::read_to_string(&manifest).unwrap();
        assert!(text.contains("\"capabilities\":[]"), "{text}");
        std::fs::write(
            &manifest,
            text.replace(
                "\"capabilities\":[]",
                &format!("\"capabilities\":[{declared}]"),
            ),
        )
        .unwrap();
        bundle::build(&source, &temporary.path().join("sensor.app"), None)
    }

    fn error(service: &str) -> String {
        build(&[("sensor.json", service)], &[])
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn a_package_ships_a_service_of_its_bundle_with_declared_network_rights() {
        build(
            &[(
                "sensor.json",
                r#"{"executable":"/applications/executables/wasm",
                    "arguments":["@bundle/executables/main.wasm","--interval","60"],
                    "restart":"always","network":["connect","resolve"]}"#,
            )],
            &["network.connect", "network.resolve"],
        )
        .unwrap();
        build(
            &[(
                "sensor.json",
                r#"{"executable":"@bundle/executables/main.wasm"}"#,
            )],
            &[],
        )
        .unwrap();
    }

    #[test]
    fn a_service_that_core_cannot_use_is_refused() {
        for (service, message) in [
            ("{", "invalid service JSON"),
            ("{}", "invalid service fields"),
            (r#"{"executable":"a/b"}"#, "absolute path"),
            (
                r#"{"executable":"@bundle/executables/missing.wasm"}"#,
                "absolute path or a file of the bundle",
            ),
            (
                r#"{"executable":"/a","arguments":["@bundle/../escape"]}"#,
                "missing bundle file",
            ),
            (
                r#"{"executable":"/a","restart":"sometimes"}"#,
                "restart must",
            ),
            (r#"{"executable":"/a","restarts":"never"}"#, "unexpected"),
            (
                r#"{"executable":"/a","network":["everything"]}"#,
                "network accepts",
            ),
            (
                r#"{"executable":"/a","network":["listen"]}"#,
                "capability network.listen",
            ),
        ] {
            let error = error(service);
            assert!(error.contains("services/sensor.json"), "{error}");
            assert!(error.contains(message), "{service}: {error}");
        }
    }

    #[test]
    fn a_webassembly_service_does_not_start_the_python_runner() {
        let error = error(
            r#"{"executable":"/applications/executables/python_application",
                "arguments":["@bundle/executables/main.wasm"]}"#,
        );
        assert!(error.contains("must start its own program"), "{error}");
    }

    #[test]
    fn a_service_name_has_no_period() {
        let error = build(&[("sensor.main.json", r#"{"executable":"/a"}"#)], &[])
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot have a period"), "{error}");
    }

    #[test]
    fn a_service_name_has_at_most_64_bytes() {
        let service = r#"{"executable":"@bundle/executables/main.wasm"}"#;
        build(&[(&format!("{}.json", "a".repeat(64)), service)], &[]).unwrap();
        let error = build(&[(&format!("{}.json", "a".repeat(65)), service)], &[])
            .unwrap_err()
            .to_string();
        assert!(error.contains("at most 64 bytes"), "{error}");
    }

    #[test]
    fn a_service_file_fits_its_limit_after_the_installation() {
        // Each reference grows by the path of the bundle directory.
        let service = |length| {
            let argument = "a".repeat(length);
            format!(
                r#"{{"executable":"@bundle/executables/main.wasm","arguments":["{argument}"]}}"#
            )
        };
        build(&[("sensor.json", &service(400))], &[]).unwrap();
        assert!(error(&service(440)).contains("would exceed 512 bytes"));
    }

    #[test]
    fn a_webassembly_package_starts_only_its_own_program() {
        for service in [
            r#"{"executable":"/applications/executables/shell"}"#,
            r#"{"executable":"/applications/executables/wasm",
                "arguments":["--developer-mode","@bundle/executables/main.wasm"]}"#,
        ] {
            assert!(
                error(service).contains("start its own program"),
                "{service}"
            );
        }
    }

    #[test]
    fn a_package_asks_only_for_known_capabilities() {
        build(&[], &["storage", "devices.audio?"]).unwrap();
        for (capability, expected) in [
            ("devices.storage", "unknown capability devices.storage"),
            ("devices.later?", "unknown capability devices.later"),
            ("devices/audio", "invalid capability"),
        ] {
            let error = build(&[], &[capability]).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn a_package_ships_at_most_eight_services() {
        let names: Vec<_> = (0..9).map(|index| format!("{index}.json")).collect();
        let services: Vec<_> = names
            .iter()
            .map(|name| {
                (
                    name.as_str(),
                    r#"{"executable":"@bundle/executables/main.wasm"}"#,
                )
            })
            .collect();
        build(&services[..8], &[]).unwrap();
        assert!(
            build(&services, &[])
                .unwrap_err()
                .to_string()
                .contains("at most 8 services")
        );
    }
}
