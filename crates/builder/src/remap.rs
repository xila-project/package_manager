//! Keep local paths out of the executable of a project.
//!
//! Panic locations and `file!()` hold absolute source paths. They cost memory on
//! the device, publish the home directory of the developer and make the package
//! hash depend on the machine. See xila-project/workspace#59.
//!
//! The scope is `object`: diagnostics keep the real paths.
//!
//! The C compiler gets `-ffile-prefix-map` flags. Make and CMake builds receive
//! them from `project.rs`. A Cargo build passes them to the `cc` crate in
//! `CFLAGS_<target>` and `CXXFLAGS_<target>`.
//!
//! Cargo reads compiler flags from only one of several sources. A flag that the
//! builder adds to the wrong source is either ignored or replaces the flags of
//! the project. A small probe package therefore asks Cargo for the effective
//! flags, and the build receives them with the remap flags appended.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use miniserde::{Deserialize, json};

use crate::{Result, invalid};

/// Separator of `CARGO_ENCODED_RUSTFLAGS`.
const SEPARATOR: char = '\x1f';

const PROBE_FILES: [(&str, &str); 3] = [
    (
        "Cargo.toml",
        "[package]\nname = \"xila-package-probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
    ),
    ("build.rs", include_str!("probe/build.rs")),
    ("src/lib.rs", "#![no_std]\n"),
];

#[derive(Deserialize)]
struct Metadata {
    workspace_root: String,
    target_directory: String,
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
    manifest_path: String,
    source: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    reason: String,
    env: Option<Vec<Vec<String>>>,
}

struct Toolchain {
    flags: Vec<String>,
    sysroot: String,
    commit: String,
    /// The values of `CFLAGS_<target>` and `CXXFLAGS_<target>`.
    c_flags: [(&'static str, String); 2],
    /// The project passes its own `-*-prefix-map` flags to the C compiler.
    maps_c_prefixes: bool,
}

/// The environment variables that remove local paths from a Cargo build. The
/// list is empty if the project sets its own path remapping.
pub(crate) fn environment(
    root: &Path,
    target: &str,
    configuration: Option<&Path>,
) -> Result<Vec<(String, String)>> {
    // Without dependencies, so that the probe reports an invalid target.
    let target_directory = metadata(root, target, configuration, &["--no-deps"])?.target_directory;
    let toolchain = probe(root, target, configuration, Path::new(&target_directory))?;
    if toolchain
        .flags
        .iter()
        .any(|flag| flag.contains("remap-path-"))
    {
        return Ok(Vec::new());
    }

    let mut flags = toolchain.flags;
    let (prefixes, old_cc) = prefixes(
        root,
        target,
        configuration,
        &toolchain.sysroot,
        &toolchain.commit,
    )?;
    for (from, to) in &prefixes {
        let from = utf8(from)?;
        flags.push(format!("--remap-path-prefix={from}={to}"));
    }
    // Macros, debug information and coverage data. Diagnostics keep real paths.
    flags.push("--remap-path-scope=object".into());
    let mut environment = vec![(
        "CARGO_ENCODED_RUSTFLAGS".into(),
        flags.join(&SEPARATOR.to_string()),
    )];
    if !(toolchain.maps_c_prefixes || old_cc) {
        let c_flags = c_prefix_map_flags(prefixes).join(" ");
        let target = target.replace(['-', '.'], "_");
        for (name, value) in toolchain.c_flags {
            environment.push((format!("{name}_{target}"), format!("{value} {c_flags}")));
        }
    }
    Ok(environment)
}

/// The C compiler flags for the build scripts of a Cargo project.
fn c_prefix_map_flags(mut prefixes: Vec<(PathBuf, String)>) -> Vec<String> {
    prefixes.extend(home_prefix());
    longest_last(prefixes)
        .into_iter()
        .filter_map(|(from, to)| {
            let from = from.to_str()?;
            // The `cc` crate splits the variable at spaces, and reads quotes
            // only on request. A parent directory still covers such a path.
            let splits = |character: char| character.is_whitespace() || "'\"\\".contains(character);
            (!from.contains(splits)).then(|| format!("-ffile-prefix-map={from}={to}"))
        })
        .collect()
}

/// The home directory, which covers a toolchain or a library outside of a
/// project. A home directory of `/` would replace every absolute path.
pub(crate) fn home_directory() -> Option<PathBuf> {
    env::home_dir().filter(|home| home.parent().is_some())
}

fn home_prefix() -> Option<(PathBuf, String)> {
    home_directory().map(|home| (home, "~".into()))
}

/// C compiler flags that replace the local directories of a Make or CMake
/// project.
pub(crate) fn prefix_map_flags(root: &Path) -> Result<Vec<String>> {
    // The target directory can be a symbolic link to a place outside the project.
    let mut prefixes = vec![
        (root.to_path_buf(), ".".into()),
        (root.join("target"), "target".into()),
    ];
    prefixes.extend(home_prefix());
    longest_last(prefixes)
        .into_iter()
        .map(|(from, to)| Ok(format!("-ffile-prefix-map={}={to}", utf8(&from)?)))
        .collect()
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| invalid("a source directory path is not UTF-8").into())
}

/// Source directories of a Cargo project and their replacements. Also tells if
/// the project uses a `cc` crate that reads only one flag variable.
fn prefixes(
    root: &Path,
    target: &str,
    configuration: Option<&Path>,
    sysroot: &str,
    commit: &str,
) -> Result<(Vec<(PathBuf, String)>, bool)> {
    let metadata = metadata(root, target, configuration, &["--filter-platform", target])?;

    let cargo_home = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".cargo")))
        .ok_or_else(|| invalid("cannot find the Cargo home directory"))?;
    let workspace = PathBuf::from(metadata.workspace_root);
    // The standard library that the toolchain ships already uses the form with
    // the commit. The same form for `rust-src` gives the same bytes with and
    // without it. A `build-std` build always compiles `rust-src`, so it takes
    // the shorter form, as Platforms does for firmware.
    let compiler_sources = if commit.is_empty() {
        "/rustc".into()
    } else {
        format!("/rustc/{commit}")
    };
    let mut prefixes = vec![
        (
            // One component at a time: rustc compares text, so the separators
            // must be those of the host.
            Path::new(sysroot)
                .join("lib")
                .join("rustlib")
                .join("src")
                .join("rust"),
            compiler_sources,
        ),
        (root.join(cargo_home), "/cargo".into()),
        (metadata.target_directory.into(), "target".into()),
        (workspace.clone(), ".".into()),
    ];
    // Before 1.2.15, `cc` ignores `CFLAGS` if `CFLAGS_<target>` exists.
    let old_cc = metadata
        .packages
        .iter()
        .any(|package| package.name == "cc" && version_before(&package.version, [1, 2, 15]));
    // Path dependencies outside the workspace have absolute paths.
    for package in metadata.packages {
        let directory = Path::new(&package.manifest_path).parent();
        if package.source.is_none()
            && let Some(directory) = directory
            && !directory.starts_with(&workspace)
        {
            prefixes.push((
                directory.into(),
                format!("{}-{}", package.name, package.version),
            ));
        }
    }
    Ok((longest_last(prefixes), old_cc))
}

fn version_before(version: &str, limit: [u64; 3]) -> bool {
    let numbers: Vec<u64> = version
        .split(['.', '-', '+'])
        .take(3)
        .filter_map(|number| number.parse().ok())
        .collect();
    numbers[..] < limit[..]
}

/// Add the directory behind each symbolic link, then sort: the compiler applies
/// the last match, so the longest directory comes last.
fn longest_last(mut prefixes: Vec<(PathBuf, String)>) -> Vec<(PathBuf, String)> {
    // Build tools can report a directory through a symbolic link or its target.
    let resolved: Vec<_> = prefixes
        .iter()
        .filter_map(|(from, to)| {
            let resolved = from.canonicalize().ok()?;
            (resolved != *from).then(|| (resolved, to.clone()))
        })
        .collect();
    prefixes.extend(resolved);
    prefixes.sort_by_key(|(from, _)| from.as_os_str().len());
    prefixes
}

fn metadata(
    root: &Path,
    target: &str,
    configuration: Option<&Path>,
    arguments: &[&str],
) -> Result<Metadata> {
    let mut command = cargo(root, target, configuration);
    command
        .args(["metadata", "--format-version", "1"])
        .args(arguments);
    json::from_str(&output(command, "cargo metadata")?)
        .map_err(|_| invalid("invalid cargo metadata output").into())
}

fn probe(
    root: &Path,
    target: &str,
    configuration: Option<&Path>,
    target_directory: &Path,
) -> Result<Toolchain> {
    let directory = target_directory.join("xila-package").join("probe");
    fs::create_dir_all(directory.join("src"))?;
    for (path, content) in PROBE_FILES {
        let path = directory.join(path);
        if fs::read_to_string(&path).ok().as_deref() != Some(content) {
            fs::write(path, content)?;
        }
    }
    let mut command = cargo(root, target, configuration);
    command
        .args([
            "check",
            "--target",
            target,
            "--message-format=json-render-diagnostics",
        ])
        .arg("--manifest-path")
        .arg(directory.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(directory.join("target"));
    let messages = output(command, "cargo check of the compiler flag probe")?;
    let (variables, builds_standard_library) = build_scripts(&messages);
    let variable = |name: &str| {
        variables
            .iter()
            .find_map(|pair| match pair.as_slice() {
                [key, value] if key == name => Some(value.clone()),
                _ => None,
            })
            .ok_or_else(|| invalid("the compiler flag probe reported nothing"))
    };
    Ok(Toolchain {
        flags: variable("XILA_RUSTFLAGS")?
            .split(SEPARATOR)
            .filter(|flag| !flag.is_empty())
            .map(String::from)
            .collect(),
        sysroot: variable("XILA_SYSROOT")?,
        // Without the commit, the standard library maps to `/rustc`.
        commit: if builds_standard_library {
            String::new()
        } else {
            variable("XILA_COMMIT")?
        },
        c_flags: [
            ("CFLAGS", variable("XILA_CFLAGS")?),
            ("CXXFLAGS", variable("XILA_CXXFLAGS")?),
        ],
        maps_c_prefixes: variable("XILA_MAPS_PREFIXES")? == "true",
    })
}

/// The variables that the build scripts of the probe report, and whether the
/// build compiles the standard library. The probe has no dependency, so a
/// second build script is one of the standard library (`build-std`).
fn build_scripts(messages: &str) -> (Vec<Vec<String>>, bool) {
    let mut scripts = 0;
    let variables = messages
        .lines()
        .filter_map(|line| json::from_str::<Message>(line).ok())
        .filter(|message| message.reason == "build-script-executed")
        .inspect(|_| scripts += 1)
        .flat_map(|message| message.env.unwrap_or_default())
        .collect();
    (variables, scripts > 1)
}

/// A Cargo command that reads the same configuration as the build.
fn cargo(root: &Path, target: &str, configuration: Option<&Path>) -> Command {
    let mut command = Command::new("cargo");
    if let Some(configuration) = configuration {
        command.arg("--config").arg(configuration);
    }
    command.current_dir(root).env("XILA_PACKAGE_TARGET", target);
    command
}

fn output(mut command: Command, description: &str) -> Result<String> {
    let output = command
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| invalid(&format!("could not start {description}: {error}")))?;
    if !output.status.success() {
        return Err(invalid(&format!("{description} failed: {}", output.status)).into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_script_besides_the_probe_means_that_the_build_compiles_std() {
        let script = r#"{"reason":"build-script-executed","env":[["XILA_COMMIT","abc"]]}"#;
        let (variables, builds_standard_library) = build_scripts(script);
        assert_eq!(variables, [["XILA_COMMIT", "abc"]]);
        assert!(!builds_standard_library);

        let core = r#"{"reason":"build-script-executed","env":[]}"#;
        let artifact = r#"{"reason":"compiler-artifact"}"#;
        let (variables, builds_standard_library) =
            build_scripts(&[artifact, core, script].join("\n"));
        assert_eq!(variables, [["XILA_COMMIT", "abc"]]);
        assert!(builds_standard_library);
    }

    #[test]
    fn compares_versions_with_the_limit() {
        let old = |version| version_before(version, [1, 2, 15]);
        assert!(old("1.2.14"));
        assert!(old("1.0.99"));
        // A missing number is lower than every number.
        assert!(old("1.2"));
        assert!(!old("1.2.15"));
        assert!(!old("1.3.0"));
        assert!(!old("2.0.0"));
        // The comparison ignores a pre-release and build metadata.
        assert!(!old("1.2.15-rc.1"));
        assert!(!old("1.2.15+build.7"));
        assert!(old("1.2.14-rc.1"));
    }

    #[test]
    fn a_parent_directory_covers_a_name_that_the_c_flags_cannot_hold() {
        // These directories do not exist, so no symbolic link adds a prefix.
        let prefixes = [
            "/nowhere/a space/project",
            "/nowhere/a \"quotation\"",
            "/nowhere/an'apostrophe",
            "/nowhere/a\\backslash",
            "/nowhere/plain/project",
            "/nowhere",
        ]
        .map(|from| (PathBuf::from(from), "to".to_string()));

        let flags: Vec<_> = c_prefix_map_flags(prefixes.into())
            .into_iter()
            .filter(|flag| flag.contains("=/nowhere"))
            .collect();

        // The longest directory comes last, because the last match applies.
        assert_eq!(
            flags,
            [
                "-ffile-prefix-map=/nowhere=to",
                "-ffile-prefix-map=/nowhere/plain/project=to",
            ]
        );
    }
}
