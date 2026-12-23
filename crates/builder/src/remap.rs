//! Keep local paths out of the executable of a project.
//!
//! Panic locations and `file!()` hold absolute source paths. They cost memory on
//! the device, publish the home directory of the developer and make the package
//! hash depend on the machine. See xila-project/workspace#59.
//!
//! The scope is `macro`: debug information and diagnostics keep the real paths.
//!
//! For Make and CMake projects, the C compiler gets `-ffile-prefix-map` flags,
//! which also apply to debug information.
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
}

/// The value of `CARGO_ENCODED_RUSTFLAGS` for the build, or `None` if the
/// project sets its own path remapping.
pub(crate) fn rustflags(
    root: &Path,
    target: &str,
    configuration: Option<&Path>,
) -> Result<Option<String>> {
    // Without dependencies, so that the probe reports an invalid target.
    let target_directory = metadata(root, target, configuration, &["--no-deps"])?.target_directory;
    let toolchain = probe(root, target, configuration, Path::new(&target_directory))?;
    if toolchain
        .flags
        .iter()
        .any(|flag| flag.contains("remap-path-"))
    {
        return Ok(None);
    }

    let mut flags = toolchain.flags;
    for (from, to) in prefixes(
        root,
        target,
        configuration,
        &toolchain.sysroot,
        &toolchain.commit,
    )? {
        let from = utf8(&from)?;
        flags.push(format!("--remap-path-prefix={from}={to}"));
    }
    flags.push("--remap-path-scope=macro".into());
    Ok(Some(flags.join(&SEPARATOR.to_string())))
}

/// C compiler flags that replace the local directories of a Make or CMake
/// project. The home directory covers a toolchain or a library outside of it.
pub(crate) fn prefix_map_flags(root: &Path) -> Result<Vec<String>> {
    // The target directory can be a symbolic link to a place outside the project.
    let mut prefixes = vec![
        (root.to_path_buf(), ".".into()),
        (root.join("target"), "target".into()),
    ];
    // A home directory of `/` would replace every absolute path.
    if let Some(home) = env::home_dir().filter(|home| home.parent().is_some()) {
        prefixes.push((home, "~".into()));
    }
    longest_last(prefixes)
        .into_iter()
        .map(|(from, to)| Ok(format!("-ffile-prefix-map={}={to}", utf8(&from)?)))
        .collect()
}

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| invalid("a source directory path is not UTF-8").into())
}

/// Source directories of a Cargo project and their replacements.
fn prefixes(
    root: &Path,
    target: &str,
    configuration: Option<&Path>,
    sysroot: &str,
    commit: &str,
) -> Result<Vec<(PathBuf, String)>> {
    let metadata = metadata(root, target, configuration, &["--filter-platform", target])?;

    let cargo_home = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".cargo")))
        .ok_or_else(|| invalid("cannot find the Cargo home directory"))?;
    let workspace = PathBuf::from(metadata.workspace_root);
    // The standard library that the toolchain ships already uses this form. The
    // same form for `rust-src` gives the same bytes with and without it.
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
    Ok(longest_last(prefixes))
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
    // With `build-std`, the standard library has build scripts too.
    let variables: Vec<_> = messages
        .lines()
        .filter_map(|line| json::from_str::<Message>(line).ok())
        .filter(|message| message.reason == "build-script-executed")
        .flat_map(|message| message.env.unwrap_or_default())
        .collect();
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
        commit: variable("XILA_COMMIT")?,
    })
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
