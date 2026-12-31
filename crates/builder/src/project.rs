//! Build a project with its own toolchain and stage its declared package files.

use std::{
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::ErrorKind,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use miniserde::{
    Deserialize,
    json::{self, Array, Number, Object, Value},
};
use xila_package_manifest::{
    DEVELOPER_FORMAT_VERSION, DEVELOPER_MANIFEST_FILENAME, DeveloperManifest,
    EXECUTABLES_DIRECTORY, PYTHON_TARGET, decode_developer, encode_developer, validate_path,
};

use crate::{Result, bundle, invalid, key, manifest_error, remap};

const NO_PROJECT: &str = "expected Cargo.toml, Makefile or CMakeLists.txt, or an \
     xila-package.json with the target micropython";

#[derive(Clone, Copy)]
enum BuildSystem {
    Cargo,
    Make,
    CMake,
    /// There is nothing to compile.
    Python,
}

impl BuildSystem {
    fn detect(root: &Path, requested: Option<&str>) -> Result<Self> {
        let cargo = root.join("Cargo.toml").is_file();
        let make = root.join("Makefile").is_file();
        let cmake = root.join("CMakeLists.txt").is_file();
        match (requested, cargo, make, cmake) {
            (Some("make"), _, true, _) | (None, false, true, false) => Ok(Self::Make),
            (Some("cmake"), _, _, true) | (None, false, false, true) => Ok(Self::CMake),
            (None, true, _, _) => Ok(Self::Cargo),
            (None, false, true, true) => {
                Err(invalid("both Makefile and CMakeLists.txt exist; select --build-system").into())
            }
            (None, false, false, false) if root.join(DEVELOPER_MANIFEST_FILENAME).is_file() => {
                Ok(Self::Python)
            }
            (None, false, false, false) => Err(invalid(NO_PROJECT).into()),
            (Some("make"), _, false, _) => Err(invalid("make requires a Makefile").into()),
            (Some("cmake"), _, _, false) => Err(invalid("CMake requires CMakeLists.txt").into()),
            (Some(_), _, _, _) => Err(invalid("--build-system must be make or cmake").into()),
        }
    }

    fn compile(
        self,
        root: &Path,
        target: &str,
        inputs: &BuildInputs,
        artifact: &str,
    ) -> Result<PathBuf> {
        match self {
            Self::Cargo => return cargo_build(root, target, inputs, artifact),
            Self::Python => {}
            Self::Make => run(&mut make(root)?, root, target, "make")?,
            Self::CMake => {
                let directory = root.join("target/xila-package/cmake").join(target);
                let mut configure = Command::new("cmake");
                configure
                    .args(["-S", ".", "-B"])
                    .arg(&directory)
                    .arg("-DCMAKE_BUILD_TYPE=Release");
                let toolchain = inputs
                    .cmake_toolchain
                    .as_ref()
                    .map(|toolchain| project_file(root, &toolchain.replace("{target}", target)))
                    .transpose()?;
                refresh_cmake_cache(&directory, toolchain.as_deref())?;
                if let Some(toolchain) = toolchain {
                    let mut argument = OsString::from("-DCMAKE_TOOLCHAIN_FILE=");
                    argument.push(toolchain);
                    configure.arg(argument);
                }
                let include = directory.join("xila-package-remap.cmake");
                fs::write(&include, cmake_remap(&remap::prefix_map_flags(root)?))?;
                let mut argument = OsString::from("-DCMAKE_PROJECT_INCLUDE=");
                argument.push(include);
                configure.arg(argument);
                run(&mut configure, root, target, "CMake configuration")?;
                run(
                    Command::new("cmake")
                        .arg("--build")
                        .arg(directory)
                        .args(["--config", "Release"]),
                    root,
                    target,
                    "cmake --build",
                )?;
            }
        }
        project_file(root, artifact)
    }
}

/// A `make` command with the path mapping in `CPPFLAGS`. `CFLAGS` stays as it
/// is: an environment value would replace a `CFLAGS ?=` default of the project.
fn make(root: &Path) -> Result<Command> {
    let mut flags = env::var_os("CPPFLAGS").unwrap_or_default();
    for flag in remap::prefix_map_flags(root)? {
        // Make expands `$`, then the shell reads the quoted word.
        flags.push(format!(
            " '{}'",
            flag.replace('$', "$$").replace('\'', "'\\''")
        ));
    }
    let mut make = Command::new("make");
    make.env("CPPFLAGS", flags);
    Ok(make)
}

/// CMake code that runs at each `project()` call. It adds the path mapping after
/// the flags of the project and of its toolchain, also with an existing cache.
fn cmake_remap(flags: &[String]) -> String {
    let mut code = String::new();
    for language in ["C", "CXX"] {
        for flag in flags {
            code.push_str(&format!(
                "add_compile_options([==[$<$<COMPILE_LANG_AND_ID:{language},GNU,Clang,AppleClang>:{flag}>]==])\n"
            ));
        }
    }
    code
}

/// File in the CMake build directory that records the toolchain file the
/// builder passed at the previous configuration (empty for none).
const TOOLCHAIN_MARKER: &str = "xila-package-toolchain";

/// Remove the CMake cache when the toolchain selected by `cmake_toolchain`
/// changes, including when it is added or removed: CMake keeps the cached
/// toolchain and compiler otherwise, even after the file is gone. The builder
/// compares against its own marker, not `CMAKE_TOOLCHAIN_FILE` in the cache,
/// so a toolchain that CMake takes from the environment keeps its cache.
fn refresh_cmake_cache(directory: &Path, toolchain: Option<&Path>) -> Result<()> {
    let marker = directory.join(TOOLCHAIN_MARKER);
    let current = toolchain.map_or(&[][..], |path| path.as_os_str().as_encoded_bytes());
    let previous = match fs::read(&marker) {
        Ok(previous) => Some(previous),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let cache = directory.join("CMakeCache.txt");
    if previous.as_deref() != Some(current) && cache.exists() {
        // CMake also caches the compiler and system configuration in CMakeFiles.
        match fs::remove_dir_all(directory.join("CMakeFiles")) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        fs::remove_file(cache)?;
    }
    fs::create_dir_all(directory)?;
    fs::write(marker, current)?;
    Ok(())
}

#[derive(Default, Deserialize)]
struct BuildInputs {
    artifact: Option<String>,
    shortcuts: Option<Vec<String>>,
    resources: Option<Vec<String>>,
    /// Python packages (directories) and modules (`.py` files) of the project.
    libraries: Option<Vec<String>>,
    features: Option<Vec<String>>,
    cargo_configuration: Option<String>,
    cmake_toolchain: Option<String>,
}

#[derive(Deserialize)]
struct CargoArtifact {
    reason: String,
    manifest_path: String,
    target: CargoTarget,
    executable: Option<String>,
}

#[derive(Deserialize)]
struct CargoTarget {
    kind: Vec<String>,
}

fn cargo_build(root: &Path, target: &str, inputs: &BuildInputs, artifact: &str) -> Result<PathBuf> {
    validate_project_path(artifact)?;
    let filename = Path::new(artifact).file_name();
    let manifest = root.join("Cargo.toml").canonicalize()?;
    let mut cargo = Command::new("cargo");
    cargo.args([
        "build",
        "--release",
        "--target",
        target,
        "--message-format=json-render-diagnostics",
    ]);
    if let Some(features) = &inputs.features
        && !features.is_empty()
    {
        cargo.args(["--features", &features.join(",")]);
    }
    let configuration = inputs
        .cargo_configuration
        .as_ref()
        .map(|configuration| project_file(root, configuration))
        .transpose()?;
    if let Some(configuration) = &configuration {
        cargo.arg("--config").arg(configuration);
    }
    cargo.envs(remap::environment(root, target, configuration.as_deref())?);
    let output = cargo
        .current_dir(root)
        .env("XILA_PACKAGE_TARGET", target)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| invalid(&format!("could not start cargo build: {error}")))?;
    if !output.status.success() {
        return Err(invalid(&format!("cargo build failed: {}", output.status)).into());
    }

    let mut executables = std::str::from_utf8(&output.stdout)?
        .lines()
        .filter_map(|line| json::from_str::<CargoArtifact>(line).ok())
        .filter_map(|message| {
            let executable = PathBuf::from(message.executable?);
            (message.reason == "compiler-artifact"
                && message.target.kind.iter().any(|kind| kind == "bin")
                && executable.file_name() == filename
                && Path::new(&message.manifest_path)
                    .canonicalize()
                    .as_ref()
                    .ok()
                    == Some(&manifest))
            .then_some(executable)
        });
    let executable = executables.next().ok_or_else(|| {
        invalid(&format!(
            "cargo build did not report an executable for {artifact}"
        ))
    })?;
    if executables.any(|other| other != executable) {
        return Err(invalid(&format!(
            "cargo build reported multiple executables for {artifact}"
        ))
        .into());
    }
    let executable = executable.canonicalize()?;
    if !executable.is_file() {
        return Err(invalid(&format!("Cargo executable is not a file: {artifact}")).into());
    }
    Ok(executable)
}

#[derive(Deserialize)]
struct CargoMetadata {
    packages: Vec<CargoPackage>,
}

#[derive(Deserialize)]
struct CargoPackage {
    manifest_path: String,
    metadata: Option<CargoPackageMetadata>,
}

#[derive(Deserialize)]
struct CargoPackageMetadata {
    xila: Option<Object>,
}

fn cargo_metadata(root: &Path) -> Result<Object> {
    let manifest_path = root.join("Cargo.toml").canonicalize()?;
    let output = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| invalid(&format!("could not start cargo metadata: {error}")))?;
    if !output.status.success() {
        return Err(invalid(&format!("cargo metadata failed: {}", output.status)).into());
    }
    let metadata: CargoMetadata = json::from_str(std::str::from_utf8(&output.stdout)?)
        .map_err(|_| invalid("invalid cargo metadata output"))?;
    metadata
        .packages
        .into_iter()
        .find(|package| {
            Path::new(&package.manifest_path)
                .canonicalize()
                .as_ref()
                .ok()
                == Some(&manifest_path)
        })
        .and_then(|package| package.metadata?.xila)
        .ok_or_else(|| invalid("Cargo.toml requires [package.metadata.xila]").into())
}

fn read_metadata(root: &Path, system: BuildSystem) -> Result<(DeveloperManifest, BuildInputs)> {
    #[derive(Deserialize)]
    struct CMetadata {
        build: Option<BuildInputs>,
    }

    let (manifest, inputs) = match system {
        BuildSystem::Cargo => {
            let mut xila = cargo_metadata(root)?;
            let inputs = json::from_str(&json::to_string(&xila))
                .map_err(|_| invalid("invalid Cargo package build inputs"))?;
            xila.insert(
                "format_version".into(),
                Value::Number(Number::U64(DEVELOPER_FORMAT_VERSION.into())),
            );
            xila.entry("capabilities".into())
                .or_insert_with(|| Value::Array(Array::new()));
            (json::to_string(&xila), inputs)
        }
        BuildSystem::Make | BuildSystem::CMake | BuildSystem::Python => {
            let source = fs::read_to_string(root.join(DEVELOPER_MANIFEST_FILENAME))?;
            let metadata: CMetadata =
                json::from_str(&source).map_err(|_| invalid("invalid package build inputs"))?;
            (source, metadata.build.unwrap_or_default())
        }
    };
    let manifest = decode_developer(manifest.as_bytes())
        .map_err(|error| manifest_error("invalid project package metadata", error))?;
    Ok((manifest, inputs))
}

fn run(command: &mut Command, root: &Path, target: &str, description: &str) -> Result<()> {
    let status = command
        .current_dir(root)
        .env("XILA_PACKAGE_TARGET", target)
        .status()
        .map_err(|error| invalid(&format!("could not start {description}: {error}")))?;
    if !status.success() {
        return Err(invalid(&format!("{description} failed: {status}")).into());
    }
    Ok(())
}

/// Some paths pass every compiler flag, for example `env!("CARGO_MANIFEST_DIR")`
/// or a project with its own remap flags. A file can name such a directory on
/// purpose, so this is only a warning.
fn warn_about_local_paths(root: &Path, staging: &Path, file: &str) -> Result<()> {
    let content = fs::read(staging.join(file))?;
    let home = remap::home_directory();
    for directory in [Some(root), home.as_deref()].into_iter().flatten() {
        // With a separator, so that `/home/a` does not match `/home/ab`.
        let mut prefix = directory.as_os_str().as_encoded_bytes().to_vec();
        prefix.push(std::path::MAIN_SEPARATOR as u8);
        if directory.parent().is_some()
            && content.windows(prefix.len()).any(|window| window == prefix)
        {
            eprintln!(
                "xila-package: warning: {file} contains a path below {}",
                directory.display()
            );
            break;
        }
    }
    Ok(())
}

fn validate_project_path(relative: &str) -> Result<()> {
    if relative.contains(':') || validate_path(relative).is_err() {
        return Err(invalid(&format!("invalid project-relative path: {relative}")).into());
    }
    Ok(())
}

fn project_file(root: &Path, relative: &str) -> Result<PathBuf> {
    validate_project_path(relative)?;
    let path = root
        .join(relative)
        .canonicalize()
        .map_err(|error| invalid(&format!("cannot open project file {relative}: {error}")))?;
    // Build caches can relocate the project's target directory.
    let in_target = relative.starts_with("target/")
        && root
            .join("target")
            .canonicalize()
            .is_ok_and(|target| path.starts_with(target));
    if !(path.starts_with(root) || in_target) || !path.is_file() {
        return Err(invalid(&format!("expected a file inside the project: {relative}")).into());
    }
    Ok(path)
}

fn stage_file(
    root: &Path,
    source: &str,
    staging: &Path,
    destination: &str,
    signing_key: Option<&Path>,
) -> Result<()> {
    copy_package_file(
        &project_file(root, source)?,
        staging,
        destination,
        signing_key,
    )
}

fn copy_package_file(
    source: &Path,
    staging: &Path,
    destination: &str,
    signing_key: Option<&Path>,
) -> Result<()> {
    if signing_key == Some(source) {
        return Err(invalid("a package file cannot be the signing seed").into());
    }
    if destination.contains(':') || validate_path(destination).is_err() {
        return Err(invalid(&format!("invalid bundle path: {destination}")).into());
    }
    let output = staging.join(destination);
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    std::io::copy(&mut fs::File::open(source)?, &mut file)?;
    Ok(())
}

/// Copy the Python files of a library next to the program, where `import` finds them.
///
/// The files directly in `executables/` are programs. A module of one file thus becomes a
/// directory with `__init__.py`, which has the same name for `import`.
fn stage_library(
    root: &Path,
    library: &str,
    staging: &Path,
    signing_key: Option<&Path>,
) -> Result<()> {
    validate_project_path(library)?;
    let failure = |message: &str| invalid(&format!("library {library}: {message}"));
    let file = library.rsplit('/').next().unwrap_or_default();
    let module = file.strip_suffix(".py");
    let name = module.unwrap_or(file);
    if !name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(failure(
            "`import` cannot load this name. Use letters, digits and `_`, without a digit at \
             the start",
        )
        .into());
    }
    let destination = format!("{EXECUTABLES_DIRECTORY}/{name}");
    if staging.join(&destination).exists() {
        return Err(failure("another library has the same name").into());
    }
    if module.is_some() {
        let destination = format!("{destination}/__init__.py");
        return stage_file(root, library, staging, &destination, signing_key);
    }
    let mut found = false;
    let mut directories = vec![library.to_string()];
    while let Some(directory) = directories.pop() {
        let entries =
            fs::read_dir(root.join(&directory)).map_err(|error| failure(&error.to_string()))?;
        for entry in entries {
            let entry = entry?;
            let file = entry.file_name();
            let file = file
                .to_str()
                .ok_or_else(|| failure("a name is not UTF-8"))?;
            let path = format!("{directory}/{file}");
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(path);
                continue;
            }
            if kind.is_symlink() && entry.path().is_dir() {
                return Err(failure(&format!("{path} is a symbolic link to a directory")).into());
            }
            match file.rsplit_once('.') {
                Some((_, "py")) => {
                    let inside = &path[library.len()..];
                    let destination = format!("{destination}{inside}");
                    stage_file(root, &path, staging, &destination, signing_key)?;
                    found |= directory == library;
                }
                Some((_, "so" | "pyd" | "mpy")) => {
                    return Err(failure(&format!(
                        "{path} is compiled, and the interpreter loads only .py files"
                    ))
                    .into());
                }
                _ => {}
            }
        }
    }
    if !found {
        return Err(failure(
            "it has no .py file of its own. List the directory of each library, for example \
             libraries/units",
        )
        .into());
    }
    Ok(())
}

pub fn build(
    project_directory: &Path,
    output: Option<&Path>,
    signing_key: Option<&Path>,
    target: Option<&str>,
    build_system: Option<&str>,
) -> Result<()> {
    let root = project_directory.canonicalize()?;
    let system = BuildSystem::detect(&root, build_system)?;
    let (mut manifest, inputs) = read_metadata(&root, system)?;
    if let Some(target) = target {
        manifest.target = target.into();
    }
    let libraries = inputs.libraries.as_deref().unwrap_or_default();
    let system = match system {
        _ if manifest.target == PYTHON_TARGET => BuildSystem::Python,
        BuildSystem::Python => return Err(invalid(NO_PROJECT).into()),
        _ if !libraries.is_empty() => {
            return Err(invalid("only a Python project has libraries").into());
        }
        system => system,
    };
    let developer_manifest = encode_developer(&manifest)
        .map_err(|error| manifest_error("invalid project package metadata", error))?;

    let artifact = inputs
        .artifact
        .as_deref()
        .ok_or_else(|| invalid("project package metadata requires an artifact path"))?
        .replace("{target}", &manifest.target);
    let filename = artifact.rsplit('/').next().unwrap_or_default();
    let executable = format!("{EXECUTABLES_DIRECTORY}/{filename}");

    let shortcuts = inputs.shortcuts.as_deref().unwrap_or_default();
    crate::shortcut::validate_paths(shortcuts.iter().map(String::as_str))?;
    let resources = inputs.resources.as_deref().unwrap_or_default();
    if resources.iter().any(|path| path.starts_with("shortcuts/")) {
        return Err(invalid("declare shortcut files in shortcuts, not resources").into());
    }

    let target_directory = root.join("target");
    fs::create_dir_all(&target_directory)?;
    let staging_root = target_directory.canonicalize()?.join("xila-package");
    fs::create_dir_all(&staging_root)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(staging_root.join("project.lock"))?;
    lock.lock()?;

    let default_output = root
        .join("target")
        .join(format!("{}-{}.xpk", manifest.name, manifest.version));
    let output = output.unwrap_or(&default_output);
    if output
        .extension()
        .is_none_or(|extension| extension != "xpk")
    {
        return Err(invalid("package output must have an .xpk extension").into());
    }
    if fs::symlink_metadata(output).is_ok() {
        return Err(invalid("destination already exists; refusing to overwrite").into());
    }
    let output_parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let signing_key = signing_key.map(Path::canonicalize).transpose()?;
    let signing_key = signing_key.as_deref();

    let artifact = system.compile(&root, &manifest.target, &inputs, &artifact)?;

    let staging = tempfile::tempdir_in(staging_root)?;
    let source = staging.path().join("source");
    fs::create_dir(&source)?;
    fs::write(source.join(DEVELOPER_MANIFEST_FILENAME), developer_manifest)?;
    copy_package_file(&artifact, &source, &executable, signing_key)?;
    for path in shortcuts {
        crate::safe_file(&root, path)?;
        stage_file(&root, path, &source, path, signing_key)?;
    }
    for path in resources {
        stage_file(&root, path, &source, path, signing_key)?;
    }
    for path in [&executable].into_iter().chain(shortcuts).chain(resources) {
        warn_about_local_paths(&root, &source, path)?;
    }
    for library in libraries {
        stage_library(&root, library, &source, signing_key)?;
    }

    let bundle = staging.path().join("package.app");
    bundle::build(&source, &bundle, signing_key)?;
    let public_key = signing_key
        .map(|seed| -> Result<_> {
            let path = staging.path().join("public.key");
            key::public(seed, &path)?;
            Ok(path)
        })
        .transpose()?;
    bundle::verify(&bundle, public_key.as_deref())?;

    // Publish from the destination filesystem. A concurrent build cannot overwrite a package.
    let archive_directory = tempfile::tempdir_in(output_parent)?;
    let archive = archive_directory.path().join("package.xpk");
    bundle::archive(&bundle, &archive)?;
    tempfile::TempPath::try_from_path(archive)?.persist_noclobber(output)?;
    println!("{}", output.display());
    Ok(())
}
