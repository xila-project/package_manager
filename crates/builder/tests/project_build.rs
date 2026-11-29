// The C fixtures use Make and CMake with a Unix-style compiler.
#![cfg(unix)]

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use tempfile::TempDir;
use xila_package_manifest::SIGNATURE_PATH;

fn copy_fixture(fixture: &str, output: &Path) {
    fn copy_tree(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let destination = destination.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &destination);
            } else {
                fs::copy(entry.path(), destination).unwrap();
            }
        }
    }

    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/project-build")
            .join(fixture),
        output,
    );
}

fn package(directory: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xila-package"))
        .current_dir(directory)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .args(arguments)
        .output()
        .unwrap()
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn default_archive(project: &Path) -> Vec<u8> {
    fs::read(project.join("target/example.xila.greeting-1.2.3.xpk")).unwrap()
}

#[test]
fn cargo_builds_and_signs_the_declared_artifact_and_shortcut() {
    let directory = TempDir::new().unwrap();
    let project = directory.path().join("project with spaces");
    copy_fixture("cargo", &project);
    let target_directory = directory.path().join("external target");
    fs::create_dir(&target_directory).unwrap();
    std::os::unix::fs::symlink(&target_directory, project.join("target")).unwrap();
    let compiler = Command::new("rustc").arg("-vV").output().unwrap();
    let version = String::from_utf8(compiler.stdout).unwrap();
    let target = version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .unwrap();
    success(package(
        directory.path(),
        &["key", "generate", "private.seed", "public.key"],
    ));
    success(package(
        directory.path(),
        &[
            "build",
            "project with spaces",
            "--target",
            target,
            "--signing-key",
            "private.seed",
        ],
    ));

    let archive = default_archive(&project);
    let key = fs::read(directory.path().join("public.key")).unwrap();
    let key = xila_package_verification::PublicKey::from_bytes(key.as_slice().try_into().unwrap())
        .unwrap();
    let manifest = xila_package_reader::verify_signed(&archive, &key).unwrap();
    assert_eq!(manifest.target, target);
    assert_eq!(manifest.name, "example.xila.greeting");
    assert_eq!(manifest.version, "1.2.3");
    assert_eq!(
        manifest
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        [
            "executables/greeting",
            "resources/icon.txt",
            "shortcut.json"
        ]
    );
    assert!(!project.join("xila-package.json").exists());
}

fn toolchain_available(build_system: &str) -> bool {
    let available = [build_system, "cc"].iter().all(|program| {
        Command::new(program)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    });
    if !available {
        assert!(
            std::env::var_os("XILA_REQUIRE_C_TOOLCHAIN").is_none(),
            "{build_system} and cc must be installed"
        );
        eprintln!("Skipping fixture because {build_system} or cc is unavailable");
    }
    available
}

#[test]
fn make_builds_an_unsigned_package() {
    if !toolchain_available("make") {
        return;
    }
    let directory = TempDir::new().unwrap();
    copy_fixture("c-make", directory.path());
    success(package(directory.path(), &["build", "."]));
    let archive = default_archive(directory.path());
    let manifest = xila_package_reader::inspect_unsigned(&archive).unwrap();
    assert_eq!(manifest.target, "x86_64-unknown-linux-gnu");
    assert_eq!(manifest.files[0].path, "executables/greeting");
    assert_eq!(manifest.files[0].sha256.len(), 64);
    assert!(
        !archive
            .windows(SIGNATURE_PATH.len())
            .any(|window| window == SIGNATURE_PATH.as_bytes())
    );
}

#[test]
fn cmake_override_uses_the_requested_output_and_preserves_it() {
    if !toolchain_available("cmake") {
        return;
    }
    let directory = TempDir::new().unwrap();
    copy_fixture("c-cmake", directory.path());
    fs::write(directory.path().join("Makefile"), "all:\n\tfalse\n").unwrap();
    let arguments = [
        "build",
        ".",
        "--build-system",
        "cmake",
        "--output",
        "greeting.xpk",
    ];
    success(package(directory.path(), &arguments));
    let output = directory.path().join("greeting.xpk");
    let original = fs::read(&output).unwrap();
    let manifest = xila_package_reader::inspect_unsigned(&original).unwrap();
    assert_eq!(manifest.files[0].path, "executables/greeting");
    assert!(!package(directory.path(), &arguments).status.success());
    assert_eq!(fs::read(output).unwrap(), original);
}

#[test]
fn failed_make_does_not_publish_an_archive() {
    if !toolchain_available("make") {
        return;
    }
    let directory = TempDir::new().unwrap();
    copy_fixture("c-make", directory.path());
    fs::write(directory.path().join("Makefile"), "all:\n\tfalse\n").unwrap();
    let result = package(
        directory.path(),
        &["build", ".", "--output", "greeting.xpk"],
    );
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("make failed"));
    assert!(!directory.path().join("greeting.xpk").exists());
}
