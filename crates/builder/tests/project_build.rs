// The C fixtures use Make and CMake with a Unix-style compiler.
#![cfg(unix)]

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use xila_package_manifest::SIGNATURE_PATH;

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

fn copy_fixture(fixture: &str, output: &Path) {
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/project-build")
            .join(fixture),
        output,
    );
}

fn package_command(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xila-package"));
    command
        .current_dir(directory)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR");
    command
}

fn package(directory: &Path, arguments: &[&str]) -> Output {
    package_command(directory).args(arguments).output().unwrap()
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

fn host_target() -> String {
    let compiler = Command::new("rustc").arg("-vV").output().unwrap();
    let version = String::from_utf8(compiler.stdout).unwrap();
    version
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .unwrap()
        .into()
}

#[test]
fn cargo_builds_and_signs_the_declared_artifact_and_shortcuts() {
    let directory = TempDir::new().unwrap();
    let project = directory.path().join("project with spaces");
    copy_fixture("cargo", &project);
    let target_directory = directory.path().join("external target");
    fs::create_dir(&target_directory).unwrap();
    std::os::unix::fs::symlink(&target_directory, project.join("target")).unwrap();
    let target = host_target();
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
            &target,
            "--signing-key",
            "private.seed",
        ],
    ));

    let archive = default_archive(&project);
    let key = fs::read(directory.path().join("public.key")).unwrap();
    let key = xila_package_verification::SuitePublicKey::from_bytes(&key).unwrap();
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
            "shortcuts/alternate.json",
            "shortcuts/main.json"
        ]
    );
    assert!(!project.join("xila-package.json").exists());
}

fn copy_python_example(output: &Path) {
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/python"),
        output,
    );
}

#[test]
fn python_packages_and_publishes_an_application_with_its_libraries() {
    let directory = TempDir::new().unwrap();
    let path = directory.path();
    let project = path.join("project");
    copy_python_example(&project);
    // A library of one file, and files that the package does not need.
    fs::write(project.join("libraries/clock.py"), "TICK = 1\n").unwrap();
    fs::write(project.join("libraries/units/README.md"), "text").unwrap();
    // Python projects often have a Makefile for other work.
    fs::write(project.join("Makefile"), "all:\n\tfalse\n").unwrap();
    let manifest = project.join("xila-package.json");
    let text = fs::read_to_string(&manifest).unwrap();
    let library = r#""libraries/units""#;
    let changed = text.replace(library, &format!(r#"{library}, "libraries/clock.py""#));
    assert_ne!(text, changed);
    fs::write(&manifest, changed).unwrap();

    success(package(path, &["key", "generate", "seed", "key"]));
    success(package(
        path,
        &[
            "build",
            "project",
            "--output",
            "a.xpk",
            "--signing-key",
            "seed",
        ],
    ));
    let key = fs::read(path.join("key")).unwrap();
    let key = xila_package_verification::SuitePublicKey::from_bytes(&key).unwrap();
    let archive = fs::read(path.join("a.xpk")).unwrap();
    let manifest = xila_package_reader::verify_signed(&archive, &key).unwrap();
    assert_eq!(manifest.target, "micropython");
    let files: Vec<_> = manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        files,
        [
            "executables/clock/__init__.py",
            "executables/temperature.py",
            "executables/units/__init__.py",
            "executables/units/temperature.py",
            "shortcuts/main.json"
        ]
    );

    let url = "https://example.com/a.xpk";
    success(package(
        path,
        &["registry", "entry", "a.xpk", "key", url, "entry.json"],
    ));
    success(package(
        path,
        &["registry", "verify", "entry.json", "a.xpk"],
    ));
}

#[test]
fn python_refuses_a_library_that_the_interpreter_cannot_load() {
    let directory = TempDir::new().unwrap();
    let project = directory.path();
    copy_python_example(project);
    fs::create_dir(project.join("libraries/empty")).unwrap();
    fs::create_dir_all(project.join("other/compiled")).unwrap();
    fs::write(project.join("other/compiled/fast.so"), "").unwrap();
    fs::write(project.join("other/units.py"), "").unwrap();
    let path = project.join("xila-package.json");
    let text = fs::read_to_string(&path).unwrap();
    for (from, to, message) in [
        ("libraries/units", "libraries/empty", "it has no .py file"),
        ("libraries/units", "libraries", "List the directory of each"),
        (
            "libraries/units",
            "libraries/python-units",
            "`import` cannot load",
        ),
        (
            r#""libraries/units""#,
            r#""libraries/units", "other/units.py""#,
            "another library has the same name",
        ),
        ("libraries/units", "other/compiled", "is compiled"),
        (
            "libraries/units",
            "libraries/missing",
            "library libraries/missing",
        ),
        (
            "libraries/units",
            "../units",
            "invalid project-relative path",
        ),
        (
            "micropython",
            "wasm32-wasip1",
            "with the target micropython",
        ),
    ] {
        let changed = text.replace(from, to);
        assert_ne!(changed, text);
        fs::write(&path, changed).unwrap();
        let output = package(project, &["build", ".", "--output", "a.xpk"]);
        assert!(!output.status.success(), "{to}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(message), "{to}: {error}");
        assert!(!project.join("a.xpk").exists());
    }
}

/// The builder does not follow the link, so the package would miss the files behind it.
#[cfg(unix)]
#[test]
fn python_refuses_a_link_to_a_directory_in_a_library() {
    use std::os::unix::fs::symlink;

    let directory = TempDir::new().unwrap();
    let project = directory.path();
    copy_python_example(project);
    fs::create_dir(project.join("shared")).unwrap();
    symlink("../../shared", project.join("libraries/units/shared")).unwrap();
    let output = package(project, &["build", ".", "--output", "a.xpk"]);
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    let expected = "libraries/units/shared is a symbolic link to a directory";
    assert!(error.contains(expected), "{error}");
}

#[test]
fn cargo_uses_the_current_artifact_and_the_project_configuration() {
    let directory = TempDir::new().unwrap();
    let project = directory.path().join("native project");
    copy_fixture("cargo", &project);
    let target = host_target();
    let stale = project.join(format!("target/{target}/release/greeting"));
    fs::create_dir_all(stale.parent().unwrap()).unwrap();
    fs::write(&stale, b"stale executable").unwrap();

    let manifest = project.join("Cargo.toml");
    let metadata = fs::read_to_string(&manifest).unwrap();
    fs::write(
        manifest,
        metadata.replace(
            "features = [\"greeting\"]",
            "features = [\"greeting\"]\ncargo_configuration = \".cargo/guest.toml\"",
        ),
    )
    .unwrap();
    fs::create_dir(project.join(".cargo")).unwrap();
    fs::write(
        project.join(".cargo/guest.toml"),
        format!("[target.{target}]\nrustflags = [\"--cfg=package_guest\"]\n"),
    )
    .unwrap();
    fs::write(
        project.join("src/main.rs"),
        r#"
#[cfg(not(package_guest))]
compile_error!("the guest Cargo configuration is required");

mod note;

fn main() {
    println!("current executable from the guest configuration");
}
"#,
    )
    .unwrap();

    let external_target = directory.path().join("external target");
    success(
        package_command(directory.path())
            .env("CARGO_TARGET_DIR", &external_target)
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args(["build", "native project", "--target", &target])
            .output()
            .unwrap(),
    );
    // The compiler flag probe uses the target directory of the project.
    assert!(external_target.join("xila-package/probe").is_dir());
    assert!(!project.join("target/xila-package/probe").exists());
    let executable = fs::read(external_target.join(format!("{target}/release/greeting"))).unwrap();
    let archive = default_archive(&project);
    let manifest = xila_package_reader::inspect_unsigned(&archive).unwrap();
    let packaged = manifest
        .files
        .iter()
        .find(|file| file.path == "executables/greeting")
        .unwrap();
    let digest: String = Sha256::digest(executable)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(packaged.sha256, digest);
}

#[test]
fn cargo_keeps_project_flags_and_removes_local_paths() {
    let target = host_target();
    let flag = "\"--cfg=project_flag\"";
    // A project with its own remap flag keeps full control of the paths.
    let remapped = format!("{flag}, \"--remap-path-prefix=/nowhere=/elsewhere\"");
    for (section, flags, keeps_local_paths, environment) in [
        ("build".to_owned(), flag, false, None),
        (format!("target.{target}"), flag, false, None),
        ("build".to_owned(), remapped.as_str(), true, None),
        // `RUSTFLAGS` replaces the flags of the configuration.
        ("build".to_owned(), "", false, Some("--cfg=project_flag")),
    ] {
        let directory = TempDir::new().unwrap();
        let project = directory.path().join("project");
        copy_fixture("cargo", &project);
        fs::create_dir(project.join(".cargo")).unwrap();
        fs::write(
            project.join(".cargo/config.toml"),
            format!("[{section}]\nrustflags = [{flags}]\n"),
        )
        .unwrap();

        // A path dependency outside the project has absolute source paths.
        let library = directory.path().join("library");
        fs::create_dir_all(library.join("src")).unwrap();
        fs::write(
            library.join("Cargo.toml"),
            "[package]\nname = \"location\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(
            library.join("src/lib.rs"),
            "pub fn location() -> &'static str { file!() }\n",
        )
        .unwrap();
        let manifest = project.join("Cargo.toml");
        let metadata = fs::read_to_string(&manifest).unwrap();
        fs::write(
            manifest,
            format!("{metadata}\n[dependencies]\nlocation = {{ path = \"../library\" }}\n"),
        )
        .unwrap();
        fs::write(
            project.join("src/main.rs"),
            r#"
#[cfg(not(project_flag))]
compile_error!("the project flags are required");

mod note;

fn main() {
    println!("{} {}", location::location(), file!());
}
"#,
        )
        .unwrap();

        let mut command = package_command(&project);
        command
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args(["build", ".", "--target", &target]);
        if let Some(flags) = environment {
            command.env("RUSTFLAGS", flags);
        }
        success(command.output().unwrap());
        let executable =
            fs::read(project.join(format!("target/{target}/release/greeting"))).unwrap();
        let contains = |text: &str| {
            executable
                .windows(text.len())
                .any(|window| window == text.as_bytes())
        };
        // The Linux linker adds no path of its own to a stripped release build.
        let local = directory.path().canonicalize().unwrap().join("library");
        assert_eq!(
            contains(local.to_str().unwrap()),
            keeps_local_paths,
            "{section}"
        );
        assert_eq!(
            contains("location-0.1.0/src/lib.rs"),
            !keeps_local_paths,
            "{section}"
        );
    }
}

/// The build script compiles C code as the `cc` crate does, without the crate:
/// the test must not need the network.
const C_BUILD_SCRIPT: &str = r#"
use std::{env, process::Command};

fn main() {
    let target = env::var("TARGET").unwrap().replace(['-', '.'], "_");
    let flags = env::var(format!("CFLAGS_{target}")).unwrap();
    let source = format!("{}/location.c", env::var("CARGO_MANIFEST_DIR").unwrap());
    let output = env::var("OUT_DIR").unwrap();
    let run = |program: &str, arguments: Vec<&str>| {
        assert!(Command::new(program).args(arguments).status().unwrap().success());
    };
    let object = format!("{output}/location.o");
    let mut arguments: Vec<_> = flags.split_ascii_whitespace().collect();
    arguments.extend(["-fPIC", "-c", &source, "-o", &object]);
    run("cc", arguments);
    run("ar", vec!["crs", &format!("{output}/liblocation.a"), &object]);
    println!("cargo::rustc-link-search={output}");
    println!("cargo::rustc-link-lib=static=location");
}
"#;

#[test]
fn cargo_removes_local_paths_from_c_code_and_debug_information() {
    if !toolchain_available("ar") {
        return;
    }
    let target = host_target();
    let directory = TempDir::new().unwrap();
    let project = directory.path().canonicalize().unwrap().join("project");
    copy_fixture("cargo", &project);
    let manifest = project.join("Cargo.toml");
    let metadata = fs::read_to_string(&manifest).unwrap();
    fs::write(
        manifest,
        format!("{metadata}\n[profile.release]\ndebug = true\n"),
    )
    .unwrap();
    // A flag of the project must stay.
    fs::create_dir(project.join(".cargo")).unwrap();
    let variable = format!("CFLAGS_{}", target.replace(['-', '.'], "_"));
    fs::write(
        project.join(".cargo/config.toml"),
        format!("[env]\n{variable} = \"-DPROJECT_FLAG\"\n"),
    )
    .unwrap();
    fs::write(project.join("build.rs"), C_BUILD_SCRIPT).unwrap();
    fs::write(
        project.join("location.c"),
        "#ifndef PROJECT_FLAG\n#error \"the project flags are required\"\n#endif\n\
         const char *location(void) { return __FILE__; }\n",
    )
    .unwrap();
    fs::write(
        project.join("src/main.rs"),
        r#"
mod note;

unsafe extern "C" {
    fn location() -> *const core::ffi::c_char;
}

fn main() {
    let location = unsafe { core::ffi::CStr::from_ptr(location()) };
    println!("{location:?}");
}
"#,
    )
    .unwrap();

    let output = package_command(&project)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .args(["build", ".", "--target", &target])
        .output()
        .unwrap();
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    success(output);
    assert!(!errors.contains("contains a path below"), "{errors}");
    let executable = fs::read(project.join(format!("target/{target}/release/greeting"))).unwrap();
    let contains = |text: &str| {
        executable
            .windows(text.len())
            .any(|window| window == text.as_bytes())
    };
    // Clang removes a leading `./`, GCC keeps it.
    assert!(contains("location.c"));
    assert!(!contains(project.to_str().unwrap()));
}

#[test]
fn cargo_leaves_the_c_flags_of_some_projects_alone() {
    let target = host_target();
    let variable = format!("CFLAGS_{}", target.replace(['-', '.'], "_"));
    for (cc_version, configuration, sets_flags) in [
        ("1.2.15", "", true),
        // This version ignores `CFLAGS` if the builder sets `CFLAGS_<target>`.
        ("1.2.14", "", false),
        // The project maps the paths itself.
        (
            "1.2.15",
            "[env]\nCFLAGS = \"-ffile-prefix-map=/nowhere=/elsewhere\"\n",
            false,
        ),
    ] {
        let directory = TempDir::new().unwrap();
        let project = directory.path().join("project");
        copy_fixture("cargo", &project);
        // A local package with the name and the version of the `cc` crate.
        let library = directory.path().join("cc");
        fs::create_dir_all(library.join("src")).unwrap();
        fs::write(
            library.join("Cargo.toml"),
            format!("[package]\nname = \"cc\"\nversion = \"{cc_version}\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        fs::write(library.join("src/lib.rs"), "").unwrap();
        let manifest = project.join("Cargo.toml");
        let metadata = fs::read_to_string(&manifest).unwrap();
        fs::write(
            manifest,
            format!("{metadata}\n[build-dependencies]\ncc = {{ path = \"../cc\" }}\n"),
        )
        .unwrap();
        fs::create_dir(project.join(".cargo")).unwrap();
        fs::write(project.join(".cargo/config.toml"), configuration).unwrap();
        fs::write(
            project.join("build.rs"),
            format!(
                "use cc as _;\nfn main() {{ std::fs::write(\"c-flags\", \
                 std::env::var(\"{variable}\").unwrap_or_default()).unwrap(); }}\n"
            ),
        )
        .unwrap();

        success(
            package_command(&project)
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove(&variable)
                .args(["build", ".", "--target", &target])
                .output()
                .unwrap(),
        );
        let flags = fs::read_to_string(project.join("c-flags")).unwrap();
        assert_eq!(
            flags.contains("-ffile-prefix-map="),
            sets_flags,
            "{cc_version} {configuration}: {flags}"
        );
    }
}

#[test]
fn warns_about_a_local_path_that_no_flag_removes() {
    let directory = TempDir::new().unwrap();
    let project = directory.path().canonicalize().unwrap().join("project");
    copy_fixture("cargo", &project);
    fs::write(
        project.join("src/main.rs"),
        "mod note;\nfn main() { println!(\"{}/data\", env!(\"CARGO_MANIFEST_DIR\")); \
         println!(\"{}\", concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/data\")); }\n",
    )
    .unwrap();

    let output = package(&project, &["build", ".", "--target", &host_target()]);
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    success(output);
    assert!(
        errors.contains("warning: executables/greeting contains a path below"),
        "{errors}"
    );
}

#[test]
fn cargo_reports_a_failing_compiler_flag_probe() {
    let directory = TempDir::new().unwrap();
    copy_fixture("cargo", directory.path());
    let output = package(
        directory.path(),
        &["build", ".", "--target", "no-such-target"],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("compiler flag probe failed"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn rejects_a_staged_file_outside_the_project() {
    let directory = TempDir::new().unwrap();
    let project = directory.path().join("project");
    copy_fixture("cargo", &project);
    let external_icon = directory.path().join("external-icon.txt");
    fs::write(&external_icon, b"external icon").unwrap();
    let icon = project.join("resources/icon.txt");
    fs::remove_file(&icon).unwrap();
    std::os::unix::fs::symlink(external_icon, icon).unwrap();

    let output = package(&project, &["build", ".", "--target", &host_target()]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("expected a file inside the project: resources/icon.txt")
    );
    assert!(
        !project
            .join("target/example.xila.greeting-1.2.3.xpk")
            .exists()
    );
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
    assert_eq!(manifest.files.len(), 1);
    assert!(
        !archive
            .windows(SIGNATURE_PATH.len())
            .any(|window| window == SIGNATURE_PATH.as_bytes())
    );
}

#[test]
fn refuses_a_program_for_another_machine() {
    if !toolchain_available("make") {
        return;
    }
    let directory = TempDir::new().unwrap();
    copy_fixture("c-make", directory.path());
    let target = "riscv32imac-unknown-none-elf";
    let output = package(directory.path(), &["build", ".", "--target", target]);
    assert!(!output.status.success());
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        errors.contains("executables/greeting: found an ELF file for 64-bit"),
        "{errors}"
    );
    assert!(errors.contains(target), "{errors}");
    assert!(
        !directory
            .path()
            .join("target/example.xila.greeting-1.2.3.xpk")
            .exists()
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
fn c_builds_remove_local_paths() {
    for (build_system, fixture) in [("make", "c-make"), ("cmake", "c-cmake")] {
        if !toolchain_available(build_system) {
            continue;
        }
        let directory = TempDir::new().unwrap();
        let home = directory.path().canonicalize().unwrap();
        // The characters need quotes in a shell command and in Make.
        let project = home.join("a $project's copy");
        copy_fixture(fixture, &project);
        // A header of a toolchain or library in the home directory.
        let library = home.join("library");
        fs::create_dir(&library).unwrap();
        fs::write(
            library.join("location.h"),
            "static const char *library_location(void) { return __FILE__; }\n",
        )
        .unwrap();
        fs::write(
            project.join("main.c"),
            "#include <stdio.h>\n#include \"location.h\"\n#include \"note.h\"\n\
             int main(void) { puts(__FILE__); puts(library_location()); return 0; }\n",
        )
        .unwrap();
        if build_system == "make" {
            fs::write(
                project.join("Makefile"),
                "all:\n\tmkdir -p target\n\
                 \t$(CC) $(CPPFLAGS) -I\"$$HOME/library\" \"$$PWD/main.c\" -o target/greeting\n",
            )
            .unwrap();
        } else {
            let lists = project.join("CMakeLists.txt");
            let content = fs::read_to_string(&lists).unwrap();
            fs::write(
                lists,
                format!("{content}target_include_directories(greeting PRIVATE \"$ENV{{HOME}}/library\")\n"),
            )
            .unwrap();
        }

        success(
            package_command(&project)
                .env("HOME", &home)
                .args(["build", ".", "--output", "greeting.xpk"])
                .output()
                .unwrap(),
        );
        let artifact = if build_system == "make" {
            "target/greeting"
        } else {
            "target/xila-package/cmake/x86_64-unknown-linux-gnu/greeting"
        };
        let executable = fs::read(project.join(artifact)).unwrap();
        let contains = |text: &str| {
            executable
                .windows(text.len())
                .any(|window| window == text.as_bytes())
        };
        assert!(!contains(home.to_str().unwrap()), "{build_system}");
        assert!(contains("~/library/location.h"), "{build_system}");
    }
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

#[test]
fn cmake_reconfigures_after_the_sdk_current_link_moves() {
    if !toolchain_available("cmake") {
        return;
    }
    let directory = TempDir::new().unwrap();
    let project = directory.path();
    copy_fixture("c-cmake", project);
    let sdk = project.join("sdk");
    let old = sdk.join("old");
    let new = sdk.join("new");
    fs::create_dir_all(&old).unwrap();
    fs::create_dir_all(&new).unwrap();
    fs::copy(project.join("toolchain.cmake"), new.join("toolchain.cmake")).unwrap();
    fs::rename(project.join("toolchain.cmake"), old.join("toolchain.cmake")).unwrap();
    let current = sdk.join("current");
    std::os::unix::fs::symlink("old", &current).unwrap();
    std::os::unix::fs::symlink(
        "sdk/current/toolchain.cmake",
        project.join("toolchain.cmake"),
    )
    .unwrap();

    success(package(project, &["build", ".", "--output", "first.xpk"]));
    fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink("new", &current).unwrap();
    fs::remove_file(old.join("toolchain.cmake")).unwrap();

    success(package(project, &["build", ".", "--output", "second.xpk"]));
    let archive = fs::read(project.join("second.xpk")).unwrap();
    xila_package_reader::inspect_unsigned(&archive).unwrap();
}

#[test]
fn cmake_reconfigures_after_the_toolchain_setting_is_removed() {
    if !toolchain_available("cmake") {
        return;
    }
    let directory = TempDir::new().unwrap();
    let project = directory.path();
    copy_fixture("c-cmake", project);
    success(package(project, &["build", ".", "--output", "first.xpk"]));

    let manifest_path = project.join("xila-package.json");
    let manifest = fs::read_to_string(&manifest_path).unwrap();
    let without_toolchain = manifest.replace(",\n    \"cmake_toolchain\": \"toolchain.cmake\"", "");
    assert_ne!(manifest, without_toolchain);
    fs::write(&manifest_path, without_toolchain).unwrap();
    fs::remove_file(project.join("toolchain.cmake")).unwrap();
    // The fixture refuses to configure without its toolchain; drop that check.
    let lists_path = project.join("CMakeLists.txt");
    let lists = fs::read_to_string(&lists_path).unwrap();
    let without_check = lists.replace(
        "if(NOT GREETING_TOOLCHAIN)\n  message(FATAL_ERROR \"The fixture toolchain file is required.\")\nendif()\n",
        "",
    );
    assert_ne!(lists, without_check);
    fs::write(&lists_path, without_check).unwrap();

    success(package(project, &["build", ".", "--output", "second.xpk"]));
    let archive = fs::read(project.join("second.xpk")).unwrap();
    xila_package_reader::inspect_unsigned(&archive).unwrap();
}

#[test]
fn cmake_keeps_its_cache_without_a_toolchain_setting() {
    if !toolchain_available("cmake") {
        return;
    }
    let directory = TempDir::new().unwrap();
    let project = directory.path();
    copy_fixture("c-cmake", project);
    let manifest_path = project.join("xila-package.json");
    let manifest = fs::read_to_string(&manifest_path).unwrap();
    fs::write(
        &manifest_path,
        manifest.replace(",\n    \"cmake_toolchain\": \"toolchain.cmake\"", ""),
    )
    .unwrap();
    // The project selects its own toolchain in the CMake cache, not through
    // the builder. A cache variable set before project() works from CMake 3.20,
    // the fixture minimum; the CMAKE_TOOLCHAIN_FILE environment variable needs
    // 3.21.
    let lists_path = project.join("CMakeLists.txt");
    let lists = fs::read_to_string(&lists_path).unwrap();
    let with_toolchain = lists.replace(
        "project(greeting LANGUAGES C)",
        "set(CMAKE_TOOLCHAIN_FILE \"${CMAKE_SOURCE_DIR}/toolchain.cmake\" CACHE FILEPATH \"\")\nproject(greeting LANGUAGES C)",
    );
    assert_ne!(lists, with_toolchain);
    fs::write(&lists_path, with_toolchain).unwrap();
    let build = |output: &str| success(package(project, &["build", ".", "--output", output]));
    build("first.xpk");
    // The builder removes CMakeFiles when it clears the cache; CMake keeps
    // unknown files there.
    let sentinel =
        project.join("target/xila-package/cmake/x86_64-unknown-linux-gnu/CMakeFiles/kept");
    fs::write(&sentinel, "").unwrap();
    build("second.xpk");
    assert!(sentinel.exists(), "the CMake cache was cleared");
}

#[test]
fn project_rejects_colliding_and_outside_shortcut_paths() {
    let directory = TempDir::new().unwrap();
    let project = directory.path();
    copy_fixture("cargo", project);
    let metadata_path = project.join("Cargo.toml");
    let metadata = fs::read_to_string(&metadata_path).unwrap();
    for (paths, message) in [
        (
            r#"["shortcuts/main.json", "shortcuts/main.json"]"#,
            "duplicate shortcut filename",
        ),
        (
            r#"["shortcuts/main.json", "shortcuts/Main.json"]"#,
            "duplicate shortcut filename",
        ),
        (
            r#"["shortcuts/../launcher.json"]"#,
            "expected shortcuts/<name>.json",
        ),
        (
            r#"["shortcuts/subdirectory/main.json"]"#,
            "expected shortcuts/<name>.json",
        ),
        (
            r#"["/shortcuts/main.json"]"#,
            "expected shortcuts/<name>.json",
        ),
    ] {
        let changed = metadata.replace(
            r#"["shortcuts/main.json", "shortcuts/alternate.json"]"#,
            paths,
        );
        fs::write(&metadata_path, changed).unwrap();
        let output = package(project, &["build", "."]);
        assert!(!output.status.success(), "{paths}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(message), "{paths}: {error}");
        assert!(!project.join("target").exists());
    }
}
