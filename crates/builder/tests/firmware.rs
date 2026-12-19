#![cfg(feature = "firmware-update")]

use std::{fs, path::Path, process::Command};
use tempfile::tempdir;
use xila_firmware_manifest::{BODY_LENGTH, MANIFEST_LENGTH};

fn run(directory: &Path, arguments: &[&str], success: bool) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_xila-package"))
        .current_dir(directory)
        .args(arguments)
        .output()
        .unwrap();
    assert_eq!(
        output.status.success(),
        success,
        "{arguments:?} {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn keys(directory: &Path) {
    let mut table = vec![0xFF; 3072];
    table[..4].copy_from_slice(&[0xAA, 0x50, 0x00, 0x10]);
    fs::write(directory.join("partition-table.bin"), &table).unwrap();
    table[3] = 0x11;
    fs::write(directory.join("other-partition-table.bin"), &table).unwrap();
    fs::create_dir(directory.join("firmware-keys")).unwrap();
    for (seed, public) in [
        ("root.seed", "root.pub"),
        ("repository.seed", "repository.pub"),
        ("firmware.seed", "firmware-keys/release.pub"),
    ] {
        run(directory, &["key", "generate", seed, public], true);
    }
    run(
        directory,
        &[
            "registry",
            "root",
            "root.seed",
            "root",
            "repository.pub",
            "repository",
            "4",
            "root.json",
            "--firmware-keys",
            "firmware-keys",
        ],
        true,
    );
}

const CREATE: &[&str] = &[
    "firmware",
    "create",
    "application.bin",
    "unsigned.xfu",
    "--board",
    "wt32-sc01-plus",
    "--partition-table",
    "partition-table.bin",
    "--xila-version",
    "0.1.3",
    "--security-version",
    "7",
];
const SIGN: &[&str] = &[
    "firmware",
    "sign",
    "unsigned.xfu",
    "signed.xfu",
    "--signing-key",
    "firmware.seed",
];
const VERIFY: &[&str] = &[
    "firmware",
    "verify",
    "signed.xfu",
    "--root",
    "root.json",
    "--root-public-key",
    "root.pub",
    "--minimum-root-version",
    "4",
    "--board",
    "wt32-sc01-plus",
    "--partition-table",
    "partition-table.bin",
    "--minimum-security-version",
    "7",
    "--slot-size",
    "6291456",
];

#[test]
fn round_trip_and_device_policy() {
    let directory = tempdir().unwrap();
    let path = directory.path();
    keys(path);
    let image = vec![0x47; 8193];
    fs::write(path.join("application.bin"), &image).unwrap();
    run(path, CREATE, true);
    run(path, CREATE, false);
    let unsigned = fs::read(path.join("unsigned.xfu")).unwrap();
    assert_eq!(unsigned.len(), MANIFEST_LENGTH + image.len());
    assert!(
        unsigned[BODY_LENGTH..MANIFEST_LENGTH]
            .iter()
            .all(|&byte| byte == 0)
    );
    let fields = run(path, &["firmware", "inspect", "unsigned.xfu"], true);
    for expected in [
        "unsigned",
        "wt32-sc01-plus",
        "Partition table SHA-256",
        "0.1.3",
        "Security version 7",
        "8193 bytes",
        "SHA-256",
    ] {
        assert!(fields.contains(expected), "{fields}");
    }
    run(path, SIGN, true);
    run(path, SIGN, false);
    assert!(run(path, &["firmware", "inspect", "signed.xfu"], true).contains("unverified"));
    run(path, VERIFY, true);
    let mut extract = VERIFY.to_vec();
    extract.extend(["--output", "verified.bin"]);
    run(path, &extract, true);
    run(path, &extract, false);
    assert_eq!(fs::read(path.join("verified.bin")).unwrap(), image);
    for (option, wrong) in [
        ("--board", "wt32-sc01"),
        ("--root-public-key", "repository.pub"),
        ("--partition-table", "other-partition-table.bin"),
        ("--partition-table", "missing-partition-table.bin"),
        ("--minimum-security-version", "8"),
        ("--minimum-root-version", "5"),
        ("--slot-size", "8192"),
    ] {
        let mut arguments = VERIFY.to_vec();
        let index = arguments.iter().position(|&value| value == option).unwrap();
        arguments[index + 1] = wrong;
        run(path, &arguments, false);
    }
    let signed = fs::read(path.join("signed.xfu")).unwrap();
    for index in [0, 52, BODY_LENGTH, MANIFEST_LENGTH, signed.len() - 1] {
        let mut changed = signed.clone();
        changed[index] ^= 1;
        fs::write(path.join("signed.xfu"), changed).unwrap();
        let mut arguments = VERIFY.to_vec();
        arguments.extend(["--output", "bad.bin"]);
        run(path, &arguments, false);
        assert!(!path.join("bad.bin").exists());
    }
    for bad in [
        unsigned,
        signed[..100].to_vec(),
        signed[..signed.len() - 1].to_vec(),
        [signed.as_slice(), &[0]].concat(),
    ] {
        fs::write(path.join("signed.xfu"), bad).unwrap();
        run(path, VERIFY, false);
    }
}

#[test]
fn refuse_a_file_that_is_not_a_partition_table() {
    let directory = tempdir().unwrap();
    let path = directory.path();
    keys(path);
    fs::write(path.join("application.bin"), [0x47; 64]).unwrap();
    fs::write(path.join("empty.bin"), []).unwrap();
    fs::write(
        path.join("text.bin"),
        b"# Name, Type, SubType, Offset, Size\n",
    )
    .unwrap();
    fs::write(path.join("long.bin"), vec![0xFF; 3073]).unwrap();
    for table in ["empty.bin", "text.bin", "long.bin"] {
        let mut arguments = CREATE.to_vec();
        let index = arguments
            .iter()
            .position(|&value| value == "--partition-table")
            .unwrap();
        arguments[index + 1] = table;
        run(path, &arguments, false);
        assert!(!path.join("unsigned.xfu").exists());
    }
}

#[test]
fn refuse_a_damaged_input_before_publishing_a_signature() {
    let directory = tempdir().unwrap();
    let path = directory.path();
    keys(path);
    fs::write(path.join("application.bin"), b"").unwrap();
    run(path, CREATE, false);
    fs::write(path.join("application.bin"), b"application").unwrap();
    for invalid in ["0.1", "1.2.3.4", "1.+2.3", "1.65536.3", "0.1."] {
        let mut arguments = CREATE.to_vec();
        arguments[9] = invalid;
        run(path, &arguments, false);
    }
    run(path, CREATE, true);
    let unsigned = fs::read(path.join("unsigned.xfu")).unwrap();
    for index in [0, BODY_LENGTH, MANIFEST_LENGTH] {
        let mut bytes = unsigned.clone();
        bytes[index] ^= 1;
        fs::write(path.join("unsigned.xfu"), bytes).unwrap();
        run(path, SIGN, false);
        assert!(!path.join("signed.xfu").exists());
    }
    fs::write(path.join("unsigned.xfu"), unsigned).unwrap();
    let mut sign = SIGN.to_vec();
    sign[5] = "repository.seed";
    run(path, &sign, true);
    run(path, VERIFY, false);
    fs::remove_file(path.join("signed.xfu")).unwrap();
    run(
        path,
        &[
            "key",
            "generate",
            "hybrid.seed",
            "hybrid.pub",
            "--suite",
            "ed25519+slh-dsa-sha2-128s",
        ],
        true,
    );
    sign[5] = "hybrid.seed";
    run(path, &sign, false);
    assert!(!path.join("signed.xfu").exists());
}

#[test]
fn root_without_firmware_keys_rejects_updates() {
    let directory = tempdir().unwrap();
    let path = directory.path();
    keys(path);
    fs::write(path.join("application.bin"), b"application").unwrap();
    run(path, CREATE, true);
    run(path, SIGN, true);
    run(
        path,
        &[
            "registry",
            "root",
            "root.seed",
            "root",
            "repository.pub",
            "repository",
            "5",
            "revoked-root.json",
        ],
        true,
    );
    let mut verify = VERIFY.to_vec();
    let index = verify.iter().position(|&value| value == "--root").unwrap();
    verify[index + 1] = "revoked-root.json";
    run(path, &verify, false);
}
