//! Build script of the probe package that `remap.rs` writes. Cargo passes the
//! effective compiler flags only to build scripts.

use std::{env, process::Command};

fn main() {
    let compiler = env::var_os("RUSTC").expect("Cargo sets RUSTC");
    let query = |arguments: &[&str]| {
        let output = Command::new(&compiler)
            .args(arguments)
            .output()
            .expect("the compiler starts");
        assert!(output.status.success(), "the compiler query failed");
        String::from_utf8(output.stdout).expect("the compiler prints UTF-8")
    };
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    println!("cargo::rustc-env=XILA_RUSTFLAGS={flags}");
    let sysroot = query(&["--print", "sysroot"]);
    println!("cargo::rustc-env=XILA_SYSROOT={}", sysroot.trim_end());
    let version = query(&["--version", "--verbose"]);
    let commit = version
        .lines()
        .find_map(|line| line.strip_prefix("commit-hash: "))
        .unwrap_or_default();
    println!("cargo::rustc-env=XILA_COMMIT={commit}");
    // Cargo runs a build script again when a watched file does not exist.
    println!("cargo::rerun-if-changed=always");
}
