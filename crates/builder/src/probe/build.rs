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
    println!("cargo::rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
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
    // The `cc` crate reads C compiler flags from these variables. The `env`
    // table of the Cargo configuration reaches build scripts.
    let target = env::var("TARGET").expect("Cargo sets TARGET");
    let underscored = target.replace(['-', '.'], "_");
    let mut maps_prefixes = false;
    for name in ["CFLAGS", "CXXFLAGS"] {
        for variable in [
            name.to_string(),
            format!("HOST_{name}"),
            format!("TARGET_{name}"),
            format!("{name}_{target}"),
            format!("{name}_{underscored}"),
        ] {
            // A build cache can replay the output of a build script that does
            // not declare the variables that it reads.
            println!("cargo::rerun-if-env-changed={variable}");
            maps_prefixes |= env::var(variable).is_ok_and(|value| value.contains("-prefix-map"));
        }
        // One line for each value: the compiler flags are separated by spaces.
        let value = env::var(format!("{name}_{underscored}")).unwrap_or_default();
        println!("cargo::rustc-env=XILA_{name}={}", value.replace('\n', " "));
    }
    println!("cargo::rustc-env=XILA_MAPS_PREFIXES={maps_prefixes}");
    // Cargo runs a build script again when a watched file does not exist.
    println!("cargo::rerun-if-changed=always");
}
