# 0023. Remap local source paths in Cargo package builds

- Status: Accepted
- Date: 2026-12-10
- Source: Recorded (https://github.com/xila-project/package_manager/issues/131)
- Crates: builder
- Review trigger: Cargo stabilizes the `trim-paths` profile option

## Context

Panic locations and `file!()` put absolute source paths into the executable.
They cost RAM on the device, publish the home directory of the developer and
make the package hash depend on the machine. Cargo reads compiler flags from
only one of `RUSTFLAGS`, the `target` tables or `build.rustflags`. The native
application templates set their linker flags in `build.rustflags`.

## Decision

Add `--remap-path-prefix` and `--remap-path-scope=macro` to Cargo builds. Ask
Cargo for the effective flags with the build script of a probe package, and pass
them back with the remap flags in `CARGO_ENCODED_RUSTFLAGS`. Add nothing when
the project sets its own remap flags.

## Impact on the design priorities

- RAM. The calculator guest is 304 bytes smaller (2026-12-10, Rust 1.100.0).
- Flash memory. Packages are 512 bytes smaller on storage in the same measurement.
- CPU time. No effect on the device. The host builds one more empty crate.
- Security and stability. Packages hold no home directory and do not depend on it.
- Maintainability. One module and a probe build script. Cargo keeps its own
  rules for flag sources.

## Alternatives that were rejected

- `--config target.<triple>.rustflags`: it removes `build.rustflags` without a message.
- `--config build.rustflags`: Cargo ignores it when `target` flags or `RUSTFLAGS` exist.
- Reading the Cargo configuration files: it duplicates the merge and `cfg()` rules.

## Consequences

Cargo builds need Rust 1.95 or later. Make and CMake builds do not remap paths.
