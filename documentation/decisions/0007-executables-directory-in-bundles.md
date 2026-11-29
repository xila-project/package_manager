# 0007. Store executables in executables/ inside a bundle

- Status: Accepted
- Date: 2026-11-02
- Source: Recorded (https://github.com/xila-project/package_manager/pull/42)
- Crates: manifest, builder
- Review trigger: the bundle layout changes again (breaking only before the first release)

## Context

The bundle directory and its archive must be the same tree. Extracting a `.xpk` gives a self-contained, runnable directory. The installer moves that directory to `/applications/bundles/<identifier>/`. The payload directory was named `bin/`. That name does not match Xila's file system. Executables live under `/applications/executables` there.

## Decision

Executable payloads live directly inside `executables/`. `bundle init` creates that directory. It defaults the entrypoint to `executables/main.wasm`. The manifest crate owns the single definition. `EXECUTABLES_DIRECTORY` and `is_bundle_executable(path)` accept only a safe path directly inside `executables/`. The builder, the installer and the seed tooling use these instead of hardcoding a string. The rename from `bin/` is breaking. It is allowed before the first release.

## Impact on the design priorities

- RAM: no impact.
- Flash memory: no impact.
- CPU time: no impact.
- Security and stability: one shared definition of the executable path prevents look-alike paths (`bin/...`, nested or traversal paths) from being treated as executables.
- Maintainability: one constant names the layout in every consumer.

## Alternatives that were rejected

- Keeping `bin/` was rejected. The name collides with nothing in Xila. It hides the parallel with `/applications/executables`.

## Consequences

Callers pinned to older revisions must move entrypoints to `executables/<name>.wasm`.

## References

- `crates/manifest/src/lib.rs` (`EXECUTABLES_DIRECTORY`)
- https://github.com/xila-project/package_manager/pull/42
