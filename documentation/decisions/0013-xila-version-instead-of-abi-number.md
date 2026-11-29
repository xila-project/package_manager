# 0013. Declare the minimum Xila version in packages instead of an ABI number

- Status: Accepted
- Date: 2026-11-21
- Source: Recorded (https://github.com/xila-project/package_manager/issues/65, https://github.com/xila-project/package_manager/pull/66, https://github.com/xila-project/tools/pull/5)
- Crates: manifest, builder, manager
- Review trigger: Xila 1.0 changes the compatibility rule, or a second version number appears

## Context

The runtime manifest carried `minimum_xila_abi: u32`, and the native ELF ABI note carried its own version number. Two numbers described the same compatibility, and they could disagree. Nothing is released yet, so the field can be replaced without migration.

## Decision

A package declares the minimum Xila version it needs as `xila_version`, a `major.minor` string, instead of an ABI number. The Xila version is the native binary interface version, so no separate number exists per target. One shared `no_std` function `compatible(declared, running)` implements the rule for every consumer: before 1.0, the major must be 0 and the minors must be equal (a package for `0.1` runs on `0.1.z` and is refused on `0.2`); from 1.0 on, the majors must be equal and the running minor must be at least the declared one. The builder, the CLI flag, the registry entry check (`trust::compatible`) and the image seeding all use this one function. The manifest format version moves to 2.

## Impact on the design priorities

- RAM: one string field instead of a number; no measurable change.
- Flash memory: no measurable change.
- CPU time: one version comparison at install; no measurable cost.
- Security and stability: one rule in one place removes the risk of two numbers disagreeing; the boundary cases (`0.1` on `0.2`, `1.3` on `1.2`, `1.3` on `2.0`) are unit-tested.
- Maintainability: the release policy (one version for the whole operating system) drives package compatibility; see the Xila release policy in the core repository.

## Alternatives that were rejected

- Keeping `minimum_xila_abi` next to the ELF ABI note: rejected because two version numbers for one compatibility contract drift apart.
- Per-target ABI numbers: rejected because the Xila version already identifies the ABI.

## Consequences

The change is breaking and requires no migration before the first release. For Wasm packages the installer is the only compatibility check, because the Wasm runtime has no load-time check.

## References

- https://github.com/xila-project/package_manager/issues/65
- https://github.com/xila-project/package_manager/pull/66
- `crates/manifest/src/lib.rs` (`xila_version`, `compatible`)
