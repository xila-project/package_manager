# 0015. Check native target compatibility by architecture rules

- Status: Accepted
- Date: 2026-11-22
- Source: Recorded (https://github.com/xila-project/package_manager/pull/76, https://github.com/xila-project/package_manager/issues/61)
- Crates: manifest, manager
- Review trigger: a new architecture needs a rule, or native packages ship

## Context

Native packages run on a specific target triple. `trust::compatible` used to compare target strings exactly. That refuses a `riscv32imc` package on a `riscv32imac` device. The device provides every instruction the package uses. Manifests must also accept dotted triples such as `thumbv8m.main-none-eabihf`.

## Decision

`xila_package_manifest::target_compatible(package, device)` decides. Equal targets match. Otherwise the rest of the triple must be equal. The rest is vendor, operating system and binary interface. The device architecture must provide every instruction the package may use. For RISC-V, the width, the base (`i`/`e`) and the floating-point extensions (`f`, `d`, `q`) must be equal. The package's other extensions must be a subset of the device's. `riscv32imc` therefore installs on `riscv32imac`, and not the reverse. For Arm M-profile, `thumbv6m` runs on every later profile, `thumbv7m` on `thumbv7em` and `thumbv8m.main`, and `thumbv8m.base` on `thumbv8m.main`. Every other architecture, including WebAssembly (Wasm) and Xtensa, must match exactly. A dot in a target must sit between two other characters. `trust::compatible` combines this rule with the Xila version check (record 0013). The command `xila-package target compatible <package> <device>` exposes the same rule.

## Impact on the design priorities

- RAM: no impact.
- Flash memory: no impact.
- CPU time: one string comparison per candidate. No measurable cost.
- Security and stability: a package never runs on a device that lacks an instruction it uses. The exact-match fallback keeps unknown architectures safe.
- Maintainability: one function and one table of rules. The command-line interface (CLI) exposes the same answer to developers.

## Alternatives that were rejected

- Exact string equality only was rejected. It refuses compatible Arm and RISC-V combinations. It forces one package per device.
- A capability bitmask per package was rejected. It is a second, harder-to-check contract next to the target triple.

## Consequences

Native package groundwork for the native ABI work in Core. Executable-kind authorization (Wasm versus native) is a separate grant on the developer key.

## References

- `crates/manifest/src/lib.rs` (`target_compatible`)
- https://github.com/xila-project/package_manager/pull/76
- https://github.com/xila-project/package_manager/issues/61
