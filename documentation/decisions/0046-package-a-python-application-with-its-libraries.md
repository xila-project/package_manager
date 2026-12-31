# 0046. Package a Python application with its libraries

- Status: Accepted
- Date: 2026-12-31
- Source: Recorded (https://github.com/xila-project/package_manager/issues/256)
- Crates: manifest, builder
- Review trigger: a board runs two Python scripts at a time, the interpreter loads compiled files, or libraries become packages of their own

## Context

Applications has a Python interpreter, MicroPython, as an optional native program. The
package format did not know Python. A developer could not publish a Python application, and
an application could not bring its libraries.

The interpreter has no boundary between a script and the firmware. Only root and the group
`sudo` can start the program `python` with a file of their choice.

## Decision

The target `micropython` marks a Python package. The formats of the archive, of the manifest
and of the registry entry do not change.

- **Trust.** The target does not start with `wasm32-`, so each reader applies its rules for
  native code (`is_webassembly` of the manifest crate). The builder refuses each capability,
  because nothing limits the program.
- **One program.** `executables/` has one file, `<name>.py`.
- **Libraries.** `build.libraries` names directories or `.py` files of the project. The builder
  copies their `.py` files to `executables/<library>/`. `import` looks in the directory of the
  program, so the interpreter needs no other import path. A library of one file becomes
  `executables/<library>/__init__.py`, because each file directly in `executables/` is a program.
- **Fixed versions.** The builder downloads nothing. The project holds the files of its
  libraries, and the package signature covers them.
- **Runner.** A shortcut starts `/applications/executables/python_application` with the program
  as its first argument. The program `python` stays for administrators. The other runner accepts
  only the program of an installed package.
- **No service.** A device runs one script at a time. A service would block each other script.
- **Path length.** The interpreter accepts 127 bytes on a 32-bit processor. The builder refuses a
  Python file whose path on the device is longer.

`registry entry`, `registry verify` and `registry check --archives` apply the same rules.

An older device refuses the target before the download, because it is not its own target.

## Impact on the design priorities

- RAM, flash memory and CPU time: none on a device from this repository. The rules are in the
  builder. The device uses two constants.
- Security and stability: a Python package can do what a native package can do. A signed registry
  entry with this target is the authorization.
- Maintainability: one file of rules in the builder, and no new format.

## Alternatives that were rejected

- A directory `libraries/` next to `executables/`. The interpreter then needs a second import path.
  A bundle would also differ from the usual layout of a Python project, where the modules are next
  to the program.
- Several `.py` files in `executables/`. Nothing would then show which one is the program.
- The version of MicroPython in the target. Source files do not depend on the bytecode.
- A shortcut that starts `python`. The kernel refuses it for an account outside `sudo`.
- A download of the libraries by the builder. The result would depend on the time of the build.

## Consequences

- The package does not name the Cargo features of the interpreter that it needs, for example
  `math`. On a board without the feature, the program stops with an `ImportError`.
- A package has at most 128 files, with the files of its libraries.
- Libraries are not packages of their own. This can change when two applications share a library.
  The device then needs the planner, about 18 KB of flash memory on `thumbv7em-none-eabihf`
  (measured on 21 December 2026).
- A package with dependencies must then increase `format_version` of its manifest, because an older
  device must refuse it and must not install it without its library. A package without
  dependencies keeps the present format.

## References

- [Applications decision 0112](https://github.com/xila-project/applications/blob/main/documentation/decisions/0112-run-python-scripts-for-administrators.md)
- [Record 0015](0015-native-target-compatibility.md)
- [Record 0019](0019-build-project-packages-with-the-language-toolchain.md)
