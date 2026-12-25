# 0039. Name the capabilities of a package

- Status: Proposed
- Date: 2026-12-25
- Source: Recorded (https://github.com/xila-project/core/issues/1050)
- Crates: manifest, builder
- Review trigger: the runner can give one device or one file to a program, or a third state besides required and optional becomes necessary

## Context

`capabilities` was in each manifest and registry entry since format 1, but only the
three network rights of the services had a meaning. The WebAssembly runner gave the
complete file system to each program. xila-project/core#1050 decides that a program gets
only what its package asks for and the system or the user allows.

## Decision

Each entry is a name from a closed list. The list and the parser are in the manifest
crate, so that the builder, the installer and the runner use the same one. The list is in
[Capabilities](../capabilities.md).

- **Default.** A package without entries gets no directory and no device.
- **Optional entries** end in `?`. The text form keeps the format of the manifest, of
  the registry entry and of the catalog.
- **Form and list are different checks.** Each reader checks the form. Only the
  builder refuses each unknown name. A device refuses an unknown name only when it
  is required. The form has no control characters, so an installer can print a name.
- **Unknown optional names are not stored.** The installer shows them and writes the
  manifest without them, because nobody can approve a name without a known meaning. A
  later firmware that defines the name gives it only after a new approval.
- **No paths.** A manifest cannot name a directory. The firmware maps the name.
- **`CapabilitySet`** holds the names as two masks of 32 bits. A launch frees the
  manifest before it reads the program.
- **Own programs only.** The builder refuses a shortcut, and a service of a
  WebAssembly package, that starts another program or puts an option before the
  program. Such a command could start the runner with more access than the manifest
  has. The installer and the Shell must do the same check, because a package does not
  have to come from this builder.

## Impact on the design priorities

- RAM: 8 bytes for the set. No static RAM.
- Flash memory: on `thumbv7em-none-eabihf`, the check of the form takes 250 bytes and
  the list of names 407 bytes. The parser is part of its callers.
- CPU time: one comparison with 20 names for each entry, at the installation and at the launch.
- Security and stability: a wrong name is an error at the build. An unknown name never opens a directory.
- Maintainability: a new device class is one line in the list and one in the document.

## Alternatives that were rejected

- A second array for the optional names: it changes four formats and each program that
  reads them.
- An object for each capability, with rights and paths: larger to parse, and the paths would
  be claims of an untrusted author.
- Private storage for each package without a request: each directory uses two blocks of flash
  memory on LittleFS, and many programs store nothing.

## Consequences

The published packages have no entries. They need a new version to use files, sound or the
network with a runner that applies the list.

## References

- [Design WebAssembly descriptor and launch authority](https://github.com/xila-project/core/issues/1050)
- [Record 0005](0005-two-manifests-and-signed-inventory.md)
