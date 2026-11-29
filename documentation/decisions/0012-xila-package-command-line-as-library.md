# 0012. Expose the xila-package command line as a library

- Status: Accepted
- Date: 2026-11-18
- Source: Recorded (https://github.com/xila-project/package_manager/pull/59, https://github.com/xila-project/package_manager/pull/26, https://github.com/xila-project/tools/pull/1)
- Crates: builder
- Review trigger: Tools or Platforms changes how the command line is embedded

## Context

The Tools repository provides the single `xila` command line for developers. It must offer `xila package ...` without copying the packaging code, and the package command needs the same argument parser as the rest of the Xila command lines.

## Decision

The builder crate exposes the whole `xila-package` command line as a library, so another executable can embed it and add subcommands. The command line parses arguments with `getargs` and `getargs-derive`, the same crates that Xila Core's command-line Shell uses, with the unused `std` feature switched off so the parser stays portable. The parser never prints and never reads files; it returns values and errors, and the executable reports them.

## Impact on the design priorities

- RAM: no runtime impact on devices; the parser is host-only.
- Flash memory: no device impact.
- CPU time: no impact.
- Security and stability: one parser behavior everywhere reduces surprises in command lines that handle keys and paths.
- Maintainability: Tools embeds the library instead of duplicating packaging logic; packaging changes land in one repository.

## Alternatives that were rejected

- Copying the command line into Tools: rejected because it duplicates signing and registry logic.
- A different parser per tool: rejected to keep one command-line behavior across Xila tools.

## Consequences

`xila package` in the Tools repository calls this library directly. The desktop `xila-package` executable stays a thin wrapper for standalone use.

## References

- `crates/builder/src/lib.rs`
- https://github.com/xila-project/package_manager/pull/59
- https://github.com/xila-project/tools/pull/1
