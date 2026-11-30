# 0019. Build project packages with the language toolchain

- Status: Accepted
- Date: 2026-11-29
- Source: Recorded (https://github.com/xila-project/tools/issues/21, https://github.com/xila-project/workspace/blob/main/documentation/decisions/0018-use-the-regular-toolchain-of-each-language.md)
- Crates: builder
- Review trigger: the package and Shell formats support multiple shortcuts, or a supported toolchain requires a different build interface

## Context

A developer must compile the application and stage its files before the
manual bundle commands can create a package. The artifact does not exist
when the builder needs to determine the target and select a build tool.

## Decision

The host builder runs Cargo, make or CMake. Cargo reads
`package.metadata.xila` from the Cargo manifest. C projects keep the developer
manifest beside their build file. Its optional `build` object names project
inputs. The builder stages the executable, icon and shortcut alongside a
generated developer manifest. It runs the existing bundle and archive checks
and signs the bundle if the developer supplies a seed.

Xila Tools exposes the same command through its builder dependency. The
command publishes the verified archive to a new path. Registry publication
stays a separate operation.

## Impact

The device keeps the same package format and verification code. RAM, flash
and CPU costs on the device stay the same. The builder uses a single
canonical manifest encoder and signs the staged files through the existing
bundle code. It runs the project's toolchain with the caller's permissions.

## Alternatives

A separate build system would duplicate Cargo, make and CMake. Metadata in
a custom WebAssembly section would require a completed Wasm build and would
leave native applications without a metadata source.

## Consequences

The project declares where its toolchain writes the executable. The builder
accepts a shortcut list and stages one descriptor until the formats support
multiple shortcuts. See [issue #33](https://github.com/xila-project/package_manager/issues/33).
