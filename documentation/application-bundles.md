# Xila application bundles

An Xila package is a deterministic USTAR archive. Its first entry is
`.xila/manifest.json`, followed by `.xila/manifest.sig` when the package is
signed. The manifest records the package identifier, version, target, minimum
Xila version, requested capabilities, optional catalog metadata and the path,
size and SHA-256 of each payload file.

```text
.xila/manifest.json
.xila/manifest.sig
executables/calculator.wasm
resources/locales/fr.json
shortcuts/main.json
shortcuts/scientific.json
```

A package can ship zero or more launcher shortcuts. Add each [Shell
descriptor](https://github.com/xila-project/applications/blob/main/schemas/shell-shortcut.schema.json)
as `shortcuts/<name>.json`. Use ASCII letters, digits, periods, underscores
or hyphens in the filename stem. Start with a letter or digit. Names within
one package must be unique, ignoring ASCII case. The archive path must fit
in 99 bytes and the JSON file must fit in 2,048 bytes. The shared manifest
validator enforces these limits.

The builder checks that each descriptor has the expected fields and that all
`@bundle/` command and argument paths refer to declared payload files. The
Shell resolves those paths from the bundle root and uses the descriptor's
command, arguments, name and icon. Each descriptor can reference the same
executable with different arguments. The Shell discovers installed descriptors
at `/applications/bundles/<package-id>/shortcuts/<name>.json`. It grants no
execution permissions or capabilities from shortcut content.

A descriptor can list in `file_extensions` the files that the application
opens: at most 16 different extensions, each with 1 to 16 lowercase ASCII
letters or digits, without the period.

A shortcut starts a program of its own bundle. Its `command` is
`@bundle/<path>`, or `/applications/executables/wasm` with `@bundle/<path>` as
the first argument. The builder refuses another command. A shortcut of a Python
package must start `/applications/executables/python_application` in the same way.

## Capabilities

A WebAssembly program sees only the directories and devices that `capabilities`
names. See [Capabilities](capabilities.md).

## Python packages

A package with the target `micropython` has one program, `executables/<name>.py`. Its
libraries are in directories next to the program, for example
`executables/units/__init__.py`. It has no service and no capability. The program has the
rights of native code. See the
[builder instructions](../crates/builder/README.md#python-projects).

## Services

A package can ship services that Xila starts at boot. Add each one as
`services/<name>.json` in the
[service file format of Core](https://github.com/xila-project/core/tree/main/subsystems/services#service-files).
The builder refuses a file that Core would ignore, and an unknown key.

- `executable` is an absolute path or `@bundle/<path>` of a declared payload file.
  An argument can use `@bundle/` too.
- A service of a WebAssembly package starts a program of its own bundle, with the
  same rule as for a shortcut.
- Each right in `network` needs the manifest capability `network.connect`,
  `network.listen` or `network.resolve`.
- A package ships at most 8 services.
- A service name has no period and at most 64 bytes. The installer separates
  the name from the package identifier with the last period.
- The installed file, with each `@bundle/` replaced by
  `/applications/bundles/<package-id>/`, must fit in 512 bytes.

The installer writes each file to
`/system/services/<package-id>.<name>.json` and replaces the `@bundle/`
references. A service starts at each boot without a login, so the administrator
must accept it with `package install --allow-services`. The services of one
package run as one user, which is not root. They can write in the home
`/users/service.<package-id>`, which stays after a removal. A program that is not
in the bundle must be executable for all users. An installer without the feature
`package-services` refuses the package, because it would not work.

## Migrate from format 2

The current versions are 3 for the developer manifest, 4 for the runtime
manifest and 5 for registry entries. Readers reject other versions.

1. Set `format_version` to 3 in the developer manifest and remove the
   `application` object.
2. Move any root `shortcut.json` to `shortcuts/main.json`. Put each additional
   descriptor in the same directory under its own name. For project builds,
   list these files in the build metadata. Omit the list for packages with no
   shortcuts.
3. Rebuild the archive and regenerate its signatures and registry entry.
   Registry entries use format 5 and omit the former `display_name`. Seeds,
   public keys and signatures start with a suite byte. See the
   [builder instructions](../crates/builder/README.md).

The [package schema](../schemas/package-manifest.schema.json) and [developer
schema](../schemas/developer-manifest.schema.json) are editor resources.
The optional `$schema` URL is never fetched by the builder or device.
See the [builder instructions](../crates/builder/README.md) for build commands.

## Publish replacement releases

1. Publish a package builder that writes runtime manifest format 4 and
   registry entry format 5. Update the release jobs to use that builder.
2. Check each package identifier. Use at least three reverse-DNS components
   and prepare proof of namespace ownership. The first registry entry pins
   the package signing key at generation 1. If the identifier changes, treat the new
   identifier as a separate installation. Record the old and new identifiers
   in the release instructions.
3. Build and sign each replacement archive under a new release version. Publish
   the archive and its SHA-256 digest. Use a minor version bump before 1.0.
   Keep the published format 2 archives available for devices on older
   software.
4. Generate and sign format 5 registry entries from the released archives.
   For official images, update the seed lock with each new archive's
   identifier, version, URL, digest and trusted publisher key. Build and
   release the matching device update after the replacement archives are
   available.

A system update leaves installed format 2 and format 3 files on disk. The
current installer rejects these manifests, and the Wasm loader rejects their
executables. The Shell also skips the bundle-root shortcuts of format 2. Before
the update, back up user data, and remove the old bundles and the repository
configuration with the installer of the old system. After the update, install
the trusted format 4 releases. See the
[device migration instructions](https://github.com/xila-project/applications/blob/main/executables/package/README.md#move-installed-packages-from-format-2-or-3-to-format-4).

## Authentication and installation

The detached signature starts with the suite byte. It covers
`XILA-PACKAGE-MANIFEST-V2\0`, the tagged signing public key, the little-endian
32-bit length of the canonical manifest, and the canonical manifest bytes.
The runtime manifest uses format 4.

The device verifies the archive as it writes a private staging directory.
It verifies the publisher and file hashes before activation. The installed
bundle contains the original manifest and signature. The Shell reads shortcut
files directly. Selecting active versions and installing updates belong to the
package installer.
