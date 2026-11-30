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

## Migrate to format 3

1. Set `format_version` to 3 in the developer manifest and remove the
   `application` object.
2. Move any root `shortcut.json` to `shortcuts/main.json`. Put each additional
   descriptor in the same directory under its own name. For project builds,
   list these files in the build metadata. Omit the list for packages with no
   shortcuts.
3. Rebuild the archive and regenerate its signatures and registry entry.
   Registry entries use format 4 and omit the former `display_name`.

The [package schema](../schemas/package-manifest.schema.json) and [developer
schema](../schemas/developer-manifest.schema.json) are editor resources.
The optional `$schema` URL is never fetched by the builder or device.
See the [builder instructions](../crates/builder/README.md) for build commands.

## Publish the format 3 cutover

1. Publish a package builder that writes package format 3 and registry entry
   format 4. Update the release jobs to use that builder.
2. Check each package identifier. Use at least three reverse-DNS components
   and prepare proof of namespace ownership. The first registry entry pins
   the package signing key at generation 1. If the identifier changes, treat the new
   identifier as a separate installation. Record the old and new identifiers
   in the release instructions.
3. Build and sign each format 3 archive under a new release version. Publish
   the archive and its SHA-256 digest. Use a minor version bump before 1.0.
   Keep the published format 2 archives available for devices on older
   software.
4. Generate and sign format 4 registry entries from the released archives.
   For official images, update the seed lock with each new archive's
   identifier, version, URL, digest and trusted publisher key. Build and
   release the matching device update after the replacement archives are
   available.

A system update leaves installed format 2 files on disk. The format 3
installer rejects format 2 manifests, the Wasm loader rejects their
executables, and the Shell skips bundle-root shortcuts. Before the update,
back up user data and remove the old bundles with the current installer.
After the update, install the trusted format 3 releases. See the
[device migration instructions](https://github.com/xila-project/applications/blob/main/executables/package/README.md#move-installed-packages-from-format-2-to-format-3).

## Authentication and installation

The Ed25519 signature covers `XILA-PACKAGE-MANIFEST-V1\0`, the little-endian
32-bit length and the exact manifest bytes. The verified inventory binds
every shortcut and other resource to the signature. Changing a shortcut
changes the inventory and requires a new signature.

The device verifies the archive as it writes a private staging directory.
It verifies the publisher and file hashes before activation. The installed
bundle contains the original manifest and signature. The Shell reads shortcut
files directly. Selecting active versions and installing updates belong to the
package installer.
