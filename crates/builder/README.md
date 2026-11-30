# xila-package-builder

The native `xila-package` command creates **self-contained Xila application
bundles** from a developer-managed source directory. An application bundle is
just a directory: no VFS installation, activation database, or install hook.

The crate is also a library: `CommandLine` is the parsed command line,
`execute` runs it and `run` parses and runs raw arguments. Other host tools,
such as the `xila package` subcommand of
[`xila-project/tools`](https://github.com/xila-project/tools), embed it so that
they run exactly the same code as `xila-package`.

## Build from a project

From the project directory, run `xila-package build .`. Use `xila package build .`
with Xila Tools after its builder dependency includes this command.

The command builds the executable, stages the declared files and verifies the
bundle and archive. The default output is `target/<identifier>-<version>.xpk`
in the project. Use `--output <file>.xpk` to select a new file in an existing
directory. Relative command-line paths use your current directory. The command
refuses to overwrite an archive. It removes its staging files after each
build. It creates no registry entry.

Pass `--signing-key <seed>` to sign with a raw 32-byte Ed25519 seed. Generate a
key pair once with `xila-package key generate <seed> <public-key>`. Omit the
key to build an unsigned archive with a complete SHA-256 inventory.

The on-device installer accepts only `wasm32-wasip1` archives. For a
WebAssembly archive, copy it to the device. When it is signed, also copy the
public key and run `package install <archive> --public-key <public-key>` in
Xila. For an unsigned local development build, run
`package install <archive> --allow-untrusted`. The installer still checks the
file hashes.

For a signed native archive, check it on the host with
`xila-package verify <archive> <public-key>`.
[Applications issue #283](https://github.com/xila-project/applications/issues/283)
tracks support for native archives in the on-device installer.

### Cargo projects

Add package metadata to the application's `Cargo.toml`.

```toml
[package.metadata.xila]
name = "example.xila.weather"
version = "1.0.0"
target = "wasm32-wasip1"
xila_version = "0.1"
artifact = "target/{target}/release/weather.wasm"
shortcuts = ["launcher/weather.json"]

[package.metadata.xila.application]
entrypoint = "executables/weather.wasm"
display_name = "Weather"
icon = "resources/icon.png"
show_in_launcher = true

[package.metadata.xila.metadata]
summary = "Shows the current weather."
license = "MIT"
source = "https://github.com/example/weather"
```

The builder reads the table through `cargo metadata` and runs
`cargo build --release --target <target>`. Set `artifact` to the usual
project-relative path of the executable. The builder matches its filename
against the executables Cargo reports for this package. This also works when
Cargo writes to a custom target directory. The optional `features` list enables
Cargo features. The optional `cargo_configuration` path passes a project file
to Cargo with `--config`. An omitted `application` table builds a standalone package.

### C projects

Place `xila-package.json` next to the Makefile or CMakeLists.txt. Use the
[developer manifest schema](../../schemas/developer-manifest.schema.json)
and set `build.artifact` to the project-relative path of the executable. If
`build.artifact` is omitted, the builder uses `application.entrypoint`.

The command runs `make` if it finds a Makefile. For CMake it configures
`target/xila-package/cmake/{target}/` with the Release configuration and runs
`cmake --build`. Set `build.cmake_toolchain` to pass a project-relative toolchain
file to CMake. The builder clears the CMake cache when the resolved toolchain
path changes. Use `--build-system make` or `--build-system cmake` if both files
are present or to select a C build in a project with a Cargo manifest.

For both languages, `--target <triple>` overrides the target in the metadata
and substitutes `{target}` in the artifact and CMake toolchain paths. The C
build also receives the triple in the `XILA_PACKAGE_TARGET` environment variable.
Configure the C build to produce an executable for that target.

### Package contents

The builder copies the executable to `application.entrypoint` when it is
bundle-relative. For a standalone package or a system entrypoint, it places the
executable under `executables/` using the artifact's filename. If
`application.icon` is set, the builder copies the file at that project-relative
path to the same path in the bundle.

Set `shortcuts` in the Cargo metadata or `build.shortcuts` in the C manifest to
list project-relative [launcher descriptors](https://github.com/xila-project/applications/blob/main/schemas/shell-shortcut.schema.json).
The current format supports one shortcut. The builder stages it at
`shortcut.json` and includes it in the file inventory. An empty or omitted list
uses `shortcut.json` at the project root if it exists.

## Build from an existing bundle source directory

### 1. Initialize the developer source directory

```sh
xila-package bundle init ./weather example.xila.weather 1.0.0 wasm32-wasip1 --xila-version 0.1 \
  --entrypoint executables/weather.wasm \
  --display-name Weather \
  --icon resources/icon.png
```

`init` creates `weather/xila-package.json` plus `executables/` and `resources/`.
The developer manifest includes identity, package version, minimum Xila
version, capability requests and application metadata. The builder generates
hashes and signatures. Edit the manifest directly and place the compiled
executable and any resources in the source tree:

```text
weather/
  xila-package.json             # developer configuration (editable)
  executables/weather.wasm               # compiled binary
  resources/icon.png
  resources/translations/en.json
  resources/fonts/font.bin
```

Editor schema: [developer-manifest.schema.json](../../schemas/developer-manifest.schema.json).
For a standalone executable package, pass `--standalone`; its generated
runtime manifest will contain `"application": null`.

### 2. Build the bundle

```sh
xila-package bundle build ./weather ./Weather.app
xila-package bundle verify ./Weather.app
xila-package bundle archive ./Weather.app ./Weather.xpk
```

The resulting bundle is independent from the source:

```text
Weather.app/
  .xila/manifest.json          # generated runtime manifest and full inventory
  .xila/manifest.sig           # present only when signed
  executables/weather.wasm
  resources/icon.png
  resources/translations/en.json
  resources/fonts/font.bin
```

The build tool scans **all regular payload files**, excluding the developer
manifest, and creates a canonical runtime manifest with **path, size and
SHA-256 for each binary and resource**. It verifies the output contents before
publishing the bundle directory. It rejects unexpected metadata, symlinks,
invalid entrypoints/icons and unsafe paths. The optional `.xpk` is a
deterministic USTAR distribution archive of the same tree, not an installation
transaction.

**A bundle is its archive, extracted.** Like a macOS `.app`, the directory is
self-contained and runnable as is: extracting a `.xpk` yields exactly this
tree, which the installer moves to `/applications/bundles/<package-id>/`.
`executables/` mirrors Xila's `/applications/executables`, and bundle-local
paths such as `@bundle/executables/weather.wasm` in `shortcut.json` resolve
against the bundle directory. Use `bundle archive` rather than a plain `tar`:
`.xila/manifest.json` must be the first entry (followed by `.xila/manifest.sig`
when signed) so devices can verify the archive while streaming it.

### 3. Sign the complete bundle (optional for local development)

To sign during build, explicitly supply a developer-owned Ed25519 private
key as a file containing a **raw 32-byte seed**, stored **outside the
source directory**:

```sh
xila-package bundle build ./weather ./Weather.app --signing-key ./signing/private.seed
xila-package bundle verify ./Weather.app --public-key ./signing/public.key
xila-package bundle archive ./Weather.app ./Weather.xpk
```

The verifying key is a raw **32-byte Ed25519 public key**. The builder never
generates a private identity silently, and never copies a private key into
the bundle. The developer or release infrastructure manages key storage,
recovery and trust separately. Avoid checking private keys into git.

To create a key pair explicitly:

```sh
xila-package key generate ./signing/private.seed ./signing/public.key
xila-package key public ./signing/private.seed ./signing/public.key  # re-derive later
```

`key` commands are stateless: they only write the paths given, never
overwrite an existing file, and create the seed owner-only (`0600`) on Unix.
Use `base64 -w0 ./signing/public.key` for the `public_key` field of a
`registry` developer-key file, and `base64 -w0 ./signing/private.seed | gh
secret set …` to provide a CI signing seed.

For a hardware signer, KMS or separate signing job, export the exact
domain-separated signing message and attach the returned detached signature:

```sh
xila-package bundle build ./weather ./Weather.app
xila-package bundle signing-payload ./Weather.app ./to-sign.bin
# Sign ./to-sign.bin externally with ordinary Ed25519 (not Ed25519ph);
# write a raw 64-byte signature to ./signature.bin
xila-package bundle attach-signature ./Weather.app ./signature.bin ./signing/public.key
xila-package bundle verify ./Weather.app --public-key ./signing/public.key
xila-package bundle archive ./Weather.app ./Weather.xpk
```

**What is signed?** Only the exact generated `.xila/manifest.json` bytes
(using `signed_message_into` for domain separation), **not just the Wasm,
and not the TAR padding**. This manifest contains SHA-256 hashes for every
bundle file, including icons, translations, fonts and assets. Altering any
one of them invalidates the bundle, even though the Ed25519 signature file
itself is only 64 bytes and remains unchanged. The detached signature is kept
in `.xila/manifest.sig` to avoid signing itself.

A bundle without `.xila/manifest.sig` is for unsigned local development.
Verification **without** `--public-key` checks file integrity, not publisher
identity. Only verification with a caller-trusted public key authenticates
a signature. No trust policy or key-distribution service is implemented here.

### 4. Describe the release for a registry

Descriptive information lives in the developer manifest and travels in the
signed runtime manifest, so it is written once:

```json
"metadata": {
  "summary": "Shows the current weather",
  "license": "Apache-2.0 OR MIT",
  "source": "https://github.com/example/weather",
  "homepage": null
}
```

A registry entry (one released version, see
[registry-entry.schema.json](../../schemas/registry-entry.schema.json)) is
generated from the published archive, never written by hand:

```sh
xila-package registry entry ./Weather.xpk ./signing/public.key community "https://…/Weather.xpk" ./1.0.0.json
xila-package registry verify ./1.0.0.json ./Weather.xpk ./signing/public.key
```

`entry` verifies the archive signature against the developer key, then records
the archive URL, SHA-256 and size, the publishing key identifier, and copies
identity, compatibility, capabilities, display name and metadata from the
signed manifest. `verify` checks the archive's size and hash, its signature,
and that every copied field still equals the signed manifest. The registry
then signs entries with its repository key (section 5).

To check a whole registry checkout (as `xila-project/registry` CI does):

```sh
xila-package registry check ./registry                       # keys, entry placement, namespaces, kinds
xila-package registry check ./registry --archives ./downloads  # also every archive and signature
```

Developer keys live in `keys/developers/<id>.json`
([developer-key.schema.json](../../schemas/developer-key.schema.json)), namespace
files in `namespaces/<namespace>.json`
([registry-namespace.schema.json](../../schemas/registry-namespace.schema.json))
and entries in `packages/<identifier with dots as />/<version>.json`, e.g.
`packages/example/xila/weather/0.1.0.json`. `check` requires namespace files not
to overlap and to list only existing keys, and each entry to be canonical
(exactly as `registry entry` writes it), to sit at its own path, and to name a
publisher listed in the namespace file covering its identifier (for a legacy
`xila.<name>` identifier, a key whose `namespaces` is `["xila"]`) and whose
`kinds` contain the package's kind (`wasm` for `wasm32-*` and `wasm64-*`
targets, `native` for every other target; a key without `kinds` may publish
Wasm only). See
[identifiers and namespaces](../../documentation/registry-trust.md#identifiers-and-namespaces). `--archives` takes the downloaded `.xpk` files, named after
their URLs; the command itself never accesses the network.

### 5. Sign the registry (registry maintainers)

Devices pin a **root** key and trust nothing else; see
[registry-trust.md](../../documentation/registry-trust.md) for the model and file formats.

To start a new registry from scratch, `registry init` creates the layout
(`root.json`, `root.json.sig`, `root.pub`, `keys/developers/`, `packages/`),
generates the root and repository keys, and lists the repository key in
`root.json`. The private seeds go to a directory you choose, outside the
registry, created owner-only (`0600` files); keep the root seed offline:

```sh
xila-package registry init ./registry ~/.xila-registry-keys
```

The steps below do the same by hand, which is also how a root is rotated.

```sh
# Offline, with the root key: name the online repository key (version must increase).
xila-package key generate ./root.seed ./root.pub
xila-package key generate ./repository.seed ./repository.pub
xila-package registry root ./root.seed root-2026 ./repository.pub repository-2026 1 ./registry/root.json

# On publication, with the repository key: check, then sign into a new directory.
xila-package registry sign ./registry ./root.pub ./repository.seed ./_site --expires-in-days 30
xila-package registry verify-signed ./_site ./root.pub
```

`registry root` writes `root.json` and `root.json.sig`. `registry sign` first
runs `registry check`, then copies `root.json`, writes every developer key and
entry with its own `.sig`, and a signed `index.json` (version = signing time,
unless `--version`). It ends with `verify-signed`, which checks everything from
the pinned root key as a device would: root, index signature and expiry
(`--now`, default the current time; `--now 0` skips it), every listed file's
hash and signature, publisher authorization, and that no unlisted file is
present.

## Compatibility and scope

The legacy `xila-package manifest generate/update/application` and
`xila-package pack SOURCE MANIFEST ARCHIVE [SIGNATURE]` commands remain
available for existing scripts and the old reusable Wasm workflow; they work
directly with the generated runtime manifest format. Pass `--xila-version`
with a `major.minor` value to `manifest generate` or `bundle init`. Prefer `bundle init`
and `bundle build` for new applications.

The target given to `bundle init` is a Rust target triple, dots included
(`thumbv8m.main-none-eabihf`). To check whether a package built for one target
runs on a device target, as devices do before installing it (see
[target compatibility](../../documentation/registry-trust.md#target-compatibility)):

```sh
xila-package target compatible riscv32imc-unknown-none-elf riscv32imac-unknown-none-elf
```

Xila VFS operations will eventually be implemented in an app under
`xila-project/applications`, and Shell will discover unpacked bundles.
Neither feature is part of this host-side build implementation.

## Design decisions

- [0002. Use miniserde for JSON, with one owner for the canonical encodings](../../documentation/decisions/0002-miniserde-json-and-canonical-encodings.md)
- [0003. Keep the crates private and release the binary with release-plz in git-only mode](../../documentation/decisions/0003-private-crates-and-git-only-releases.md)
- [0005. Keep two manifests and sign the complete file inventory](../../documentation/decisions/0005-two-manifests-and-signed-inventory.md)
- [0006. Share the no_std inventory, hash and signing code between host and device](../../documentation/decisions/0006-share-no-std-bundle-code.md)
- [0007. Store executables in executables/ inside a bundle](../../documentation/decisions/0007-executables-directory-in-bundles.md)
- [0008. Carry the launcher shortcut as an ordinary signed file](../../documentation/decisions/0008-shortcut-as-signed-file.md)
- [0009. Generate and check registry documents only with xila-package](../../documentation/decisions/0009-registry-documents-owned-by-xila-package.md)
- [0010. Sign packages in CI with a secret-backed Ed25519 key](../../documentation/decisions/0010-ci-signing-with-secret-backed-key.md)
- [0012. Expose the xila-package command line as a library](../../documentation/decisions/0012-xila-package-command-line-as-library.md)
- [0013. Declare the minimum Xila version in packages instead of an ABI number](../../documentation/decisions/0013-xila-version-instead-of-abi-number.md)
- [0014. Use reverse-DNS identifiers with signed namespace files](../../documentation/decisions/0014-reverse-dns-identifiers-and-namespace-files.md)
