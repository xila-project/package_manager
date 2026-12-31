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

Pass `--signing-key <seed>` to sign with a tagged seed file. Generate a
key pair once with `xila-package key generate <seed> <public-key>`. Omit the
key to build an unsigned archive with a complete SHA-256 inventory.

The on-device installer accepts `wasm32-wasip1` archives, and native archives
whose target is compatible with the target of the firmware. A device with the
Python interpreter also accepts `micropython` archives. Copy the archive to
the device. Only root can install it. When the archive is signed, also copy the
public key and run `sudo package install <archive> --public-key <public-key>` in
Xila. For an unsigned local development build, run
`sudo package install <archive> --allow-untrusted`. The installer still checks
the file hashes. To check a signed archive on the host, run
`xila-package verify <archive> <public-key>`.

A native archive that installs does not always start. The firmware must register
a native loader. Native code runs with full trust. See
[Native packages](https://github.com/xila-project/applications/blob/main/executables/package/README.md#native-packages)
for the rules of the installer.

### Cargo projects

Add package metadata to the application's `Cargo.toml`.

```toml
[package.metadata.xila]
name = "example.xila.weather"
version = "1.0.0"
target = "wasm32-wasip1"
xila_version = "0.1"
artifact = "target/{target}/release/weather.wasm"
shortcuts = ["shortcuts/main.json", "shortcuts/forecast.json"]
resources = ["resources/icon.png"]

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
to Cargo with `--config`.

### Source paths in Cargo builds

Panic locations, `file!()` and debug information hold absolute source paths. The
builder replaces them, so that the executable holds no local directory and the
same sources give the same package on each machine.

| Source directory | Replacement |
| --- | --- |
| Cargo workspace root | `.` |
| Cargo target directory | `target` |
| Cargo home | `/cargo` |
| Standard library sources of the toolchain | `/rustc/<commit>` |
| Path dependency outside the workspace | `<name>-<version>` |

C code that a build script compiles with the `cc` crate also needs flags. The
builder appends `-ffile-prefix-map` flags to `CFLAGS_<target>` and
`CXXFLAGS_<target>`, with the directories of this table and the home directory
as `~`. The C compiler must be GCC 8 or later, or Clang 10 or later. The builder
does not set these variables if a C flag variable of the project contains
`-prefix-map`, or if the project locks `cc` before version 1.2.15. A directory
whose name contains a space, a quotation mark or a backslash gets no flag of its
own, so a parent directory replaces it. A build script that does not read these
variables is not covered.

The builder adds `--remap-path-prefix` flags and `--remap-path-scope=object` to
the flags that Cargo uses for the project. The flags apply to
macros, debug information and coverage data. Diagnostics keep the real paths.
To keep the real paths in debug information, set your own `--remap-path-*`
flag. If the project sets a `--remap-path-*` flag, the builder adds
nothing. This needs Rust 1.95 or later. To find the flags of the project, the
builder first runs `cargo check` on a small package that it writes in
`xila-package/probe` in the Cargo target directory.

### Source paths in Make and CMake builds

The builder passes `-ffile-prefix-map` to the C and C++ compiler. It replaces
the project directory with `.`, the target directory with `target` and the home
directory with `~`. The flags apply to `__FILE__` and to debug information. They
need GCC 8 or later, or Clang 10 or later.

For Make, the builder adds the flags to the `CPPFLAGS` environment variable. The
implicit rules of Make use this variable. A recipe of your own must pass
`$(CPPFLAGS)` to the compiler, and a Makefile must extend the variable
(`CPPFLAGS +=`), not replace it. A `CPPFLAGS ?=` default of a Makefile is lost,
because the environment value replaces it. The builder does not set `CFLAGS`,
because a `CFLAGS ?=` default is more frequent.

For CMake, the builder adds the flags through `CMAKE_PROJECT_INCLUDE`, for the
GCC and Clang compilers. It replaces a `CMAKE_PROJECT_INCLUDE` value of the
project.

### Local path warning

Some paths pass every flag. Examples are `env!("CARGO_MANIFEST_DIR")`, a project
with its own remap flags and a tool that ignores the flag variables. After the
build, the builder searches the executable, the shortcuts and the resources for
the project directory and the home directory. It prints a warning with the file
name and still writes the package. It cannot find a path in compressed data.

### C projects

Place `xila-package.json` next to the Makefile or CMakeLists.txt. Use the
[developer manifest schema](../../schemas/developer-manifest.schema.json)
and set `build.artifact` to the project-relative path of the executable.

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

### Python projects

Place `xila-package.json` next to the program, set `target` to `micropython` and
`build.artifact` to the program. The directory [`examples/python`](examples/python) is a
complete project with one library:

```json
"target": "micropython",
"capabilities": [],
"build": {
  "artifact": "temperature.py",
  "shortcuts": ["shortcuts/main.json"],
  "libraries": ["libraries/units"]
}
```

`build.libraries` lists directories and `.py` files of the project. The builder copies the
`.py` files of each one next to the program, so `import units` finds them. It does not run
the program and downloads nothing. Keep the libraries in the project at a fixed version, for
example with `pip install --target libraries <name>==<version>`, and list the ones that the
program needs. If the license of a library requires its text, add the file to `resources`.

- List the directory of each library, not the directory that holds them. Its name has letters,
  digits and `_`, and it has at least one `.py` file of its own. The builder refuses two
  libraries with the same name, and a symbolic link to a directory.
- The library must work with MicroPython. The builder refuses compiled files (`.so`, `.pyd`,
  `.mpy`) and ignores each other file.
- A package has at most 128 files. The path of an installed Python file has at most 127 bytes:
  `/applications/bundles/<identifier>/executables/<library>/<file>.py`.
- A shortcut starts `/applications/executables/python_application` with the program as the
  first argument, and has `"terminal": true`, because a script writes only text.
- A Python package cannot have a service, because a device runs one script at a time.
- **A Python program has the rights of native code.** `capabilities` cannot limit it, so the
  builder refuses them. Use WebAssembly for code from other people.

[Decision 0046](../../documentation/decisions/0046-package-a-python-application-with-its-libraries.md)
gives the reasons.

### Checks of native programs

For a native target, the builder checks each file in `executables/` that does
not end in `.wasm`. It also checks each other ELF file of a package, such as a
library. It does not check the files in `resources/`. An error names the file,
the target and the format that was found. The checks are:

- the class (32 or 64 bits), the byte order and the machine agree with the target;
- the file type is `ET_DYN`, a position-independent program or a library;
- on Arm and RISC-V, the floating-point calling convention agrees with the target;
- the file has at most 32 program headers, the limit of the loader;
- the Xila version note of the SDK is present, and each Xila version that accepts
  the manifest can run the program.

The builder refuses a native program for an architecture that it does not know.
It knows x86-64, AArch64, little-endian Arm, RISC-V and Xtensa. The
loader has more rules, and the builder does not check them. For example, the
loader refuses a program that needs a dynamic loader (`PT_INTERP`), relocations
that it does not support, another version of the Arm EABI, and instruction set
extensions that the device does not have. The builder also does not compare the
RISC-V flag for RV32E.

### Package contents

The builder copies the executable into `executables/` using the artifact's
filename. In Cargo metadata, use `resources` to list other files to copy to
the same bundle-relative paths. In a C manifest, use `build.resources`.

List zero or more [launcher descriptors](https://github.com/xila-project/applications/blob/main/schemas/shell-shortcut.schema.json)
in `shortcuts` for Cargo or `build.shortcuts` for C. Each path must have the
form `shortcuts/<name>.json`. The builder stages the exact bytes at that path
and includes them in the signed file inventory.

## Build from an existing bundle source directory

### 1. Initialize the developer source directory

```sh
xila-package bundle init ./weather example.xila.weather 1.0.0 wasm32-wasip1 --xila-version 0.1 \
  --entrypoint executables/weather.wasm \
  --display-name Weather
```

`init` creates `weather/xila-package.json` plus `executables/` and `resources/`.
The developer manifest includes identity, package version, minimum Xila
version and [capability requests](../../documentation/capabilities.md). The
command also writes
`shortcuts/main.json`. Pass `--standalone` for an executable or data package
without launcher shortcuts. Place the compiled executable and resources in the
source tree.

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
  shortcuts/main.json
  resources/icon.png
  resources/translations/en.json
  resources/fonts/font.bin
```

The build tool scans **all regular payload files**, excluding the developer
manifest, and creates a canonical runtime manifest with **path, size and
SHA-256 for each binary and resource**. It verifies the output contents before
publishing the bundle directory. It rejects unexpected metadata, symlinks,
invalid shortcut descriptors and unsafe paths. The optional `.xpk` is a
deterministic USTAR distribution archive of the same tree, not an installation
transaction.

**A bundle is its archive, extracted.** Like a macOS `.app`, the directory is
self-contained and runnable as is: extracting a `.xpk` yields exactly this
tree, which the installer moves to `/applications/bundles/<package-id>/`.
`executables/` mirrors Xila's `/applications/executables`, and bundle-local
paths such as `@bundle/executables/weather.wasm` in `shortcuts/main.json` resolve
against the bundle directory. Use `bundle archive` rather than a plain `tar`:
`.xila/manifest.json` must be the first entry (followed by `.xila/manifest.sig`
when signed) so devices can verify the archive while streaming it.

### 3. Sign the complete bundle (optional for local development)

To sign during build, supply a tagged private seed file outside the source directory.

```sh
xila-package bundle build ./weather ./Weather.app --signing-key ./signing/private.seed
xila-package bundle verify ./Weather.app --public-key ./signing/public.key
xila-package bundle archive ./Weather.app ./Weather.xpk
```

The public key file starts with the suite byte. The builder never
generates a private identity silently, and never copies a private key into
the bundle. The developer or release infrastructure manages key storage,
recovery and trust separately. Avoid checking private keys into git.

To create a key pair explicitly:

```sh
xila-package key generate ./signing/private.seed ./signing/public.key --suite ed25519+slh-dsa-sha2-128s
xila-package key public ./signing/private.seed ./signing/public.key  # re-derive later
```

`key` commands are stateless: they only write the paths given, never
overwrite an existing file, and create the seed owner-only (`0600`) on Unix.
The suite defaults to `ed25519`. For a hybrid root, generate a hybrid seed
and pass that seed to `registry root`. To require hybrid package keys,
pass `--package-policy hybrid-required` to `registry root`.
Generate a separate key pair for each package identifier. Store the private seed as a secret in the repository that builds that package.

To sign with a key server, pass an [external signer
file](../../documentation/signed-data.md#external-signer) in place of the seed
file. For a separate signing job, export the exact domain-separated signing message and attach the returned detached signature:

```sh
xila-package bundle build ./weather ./Weather.app
xila-package bundle signing-payload ./Weather.app ./signing/public.key ./to-sign.bin
# Sign ./to-sign.bin with the selected suite. Prefix the signature with its suite byte.
xila-package bundle attach-signature ./Weather.app ./signature.bin ./signing/public.key
xila-package bundle verify ./Weather.app --public-key ./signing/public.key
xila-package bundle archive ./Weather.app ./Weather.xpk
```

The signature covers the domain, tagged signing public key, little-endian
document length and canonical `.xila/manifest.json` bytes. This manifest contains SHA-256 hashes for every
bundle file, including icons, translations, fonts and assets. Altering any
one of them invalidates the bundle, even though the detached signature file
itself is only 64 bytes and remains unchanged. The detached signature is kept
in `.xila/manifest.sig` to avoid signing itself.

A bundle without `.xila/manifest.sig` is for unsigned local development.
Verification **without** `--public-key` checks file integrity, not publisher
identity. Only verification with a caller-trusted public key authenticates
a signature. No trust policy or key-distribution service is implemented here.

### 4. Publish a package entry

To create and operate your own registry, follow [Run a package registry](../../documentation/run-a-registry.md).

Generate the entry from the signed archive and its raw public key.

```sh
xila-package registry entry ./Weather.xpk ./signing/public.key https://xila.example/Weather.xpk ./1.0.0.json
xila-package registry verify ./1.0.0.json ./Weather.xpk
```

The entry pins the package key, archive URL, SHA-256 and size. It copies the
identity, compatibility, capabilities and optional catalog metadata from the
signed manifest. Set `metadata.author` in the developer manifest to display
the author. `registry verify` uses the key in the entry to check the archive
signature and file hashes and compares the signed manifest with the entry.

For first publication, submit the namespace ownership claim for the
identifier. Check the claim's structure locally.

```sh
xila-package registry check-owner ./1.0.0.json ./claim.json
```

The registry submission process checks control of the domain or account.
Continue to use the same package key for later versions. To rotate it,
generate a new key and sign the next generation with the previous seed.

```sh
xila-package key generate ./signing/next.seed ./signing/next.pub
mkdir -p ./registry/rotations/example/xila/weather
xila-package registry rotate example.xila.weather 2 ./signing/private.seed ./signing/next.pub ./registry/rotations/example/xila/weather/2.json
xila-package bundle build ./weather ./Weather-next.app --signing-key ./signing/next.seed
xila-package bundle archive ./Weather-next.app ./Weather-next.xpk
xila-package registry entry ./Weather-next.xpk ./signing/next.pub https://xila.example/Weather-next.xpk ./1.1.0.json --generation 2
xila-package registry check-rotation ./registry ./1.0.0.json ./1.1.0.json
```

Set the developer manifest's version to `1.1.0` before building the new
archive. Submit the rotation JSON and its `.sig` together. Store entries in
`packages/<identifier with dots as slashes>/<version>.json`.

```sh
xila-package registry check ./registry --previous ./approved-registry --archives ./downloads
```

`check` validates the entries, the rotation histories and the presentation
documents under `presentation/`. Each presentation document needs an entry for
the same version. To add one, run `xila-package presentation build` (see
[Presentation document](#presentation-document-readme-and-desk-icon) below),
check the README with `presentation check`, and commit the document at
`presentation/<identifier with dots as slashes>/<version>.json`. With
`--previous`, it preserves the approved entries, rotations and presentation
documents, and checks that new versions use the current key. `--archives` takes the downloaded archives, named after their
URLs. The command reads these files locally.

### Presentation document (README and desk icon)

Catalogs show a README and the desk icon of a package version from its
presentation document
([decision record 0027](../../documentation/decisions/0027-pin-the-package-readme-outside-the-device-path.md)).
Devices never read it. Name the files in a `presentation` section of the
developer manifest. Paths are relative to a source directory. The section
names a README, an icon or both, and `build` refuses any other key:

```json
"presentation": {
  "readme": "README.md",
  "icon": "shortcuts/main.json"
}
```

Build the document with the HTTPS URL of that source directory at the
released commit, in the form
`https://<host>/<owner>/<repository>/<commit>/<directory>/`. The commit is
the full identifier and directly follows the repository. The URL has no dot
segment, percent sign, query or fragment. Relative links and images in the
README resolve against this URL. A catalog loads a README image only when the
resolved URL starts with `https://<host>/<owner>/<repository>/<commit>/`, as a
relative path below the README directory does, and refuses every other image.
This guarantee holds for a host that serves files by commit at that path, such
as `raw.githubusercontent.com`. `build` creates the directories of the output
path:

```sh
xila-package presentation build packaging/calculator.json executables/calculator \
  "https://raw.githubusercontent.com/xila-project/applications/$COMMIT/executables/calculator/" \
  presentation.json
xila-package presentation inspect presentation.json
xila-package presentation check presentation.json executables/calculator/README.md
```

The README is CommonMark in UTF-8, at most 32 KiB. The icon is the
`icon_string` (1 to 8 characters) and `icon_color` of the shortcut. A catalog
verifies the README bytes, not the images that it links. It refuses an image
outside the released commit, and an absolute link to another host or to a
branch can change after the release. Commit images in the README directory or
below it, and link them with relative paths that have no `..` and no leading
`/`.

### 5. Sign the registry (registry maintainers)

Devices pin a **root** key and trust nothing else; see
[registry-trust.md](../../documentation/registry-trust.md) for the model and file formats.

To start a new registry from scratch, `registry init` creates the layout
(`root.json`, `root.json.sig`, `root.pub`, `rotations/`, `packages/`),
generates the root and repository keys, and lists the repository key in
`root.json`. The private seeds go to a directory you choose, outside the
registry, created owner-only (`0600` files); keep the root seed offline:

```sh
xila-package registry init ./registry ~/.xila-registry-keys \
  --suite ed25519+slh-dsa-sha2-128s --package-policy hybrid-required
```

`--suite` selects the suite of the root key and the repository key. It takes the
same names as `key generate` and also defaults to `ed25519`. `--package-policy`
names the suites that the registry accepts for package keys. It defaults to
`ed25519-or-hybrid`. A device verifies the hybrid suite only when its installer
has the feature `slh-dsa-sha2-128s`. Select the suite before the first device
trusts the root key, because a change needs a new root key.

The steps below do the same by hand, with Ed25519 keys, which is also how a root
is rotated.

```sh
# Offline, with the root key: name the online repository key (version must increase).
xila-package key generate ./root.seed ./root.pub
xila-package key generate ./repository.seed ./repository.pub
# Add --firmware-keys ./firmware-public to delegate firmware signing.
xila-package registry root ./root.seed root-2026 ./repository.pub repository-2026 1 ./registry/root.json

# On publication, with the repository key: check, then sign into a new directory.
xila-package registry sign ./registry ./root.pub ./repository.seed ./_site --expires-in-days 30
xila-package registry verify-signed ./_site ./root.pub
```

`registry root` writes `root.json` and `root.json.sig`. Before you write a new
root, move the current one to `roots/<version>.json`; see [Changing the root
key](../../documentation/registry-trust.md#changing-the-root-key). `registry sign`
checks the registry, publishes each root version in `roots/`, signs its entries, copies the package-signed rotations
and creates the signed index. The index uses the signing time unless you
supply `--version`. `verify-signed` checks the published files and rotation
chains from the pinned root. It checks expiry with the current time by
default. Pass `--now 0` to skip the expiry check.

To withdraw a published version that has a security problem, see
[Withdraw a version](../../documentation/registry-trust.md#withdraw-a-version).

A device asks a person to compare the fingerprint of the root key when it adds a
registry. `registry fingerprint` prints this value. To give the key without a
question, use one of these commands:

```sh
# Print the text for `package repository add <name> <url> --root-key <key>`.
xila-package key print ./root.pub
# Write community.json for the storage image of a device.
xila-package registry repository community https://registry.example \
  ./registry/root.json ./root.pub ./repositories
```

Put `community.json` in `/configuration/system/packages/repositories/` of the
image and keep its name. The format is
[repository.schema.json](../../schemas/repository.schema.json). The command reads
the signature from `root.json.sig` and refuses a root that the given key did not
sign. It writes the version of this root as `root_version`. If the root key
changes before the first connection of the device, the device follows the
published `roots/` from this version. With `root_version` 0, it would refuse the
registry.

`registry sign` also writes `catalog.json` into the publication directory from
the registry entries (schema:
[registry-catalog.schema.json](../../schemas/registry-catalog.schema.json)).
This file summarizes each package for the website catalog: identifier,
namespace, optional author, optional summary, optional license, targets, minimum
Xila version, capabilities, latest version by semantic version ordering, all
published version strings, the latest entry path and the archive size of the
latest version in bytes. It also lists the withdrawn versions with their reasons.
The latest version is a withdrawn one only when all versions are withdrawn. When the registry exceeds
500 packages, `registry sign` splits the list into `catalog/<page>.json` files
of up to 500 packages each and writes the page paths in `catalog.json`.
`catalog.json` and `catalog/<page>.json` are not signed and are not trusted.
Devices never read them.

### 6. Create, sign, verify and inspect firmware update files

The `firmware-update` Cargo feature (enabled by default in `xila-package-builder`)
adds `xila-package firmware` commands and exports the `firmware` library module
for `xila firmware` in `xila-project/tools`. All four commands run offline so
the firmware signing seed stays off network-connected machines.

`--partition-table` takes the binary partition table of the board, as
`nanoflash layout write` creates it. The file must be a complete 3,072-byte
ESP-IDF partition table: the bytes that the device reads at the partition table
offset. The commands refuse other files, for example an empty file or a CSV
partition table. The manifest holds the SHA-256 of the whole file, so a device
compares the digest of that flash range.

```sh
# Wrap a raw application image in an unsigned 192-byte update manifest.
xila-package firmware create ./application.bin ./unsigned.xfu \
  --board wt32-sc01-plus --partition-table ./partition-table.bin \
  --xila-version 0.1.3 --security-version 1

# Offline, with a tagged Ed25519 firmware seed listed in root.json:
xila-package firmware sign ./unsigned.xfu ./signed.xfu --signing-key ./firmware.seed

# Inspect unauthenticated manifest fields (prints whether a signature is present):
xila-package firmware inspect ./signed.xfu

# Verify signature, root chain, board, partition table, security floor, slot size and SHA-256:
xila-package firmware verify ./signed.xfu \
  --root ./root.json --root-public-key ./root.pub --minimum-root-version 1 \
  --board wt32-sc01-plus --partition-table ./partition-table.bin --minimum-security-version 1 \
  --slot-size 6291456 --output ./verified-application.bin
```

With `--no-default-features`, the `firmware` subcommand and module are omitted
and `xila-firmware-manifest` is not compiled.

### 7. Build, sign and verify TLS trust anchor files

The `anchors` command set creates the signed trust anchor files that Xila Core
reads from `/system/trust/anchors` for verified HTTPS. It needs the Cargo feature
`trust-anchors` (on by default). All operations work offline.

A file is named by the 64 lowercase hexadecimal digits of the SHA-256 of the
subject of its anchors. It holds one to eight anchors that share this subject and
has at most 4,096 bytes. A 64-byte Ed25519 signature of the publisher comes first.
The format has no algorithm identifier: the domain `XILA-TLS-ANCHORS-V1` fixes
Ed25519. This is [decision 0028](../../documentation/decisions/0028-sign-tls-trust-anchor-files-with-a-publisher-key.md).

The publisher key is not a package, registry or root key. Keep its private seed
offline and never use it for another purpose.

```sh
# Once: create the publisher key pair. The seed file has mode 0600 and starts with
# XILA-TLS-ANCHOR-SEED-V1, so only "anchors sign" accepts it and the package,
# registry and firmware commands refuse it. The command
# prints the 64 hexadecimal digits of the public key, which firmware builds take as
# XILA_TLS_ANCHOR_PUBLIC_KEY, and writes them to the second file.
xila-package anchors key generate ./publisher/anchors.seed ./publisher/anchors.pub

# Convert a directory of DER certificates (*.der) into unsigned files, then sign
# them. Both commands create a new output directory and refuse an existing one.
xila-package anchors build ./certificates ./anchors-unsigned
xila-package anchors sign ./anchors-unsigned ./anchors --signing-key ./publisher/anchors.seed

# Check every file as a device does: name, structure, limits and signature.
xila-package anchors verify ./anchors --public-key ./publisher/anchors.pub
```

`build` uses the same `rustls-webpki` conversion as Core (subject, subject public
key info and name constraints), and stores identical anchors once. It fails when a
subject has more than eight anchors or a file exceeds 4,096 bytes. `sign` accepts
only unsigned files and the Ed25519 seed that `anchors key generate` wrote. Copy the files of `./anchors` into the
file system image directory that `XILA_TRUST_ANCHORS_DIRECTORY` names.
Publishing the signed set as a registry package is not available yet
([issue 158](https://github.com/xila-project/package_manager/issues/158)).

### 8. Sign and verify the lists of a fleet

The `fleet` command set writes the signed lists of the exact packages that each
group of devices must run ([decision
0033](../../documentation/decisions/0033-pin-exact-packages-in-fleet-lists.md)).
It needs the Cargo feature `fleet` (on by default). All operations work offline.

Write the source of the list of one group. An unknown field is refused.

```json
{
  "fleet": "com.example.greenhouses",
  "group": "north",
  "registries": [
    {
      "url": "https://registry.example.com",
      "packages": [{ "name": "com.example.gateway", "version": "1.4.0" }]
    }
  ],
  "remove": ["com.example.old"]
}
```

The directory of the option `--registries` has, for each registry, the
repository file `<name>.json` of the devices (see `registry repository`) and a
copy of the signed site in `<name>/`. The copy needs the root, the index and the
entries of the list, with their signatures.

```sh
# Write ./site/1/north.list. Add --dry-run to see only the difference.
xila-package fleet sign ./north.json ./fleet.seed ./site --registries ./registries
# Check all the lists of the site as a device does.
xila-package fleet verify ./site ./fleet.pub
# Also look for versions of the lists that a registry withdrew.
xila-package fleet verify ./site ./fleet.pub --registries ./registries
```

`fleet sign` verifies each registry from its root key and refuses an expired
index. It takes the SHA-256 of each archive from the registry entry. It refuses a
version that the registry does not list, and a lower version than in the previous
list unless you give `--allow-older`. It verifies the previous list of the site
and gives the new list the next version. Without a change, it writes nothing.
An [external signer file](../../documentation/signed-data.md#external-signer) can
replace the seed file.

With `--registries`, `fleet verify` shows each version of the lists that a registry
withdrew: the package, the version, the address of the registry, the reason and the
lists that name it. It then ends with the exit status 1. It verifies each registry as
`fleet sign` does, but reads only the root and the index. An expired index, or a
version that the registry does not list, is an error. The command needs no fleet key.

```sh
# Sign the change from the fleet key to the spare key, before you need it.
xila-package fleet rotate com.example.greenhouses 2 ./fleet.seed ./spare.pub ./prepared/2.json
# Write fleet.json and fleet.list for a device of the group, and show what it will follow.
xila-package fleet device ./site north https://fleet.example.com ./fleet.pub ./image
```

See [Run a fleet](../../documentation/run-a-fleet.md) for the complete procedure.

### 9. Get the registry files for a device without a network

A device without a network installs an archive with
`package install ARCHIVE --registry-files DIRECTORY`. This command makes the
directory on a computer:

```sh
# xila.json is the repository file of the device: the address and the root key.
xila-package registry download ./xila.json ./clock-0.5.2.xpk ./registry-files
```

Take the repository file from the storage image of the device, or write it with
`registry repository`. The command reads the name and the version from the
archive. It downloads only the files that the device can need, with their
signatures, at their paths in the registry:

- `root.json` and `index.json`;
- the entry of this version;
- each rotation record of the package, up to the key of this version;
- `roots/<version>.json` from the `root_version` of the repository file, only when
  its key did not sign the present root.

The command verifies the files as the device does, then the archive against its
entry. After an error it writes no directory. It also refuses an index that has
expired, a withdrawn version and an existing output directory.

The index expires, so download the files again for each installation. The device
verifies everything again. It can still refuse the files when it accepted a later
root or index before.

**A device without a network does not learn that the registry removed a repository
key.** A root has no expiry date. The device and this command accept each signed
root from the `root_version` of the repository file. A person who has a removed key
can thus prepare files with the older root, and the device accepts them. Only HTTPS
protects the download against an older root. Run this command yourself, and do not
use a directory from another person. The command prints the version of the root:
compare it with the version that the registry publishes.

The command needs `curl` in `PATH`. It ignores the configuration file of `curl`,
uses only HTTPS and follows at most 5 redirects.

## Compatibility and scope

The legacy `xila-package manifest generate/update` and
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
- [0023. Remap local source paths in package builds](../../documentation/decisions/0023-remap-source-paths.md)
- [0040. Download the registry files for a device without a network](../../documentation/decisions/0040-download-the-registry-files-for-a-device-without-a-network.md)
