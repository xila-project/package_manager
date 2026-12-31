# Registry trust model

Each package has its own signing key. The repository key authenticates
a registry entry that pins the package key for one identifier and version.
The package key authenticates the manifest. The manifest authenticates each
file by SHA-256.
Registry entries use format 5. The root uses format 3 and the index uses format 3.

## Keys and files

| Key | Signs | Source of trust |
|---|---|---|
| Root | `root.json` | Pinned on the device or listed in the previous trusted root |
| Repository | `index.json` and registry entries | Listed in the trusted root |
| Firmware | Firmware update manifests | Listed in `firmware_keys` in the trusted root |
| Package | Package manifests and rotations to the next generation | Pinned in a signed registry entry on first installation, then recorded in the installed origin |

Use separate keys for these roles. Each package identifier uses distinct keys,
including its retired keys.

Paths are relative to the registry root. Replace the dots in an identifier
with directory separators. For example, the entry for
`dev.xila.clock` version `1.0.0` is `packages/dev/xila/clock/1.0.0.json`.

| File | Format version | Signature domain |
|---|---|---|
| `root.json` | 3 | `XILA-REGISTRY-ROOT-V3\0` |
| `roots/<version>.json` | 3 | `XILA-REGISTRY-ROOT-V3\0` |
| `index.json` | 3 | `XILA-REGISTRY-INDEX-V3\0` |
| `packages/<identifier>/<version>.json` | 5 | `XILA-REGISTRY-ENTRY-V5\0` |
| `rotations/<identifier>/<generation>.json` | 2 | `XILA-PACKAGE-KEY-ROTATION-V2\0` |
| `presentation/<identifier>/<version>.json` | 1 | `XILA-REGISTRY-PRESENTATION-V1\0` |

The exact bytes that each signature covers (domain, tagged public key,
little-endian length, canonical JSON), the suite tags and the key roles are
specified in [signed-data.md](signed-data.md), with golden fixtures in
`tests/fixtures/golden/`.

Each detached signature starts with the suite byte. Both hybrid signatures
cover `domain || suite byte || public key payload || u32_le(document length) ||
canonical JSON`. The index lists each entry and rotation by path, SHA-256 and
size, sorted by path. The previous package key signs its rotation. The builder
copies that signature to the published site.

Root metadata specifies an allowed suite set for each role. A hybrid boot
pin requires a hybrid root. A root update can advance each role from
`ed25519` through `ed25519-or-hybrid` to `hybrid-required`. The previous root
authorizes the update. A package that uses the hybrid cannot rotate to a
classical key. Keep the current authenticated root and its policies when
you persist trust state across reboot.

A presentation document (decision record 0027) pins the README of one
package version by URL, size and SHA-256 and carries its desk icon. The
repository key signs it. The index does not list it, because devices read the
index and never need it. `registry check` requires a registry entry for the
same identifier and version, and `--previous` keeps published documents
immutable. `registry verify-signed` verifies the signature of each document
and refuses a signature file without its document.

`TrustedRoot::verify_presentation` (manager feature `presentation`) verifies
the signature and that the document names the expected package and version,
so a signed document of another version cannot replace it. It is for a
catalog that holds the root key, such as a future on-device store. The
website catalog does not verify the signature: it reads the document from the
registry host over HTTPS, then checks only the README size and SHA-256
(website decision record 0014, xila-project/website#306). Its trust in the
pinned values therefore rests on TLS to the registry host. No catalog
verifies the images that the README links.

`registry sign` also writes an unsigned `catalog.json` summary (and
`catalog/<page>.json` pages above 500 packages) for the website catalog.
This catalog is not signed and is not trusted. Devices never read it. For the
latest version of each package it names the presentation document and copies
its icon.

The [entry schema](../schemas/registry-entry.schema.json) defines
`package_key` as a generation and a tagged canonical Base64 key. The entry also pins the archive URL, SHA-256 and
size. The [rotation schema](../schemas/registry-rotation.schema.json) defines
the identifier, next generation, previous key and new key. The first key is
generation 1. Generations increase by one, without a maximum. Each rotation
document can contain up to 1024 bytes. A device reads at most 32 records in one
synchronization. A device that is more than 32 generations behind the entry of a
package refuses the upgrade: remove the package and install it again.

## Firmware signing

Root format 3 requires `firmware_keys`. An empty list authorizes no updates.
To delegate firmware signing, give `xila-package registry root` the option
`--firmware-keys <directory>`. Supply one to four public keys in files named
`<identifier>.pub`. Use a dedicated directory and keep the private seeds
offline. Only tagged Ed25519 keys can sign a firmware manifest, so
the command refuses a key of another suite.

To revoke a key, issue a higher root version without it. Replace the verifier
when the new root is accepted. A firmware key cannot share a component with
a pinned root, a current root or repository key, or a package key. Check
the complete registry against the new root before publication.

Format 3 replaces format 2. Sign the new document offline. Deploy readers
for the new format and the signed root together.

## First publication

An identifier uses at least three lowercase components, such as
`dev.xila.clock` or `io.github.alice.weather`. The namespace is every
component except the last. Components contain lowercase ASCII letters, digits,
hyphens and underscores. Each component starts and ends with a letter or a
digit and has at most 63 bytes. The complete identifier has at most 96 bytes.

The first entry pins generation 1 after registry submission checks ownership of
the exact namespace. The [claim schema](../schemas/registry-namespace.schema.json)
accepts these owner kinds.

- A `domain` owner proves control through a token at
  `https://<domain>/.well-known/`. The namespace is the reversed domain,
  with no underscores.
- A `github` or `gitlab` owner proves control of the account named by
  `io.github.<account>` or `io.gitlab.<account>`.

`registry check-owner` checks the claim against the entry. The registry
submission process performs the external ownership check before acceptance.
The manifest can carry an optional `metadata.author` for catalog display.

## Later publications and rotation

Keep approved entries and rotations immutable. Run `registry check` with
`--previous` pointing to the approved checkout to enforce this rule and require
new versions to use the current generation. Use `--archives` to check the
archive digest, manifest signature and file hashes. The checker validates
each generation in order and rejects reused keys.

To transfer or rotate a key, create and sign the next rotation with the current
seed. Add both the JSON and its detached signature to the checkout. Use the new
key and generation for subsequent versions of the same identifier. Keep the
rotation history available so a device can skip package versions.

Make a backup of the seed. There is no recovery process for a lost seed. Without the
seed, and without a rotation that the seed signed before, the identifier gets no more
updates: the registry check and the installer require the signature of the previous
key. An installed version stays. The proof that you own the namespace does not
replace the seed.

The migration uses the new entry, index and origin formats and reverse-DNS
identifiers for all packages. The old developer-key and namespace
authorization formats are retired. Published releases and tags are preserved.

## Withdraw a version

> [!WARNING]
> Do not sign a withdrawal while a device in use has an installer without
> [applications#722](https://github.com/xila-project/applications/pull/722). That
> installer refuses the complete index, so the device can install and upgrade no
> package from the registry. Update the firmware of the devices first.

A published version can have a security problem. The registry can withdraw it with
a reason ([decision 0035](decisions/0035-withdraw-a-version-in-the-signed-index.md)):

```sh
xila-package registry withdraw ./registry dev.xila.clock 0.1.0 --reason "Unsafe parser, use 0.2.0" --dry-run
```

Without `--dry-run`, the command writes `withdrawals/dev/xila/clock/0.1.0.json`.
`registry reinstate` removes this file. Sign and publish the registry after each
change. The index then has the member `withdrawn` in the record of the version.

- A device refuses to install the version, and an upgrade skips it.
- An installed version stays and runs. `trust::withdrawal` gives the reason for a
  warning.
- The owner of a fleet finds the withdrawn versions of the lists with
  [`fleet verify --registries`](run-a-fleet.md#look-for-withdrawn-versions).
- The entry and the archive stay published and immutable.
- A device that did not see the new index can accept an old one until it expires.

## Changing the root key

`roots/<version>.json` holds each version of `root.json` with its signature, the
current version included. A device follows them when no root key that it saved
signed the current `root.json`. The key that signs a root must be in the
`root_keys` of that root, so a change of the root key takes two versions
([decision 0029](decisions/0029-publish-each-root-version.md)):

1. Move the current `root.json` and `root.json.sig` to `roots/<version>.json`
   and `roots/<version>.json.sig` in the checkout. Do not change their bytes.
2. Offline, sign the next version with the old root key. Name the new root key
   with `registry root --next-root-public-key <file> --next-root-id <name>`.
3. Move this version to `roots/` too. Offline, sign the version after it with
   the new root key, without the two options.
4. Replace `root.pub` with the new public key. New firmware pins this key.

Do steps 1 and 2 in one publication. You can do steps 3 and 4 later. For a new
root with the same root key, do step 1 and sign the next version.

`registry check` refuses a gap in the versions and a version that the one before
it did not authorize. With `--previous`, it also refuses a new root when the
approved one is not in `roots/`. `registry sign` publishes the current version
in `roots/`, so do not add that file to the checkout.

## Device verification

1. Authenticate `root.json` with `TrustedRoot::bootstrap` from the pinned root.
   Pass the highest accepted root version and the suite policies returned by
   `TrustedRoot::policy_floor`. Use a default `PolicyFloor` only for first
   installation. The installer saves the policy floor and the root version in
   one state record. If the stored floor requires a hybrid root, bootstrap
   requires a hybrid pin. Save the root keys of the accepted root.
   At the next synchronization, use `TrustedRoot::resume` with the saved keys
   in place of the pin. When it reports `InvalidSignature`, apply each file of
   `roots/` in turn from the saved version (see
   [Changing the root key](#changing-the-root-key)). Read detached signatures
   within the limit derived from the trusted signing keys.
2. Fetch the signature of the index, then authenticate the index with
   `read_index` while it arrives. Give the `Content-Length` of the response as
   the length. Pass the highest accepted
   index version and the current time. Without a time, the reader does not
   check the expiry. Persist the accepted versions and check each entry and
   rotation with `check_listed`. It refuses the entry of a withdrawn version.
3. Authenticate the selected entry with `verify_entry`. Check that the
   requested identifier and version match the entry. Obtain its signing key
   with `package_key`.
4. Check the archive size and digest. Verify the manifest signature with the
   entry's package key, check the manifest against the entry, and verify each
   file hash. Seal the verified staging directory.
5. Record the verified key in the new origin. For an upgrade, fetch the rotation
   records and signatures of the generations that `trust::rotation_generations`
   gives for the installed origin and the entry. Pass these records in order to
   `TrustedRoot::verify_key_continuity` to check the authenticated suite policy
   and role separation. Pass the records to `installation::activate` as well.
   It checks continuity against the stored origin
   before writing the installation journal. The journal commits the new
   bundle and origin together or restores the previous origin on rollback.

A device without a network can read the same files from a local directory with
the layout of the registry. `xila-package registry download` makes this directory
for one archive.

With no index, the entry signature authenticates its origin. Index version and
expiry checks require the index. Archive signatures authenticate content.

Native packages follow the same rules as Wasm packages. The signed entry names
the `target` of the archive, so an entry with a native target authorizes that
native archive. No separate grant exists. The device also checks that the
[target is compatible](#target-compatibility).

Native code runs with full trust, and no tool checks what it does. The
submission workflow of the Xila registry never merges a native entry
automatically: the maintainer reviews it and merges it. This review is a
procedure, because the branch rules require no approval. If you run a registry,
review each native entry before you sign it.

## Installation planning

`xila_package_manager::planner` (feature `planner`, `no_std + alloc`) chooses
what to install. `IndexCatalog` lists the versions of a package from the
authenticated index, newest first, and fetches only the entries it considers,
running `verify_entry` and `check_listed` on each. `plan` then:

- keeps an installed version that satisfies every requirement, unless the
  package was requested with `Options::upgrade`;
- otherwise selects the first version that satisfies every requirement known
  so far and is `compatible` with the device target and running Xila release;
- never revisits a selection: a later requirement that it does not satisfy is
  an `Error::Conflict`, as is a kept package whose dependency would change to
  a version it does not accept;
- rejects dependency cycles, downgrades (unless allowed), entries for another
  package or version than the one asked for, and work beyond `Limits`
  (packages, fetched entries, dependencies per package, depth).

The result lists `Install`, `Upgrade` and `Downgrade` steps, each package after
its dependencies, with the authenticated entry. For each step the caller
downloads the archive, checks its size and SHA-256, verifies it with
the entry's `package_key` and hands it to the local installer, which owns every
change to the device.

Dependency requirements are written `*`, `=VERSION`, `>=VERSION` or
`^VERSION`. Registry entries and manifests do not declare dependencies yet, so
`IndexCatalog` candidates currently have none; the planner already handles
them for other catalogs, such as `MemoryCatalog`.

## Several repositories

A device can use several registries. Each configured repository
([repository.schema.json](../schemas/repository.schema.json)) has a local
`name`, an HTTPS `url`, the `root_key` trusted for it and the highest
`root_version` and `index_version` accepted. The state file of the installer
holds this object in its field `repository`. The installer defines the other
fields: `format_version`, the policy floor, the root keys and the repository
keys. The schema does not describe them. The installer refuses a state file with
another `format_version`.

- **Adding a repository** pins its root key. Pass the key obtained out of band,
  or accept it on first use: `TrustedRoot::first_use` checks that `root.json` is
  signed by one of its own root keys and returns that key; the device shows its
  `fingerprint` and pins it only after the user confirms. The transport does
  not authenticate the server, so the fingerprint is what must be compared.
  `xila-package registry fingerprint root.pub` prints the expected value.
- **A repository file in a storage image** pins a root key and holds the version
  of a root that this key signed. `xila-package registry repository` checks the
  signature of `root.json` and writes the file. If the root key changes before
  the first connection, the device follows `roots/` from this version. With
  `root_version` 0, the pinned key must sign the current root.
- **Resolving** a package: `candidates` lists the entry paths to try (an exact
  version, or every listed semantic version newest first), and `compatible`
  keeps the first entry compatible with the device's target and running Xila
  version. A name found in
  several repositories is ambiguous: the user must choose the repository.
- **Origin**: each installed package records its repository, archive hash and package key
  ([package-origin.schema.json](../schemas/package-origin.schema.json)). Updates
  require the same repository and package key continuity. A local installation
  can pin the key of its developer. `Mode::UpgradeDiscardingKey` drops this pin
  for a local archive without a key, only between two local origins. An
  installer offers it only as an explicit choice of the user. The version and
  name rules still apply.
  Installing, upgrading and removing a package, and recording its origin, are
  crash-consistent transactions: see
  [installation transactions](installation-transactions.md).

## Target compatibility

A package's `target` is a Rust target triple, dots included
(`thumbv8m.main-none-eabihf`). `wasm32-*` packages are WebAssembly and run in
the virtual machine; the device installer accepts only `wasm32-wasip1`. Every
other target is native and runs directly on the processor. One target is not a
triple: `micropython` marks a Python program, which the interpreter of the device
runs with the rights of native code.

`compatible` checks the target with
`xila_package_manifest::target_compatible`, and the Xila version. Equal
targets match. Otherwise everything after the architecture (vendor, operating
system, binary interface) must be equal, and the device architecture must
provide every instruction the package may use:

- RISC-V: same width, same base (`i` or `e`), same floating-point extensions
  (`f`, `d`, `q`, which set the calling convention), and the package's other
  extensions a subset of the device's (`g` is `imafd`). `riscv32imc` runs on
  `riscv32imac`, not the reverse.
- Arm M-profile: `thumbv6m` runs on every later profile, `thumbv7m` on
  `thumbv7em` and `thumbv8m.main`, and `thumbv8m.base` on `thumbv8m.main`.
  `thumbv7em` needs `thumbv7em`, since the DSP extension is optional in
  `thumbv8m.main`.
- Any other architecture (WebAssembly, Xtensa) matches exactly.

`xila-package target compatible <package> <device>` applies the same rule.

The package's `xila_version` is also its native binary interface version:
there is no separate number per target, so a native package is rebuilt for
each Xila release it supports.

## Limits and follow-ups

- A device that did not yet see the root that removes a root key still trusts
  this key.
- Rollback protection depends on the device persisting versions; on unprotected
  flash this is best effort.
- Signatures do not grant capabilities or permissions; installation policy is
  a separate decision.
