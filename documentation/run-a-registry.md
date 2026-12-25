# Run a package registry

This guide is for a device maker that wants its own package registry: a
directory of signed files on an HTTPS server, with no program on the server.
[Registry trust model](registry-trust.md) describes the files and the checks of a
device.

Read [Limits](#limits) before you start. Of the published board images, only the
WT32-SC01 Plus can install packages over HTTPS, and its installer is older than
the one that this guide describes: Applications commit `ebae352f`.

## Keys

| Key | Signs | Location of the private seed |
|---|---|---|
| Root key | `root.json` | A computer without a network connection, and a backup |
| Repository key | The index and the entries, at each publication | The computer that signs the registry on a schedule |
| Package key, one for each package | The package archives | The computer that builds the package |

A seed file is not encrypted. The person who can read it can sign. If you lose
the root seed, you cannot replace a key. You must then create a new registry and
add it on each device.

A program, for example a client of a key server, can sign in place of a seed file.
Its key must have the suite that `root.json` requires. This guide requires hybrid
keys. The release 0.8.0 of step 1 cannot read the file that names the program: use
the build of `main`. See [External signer](signed-data.md#external-signer).

This guide uses the suite `ed25519+slh-dsa-sha2-128s` (hybrid) for all the keys.
A device needs the Cargo feature `slh-dsa-sha2-128s` of the installer to verify
it. The Espressif board images that contain the installer enable it.

## 1. Install the builder

The commands need Linux, `curl`, `jq`, the GNU core utilities, and Rust 1.95 or
later for the example package. Run all of them in one working directory.

Download `xila-package` 0.8.0 and verify its SHA-256. This example is for Linux
on x86-64.

```sh
release=https://github.com/xila-project/package_manager/releases/download/xila-package-builder-v0.8.0
archive=xila-package-x86_64-unknown-linux-gnu.tar.gz
curl --fail --location --remote-name "$release/$archive"
echo "49c09a6706437153ed4602930bb0d9725698530b22a248830923b43e3d15ea38  $archive" | sha256sum --check
tar -xzf "$archive"
```

Move `xila-package` to a directory of your `PATH`.

Two commands in [step 8](#8-add-the-registry-on-a-device) are later than this
release. They need a build of `main`, with Rust 1.100:

```sh
cargo install --locked --git https://github.com/xila-project/package_manager --root builder-main xila-package-builder
```

In this guide, `xila-package` is the release 0.8.0 and
`builder-main/bin/xila-package` is the build of `main`. The two programs print
the same version number.

## 2. Create the keys

```sh
mkdir -m 700 offline signing package-keys
xila-package key generate offline/root.seed offline/root.pub --suite ed25519+slh-dsa-sha2-128s
xila-package key generate signing/repository.seed signing/repository.pub --suite ed25519+slh-dsa-sha2-128s
xila-package key generate package-keys/hello.seed package-keys/hello.pub --suite ed25519+slh-dsa-sha2-128s
```

The command never replaces an existing file. Make a backup of `offline/` now.

In production, keep `offline/` on the computer without a network connection.
Copy only `root.pub`, `root.json` and `root.json.sig` from it, and only the public
keys to it.

## 3. Create the registry

`registry/` is the source of your registry. It contains no private seed, so you
can keep it in Git.

```sh
mkdir -p registry/packages
cp offline/root.pub registry/root.pub
xila-package registry root offline/root.seed root-1 signing/repository.pub repository-1 1 registry/root.json --package-policy hybrid-required
xila-package registry fingerprint registry/root.pub
```

`root-1` and `repository-1` are names that you select for the keys. The number
`1` is the version of the root. With `hybrid-required`, the registry and the
devices refuse a package key that is not hybrid.

The last command prints the fingerprint of the root key, for example
`f30a ed3e 44ad 81e9 6a0d 47e4 f232 10c0`. Give this value to the persons who
configure the devices, through a channel other than the registry server.

## 4. Add a package

A package identifier has at least three components. Start it with a domain that
you own, in reverse order. The
[builder README](../crates/builder/README.md#build-from-a-project) describes the
other fields of the package metadata, launcher shortcuts and C projects.

```sh
rustup target add wasm32-wasip1
cargo new --vcs none hello
cat >> hello/Cargo.toml <<'TOML'

[package.metadata.xila]
name = "com.example.hello"
version = "1.0.0"
target = "wasm32-wasip1"
xila_version = "0.1"
artifact = "target/{target}/release/hello.wasm"
shortcuts = []
TOML
```

Build the archive, sign it with the package key and write the registry entry.

```sh
mkdir -p archives registry/packages/com/example/hello
xila-package build hello --signing-key package-keys/hello.seed --output archives/com.example.hello-1.0.0.xpk
xila-package registry entry archives/com.example.hello-1.0.0.xpk package-keys/hello.pub https://packages.example.com/archives/com.example.hello-1.0.0.xpk registry/packages/com/example/hello/1.0.0.json
xila-package registry check registry --archives archives
```

The path of the entry contains the identifier, with a directory separator in
place of each dot, and the version. The URL is the final address of the archive.
Its last component must be the name of the file in `archives/`. `registry check`
reads this directory and downloads nothing.

A published entry is immutable. To correct a package, publish a new version.
`registry check` finds a change to a published file when you add
`--previous <directory>` with a copy of the last published `registry/`.

## 5. Sign the registry

This script makes a new signed site and then moves the symbolic link `current`
to it, so the server never serves a part of a publication.

```sh
cat > sign-registry.sh <<'SCRIPT'
#!/bin/sh
set -eu
site="site-$(date +%s)"
xila-package registry check registry --archives archives
xila-package registry sign registry registry/root.pub signing/repository.seed "$site" --expires-in-days 30
cp -R archives "$site/archives"
ln -s "$site" current.new
mv -T current.new current
SCRIPT
sh sign-registry.sh
```

The version of the index is the time of the signature. A device refuses an index
with a lower version than the last one that it accepted. Do not sign with a clock
that is wrong, and do not publish an older site again. The script keeps the older sites. Delete them when you do not need them.

## 6. Publish the site

Serve the directory `current` over HTTPS, at the URL that you used in the
entries. For this example, `https://packages.example.com/root.json` must return
the file `current/root.json`. The devices need these properties of the server:

- It supports TLS 1.3 with AES-128-GCM and P-256.
- Its certificate chain ends at a root in the trust store of the devices. See
  [Limits](#limits).
- It returns the exact bytes of each file. It can redirect to another HTTPS URL,
  at most five times.
- It sends `Content-Length` with `index.json`. The signature covers the length, and
  a device that reads the index as a stream needs it first.
- It needs no password. The installer cannot send credentials, so each person
  who knows the URL can read the registry and the packages.

A device refuses an `index.json` that does not agree with its `index.json.sig`.
Thus, clear each cache in front of the server at each publication, and use a host
that replaces the site in one step. The
[publication workflow of the Xila registry](https://github.com/xila-project/registry/blob/main/.github/workflows/publish.yml)
is an example for GitHub Pages.

Read the index from another computer. The second command prints its expiry date.

```sh
curl --fail --silent --show-error https://packages.example.com/index.json --output index.json
date --date "@$(jq .expires index.json)"
```

## 7. Sign again on a schedule

The index expires 30 days after the signature. Run `sign-registry.sh` each week,
also when no package changes. Three signatures in sequence can then fail before
the index expires. This `cron` line runs it each Monday at 04:17:

```text
17 4 * * 1  cd /srv/registry && sh sign-registry.sh
```

Give `cron` a `PATH` that contains `xila-package`. The computer that signs needs
the repository seed, but not the root seed. If the server is a different
computer, add the upload to the script.

Monitor the expiry on a different schedule. This command fails when the index of
the local site expires in less than 14 days:

```sh
xila-package registry verify-signed current registry/root.pub --now "$(($(date +%s) + 14 * 86400))"
```

Also check the date of the published index, as in step 6, because a signature
without an upload does not help the devices.

After the expiry date, the devices cannot add the registry, and they cannot find,
install or upgrade its packages. The installed packages continue to operate:

```text
package: example: index.json rejected: registry index has expired; compare the clock of this device with `date`
```

To correct the problem, sign and publish the site. The devices need no action.

## 8. Add the registry on a device

Only root can change the repositories. Use one of these three methods. The name
`example` is a local name that you select.

### Compare the fingerprint

```text
sudo package repository add example https://packages.example.com
```

The device prints the root key and its fingerprint, then asks for a
confirmation. Answer `y` only if all eight groups are equal to the value of
step 3. Do not use a fingerprint that comes from the registry server.

### Give the root key

The device then asks no question. It refuses a registry with another root key.
Print the key as text on your computer, with the build of `main`:

```sh
builder-main/bin/xila-package key print registry/root.pub
```

Without this build, `jq -r '.root_keys[0].public_key' registry/root.json` prints
the same text for the registry of step 3. Give the text to the device:

```text
sudo package repository add example https://packages.example.com --root-key <key>
```

Do not use `--yes` in place of the key. It accepts each root key that the server
sends.

### Put the registry in the storage image

Write the repository file with the build of `main`:

```sh
builder-main/bin/xila-package registry repository example https://packages.example.com registry/root.json registry/root.pub repositories
```

The command never replaces a file. It refuses a root that this key did not sign,
and it records the version of the root. Thus, a device can follow a change of the
root key that you make before its first connection.

Give the file to the image task of your board, in a checkout of
[Platforms](https://github.com/xila-project/platforms/blob/main/tools/fs_image/README.md)
at commit `928727dc` or later. The path is absolute or relative to this checkout:

```text
mise run image:wt32-sc01-plus -- --repository /path/to/repositories/example.json
```

The tasks `image:wt32-sc01` and `image:headless-seed <board>` take the same
option. Keep the name of the file: it must be the field `name` with `.json`.

### Remove the Xila registry

The published images contain the registry `xila` of the project. If a package
identifier is in two registries, the installer refuses it until you give
`--repository`. To use only your registry, add `--no-xila-repository` to the image
task, or run `sudo package repository remove xila` on the device.

## 9. Install and update

```text
package repository list
package search hello
sudo package install com.example.hello
```

To publish an update, increase `version` in `[package.metadata.xila]`. Do step 4
again from the build, with the same package key and the new version in the names
of the two files and in the URL. Do not change the older entry and its archive.
Then sign and publish the site, and upgrade the package on the device:

```text
sudo package upgrade com.example.hello
package list
```

A package upgrades only from the registry that installed it. The device does not
search for updates by itself.

To replace a package key, follow
[the rotation steps of the builder README](../crates/builder/README.md#4-publish-a-package-entry).

## Replace the repository key

Do this when a person who must not sign has the seed, or when you lose it. Move
the current root to `roots/`, then sign the next version with the root key. Do
not change the bytes of the moved files.

```sh
mkdir -p registry/roots
mv registry/root.json registry/roots/1.json
mv registry/root.json.sig registry/roots/1.json.sig
xila-package key generate signing/repository-2.seed signing/repository-2.pub --suite ed25519+slh-dsa-sha2-128s
xila-package registry root offline/root.seed root-1 signing/repository-2.pub repository-2 2 registry/root.json --package-policy hybrid-required
```

Change the name of the seed in `sign-registry.sh` to `repository-2.seed`, run the
script and publish the site. The devices need no action, even if the old key
signed an index with a very high version.

A device trusts the old repository key until a `sudo package install` or
`sudo package upgrade` command reads the new root. `package search` does not save
the new root.

## Replace the root key

The change takes two versions of the root, because the old key must authorize the
new key ([Changing the root key](registry-trust.md#changing-the-root-key)).

**First version.** Sign it with the old root key, and name the new root key in
it. If the current version is 2:

```sh
mv registry/root.json registry/roots/2.json
mv registry/root.json.sig registry/roots/2.json.sig
xila-package key generate offline/root-2.seed offline/root-2.pub --suite ed25519+slh-dsa-sha2-128s
xila-package registry root offline/root.seed root-1 signing/repository-2.pub repository-2 3 registry/root.json --package-policy hybrid-required --next-root-public-key offline/root-2.pub --next-root-id root-2
```

**Second version.** Sign it with the new root key only:

```sh
mv registry/root.json registry/roots/3.json
mv registry/root.json.sig registry/roots/3.json.sig
xila-package registry root offline/root-2.seed root-2 signing/repository-2.pub repository-2 4 registry/root.json --package-policy hybrid-required
cp offline/root-2.pub registry/root.pub
```

Sign and publish the site, one time for the two versions. Keep all the files of
`registry/roots/`.

At the next `sudo package install` or `sudo package upgrade`, a device follows
`roots/<version>.json` from the version that it saved, then trusts only the new
root key. It needs no other action. If a version is missing, it refuses the
registry. An installer older than Applications commit `ebae352f` refuses the
second version: see [Limits](#limits).

Give the new fingerprint to the persons who configure devices. For new images,
write the repository file of step 8 again, in a new directory.

## Limits

These facts are correct on 23 December 2026, for Platforms commit `981dd1d8`.

- **Boards.** Only the WT32-SC01 Plus can install over HTTPS. The images of the
  other boards do not contain an HTTPS client, and those of the ESP32-C3 generic
  and the Nano 33 BLE do not contain the installer.
- **Trust store.** The
  [development pre-releases](https://github.com/xila-project/platforms/blob/main/trust/README.md)
  trust two roots only: ISRG Root X1 and Sectigo Public Server Authentication
  Root E46. A server with another root gives the message
  `response from <host> failed: Permission denied`. It needs your own build, with
  your own
  [publisher key and anchors](https://github.com/xila-project/platforms/blob/main/examples/boards/wt32-sc01-plus/README.md#verified-https).
- **Older installer.** Platforms uses Applications commit `fbcfc480`. This
  installer does not check the expiry of the index, and it refuses the second
  version of a root key change. After an update to `ebae352f` or later, a device
  refuses the registries that the older installer saved. In the two cases, run
  `sudo package repository remove example`, then add the registry again with the
  same name. The installed packages stay.
- **Clock.** The device needs a network time synchronization before the first
  HTTPS connection. Network time is not authenticated
  ([core#1008](https://github.com/xila-project/core/issues/1008)).
- **Withdrawal.** The build of `main` can
  [withdraw a version](registry-trust.md#withdraw-a-version). Do not use this yet:
  an installer without this function refuses the complete index of a registry
  that has a withdrawn version
  ([package_manager#169](https://github.com/xila-project/package_manager/issues/169)).
- **Tests.** The commands of this guide were tested on Linux, with the `package`
  command in its host test environment and a local server without TLS. An
  installation from a private registry was not tested on a board or over HTTPS.
