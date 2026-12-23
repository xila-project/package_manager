# Run a package registry

This guide is for a device maker that wants its own package registry. It starts
with the creation of the keys and ends with an update on a device. It also
covers the periodic signature and the replacement of a key.

A registry is a directory of signed files on an HTTPS server. It needs no
program on the server. [Registry trust model](registry-trust.md) describes the
files and the checks of a device.

The guide applies to `xila-package` 0.8.0 and to the `package` command of
[Applications](https://github.com/xila-project/applications/blob/main/executables/package/README.md)
at commit `0cc912c`. Read [Limits](#limits) before you start: of the published
board images, only the WT32-SC01 Plus can install packages over HTTPS.

The commands need Linux, `curl`, `jq`, the GNU core utilities, and Rust 1.95 or
later for the example package.

## Keys

| Key | Signs | Location of the private seed |
|---|---|---|
| Root key | `root.json` | A computer without a network connection, and a backup |
| Repository key | The index and the entries, at each publication | The computer that signs the registry on a schedule |
| Package key, one for each package | The package archives | The computer that builds the package |

A seed file is not encrypted. The person who can read it can sign. If you lose
the root seed, you cannot replace a key. You must then create a new registry and
add it on each device.

This guide uses the suite `ed25519+slh-dsa-sha2-128s` (hybrid) for all the keys.
A device needs the Cargo feature `slh-dsa-sha2-128s` of the installer to verify
it. The Espressif board images that contain the installer enable it.

`xila-package registry init <directory> <key directory>` creates a registry in
one command, but with Ed25519 keys only. It has no option for the suite
([package_manager#176](https://github.com/xila-project/package_manager/issues/176)).
Use the commands of this guide for hybrid keys. Select the suite before the first device
trusts the root key, because a new root key needs an action on each device.

## 1. Install the builder

Download `xila-package` 0.8.0 from the
[release](https://github.com/xila-project/package_manager/releases/tag/xila-package-builder-v0.8.0)
and verify its SHA-256. This example is for Linux on x86-64.

```sh
release=https://github.com/xila-project/package_manager/releases/download/xila-package-builder-v0.8.0
archive=xila-package-x86_64-unknown-linux-gnu.tar.gz
curl --fail --location --remote-name "$release/$archive"
echo "49c09a6706437153ed4602930bb0d9725698530b22a248830923b43e3d15ea38  $archive" | sha256sum --check
tar -xzf "$archive"
```

Move `xila-package` to a directory of your `PATH`.

All the commands below run in one working directory. In production, keep
`offline/` on the computer without a network connection. Copy only `root.pub`,
`root.json` and `root.json.sig` from it, and only `repository.pub` to it.

## 2. Create the keys

```sh
mkdir -m 700 offline signing package-keys
xila-package key generate offline/root.seed offline/root.pub --suite ed25519+slh-dsa-sha2-128s
xila-package key generate signing/repository.seed signing/repository.pub --suite ed25519+slh-dsa-sha2-128s
xila-package key generate package-keys/hello.seed package-keys/hello.pub --suite ed25519+slh-dsa-sha2-128s
```

The command never replaces an existing file. Make a backup of `offline/` now.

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
configure the devices, through a channel other than the registry server. For
example, print it in the manual of the device.

## 4. Add a package

A package identifier has at least three components. Start it with a domain that
you own, in reverse order. This example uses `com.example.hello`.

Create a small Cargo project with the package metadata. The
[builder README](../crates/builder/README.md#build-from-a-project) describes the
other fields, launcher shortcuts and C projects.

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

Build the archive and sign it with the package key.

```sh
mkdir -p archives
xila-package build hello --signing-key package-keys/hello.seed --output archives/com.example.hello-1.0.0.xpk
```

Write the registry entry. The path contains the identifier, with a directory
separator in place of each dot, and the version. The URL is the final address of
the archive. Its last component must be the name of the file in `archives/`.

```sh
mkdir -p registry/packages/com/example/hello
xila-package registry entry archives/com.example.hello-1.0.0.xpk package-keys/hello.pub https://packages.example.com/archives/com.example.hello-1.0.0.xpk registry/packages/com/example/hello/1.0.0.json
xila-package registry check registry --archives archives
```

`registry check` reads the archives from the local directory. It does not
download them.

A published entry is immutable. To correct a package, publish a new version. If
`registry/` is a Git repository, compare your changes with the last published
commit before you commit them:

```sh
mkdir previous
git -C registry archive HEAD | tar -x -C previous
xila-package registry check registry --archives archives --previous previous
```

## 5. Sign the registry

Write this script to `sign-registry.sh`. It makes a new signed site and then
moves the symbolic link `current` to it, so the server never serves a part of a
publication.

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

`registry sign` checks the registry, signs the entries and the index, and
verifies the result from `root.pub`. The version of the index is the time of the
signature. A device refuses an index with a lower version than the last one that
it accepted. Do not sign with a clock that is wrong, and do not publish an older
site again.

The script keeps the older sites. Delete them when you do not need them.

## 6. Publish the site

Serve the directory `current` over HTTPS, at the URL that you used in the
entries. For this example, `https://packages.example.com/root.json` must return
the file `current/root.json`. The devices need these properties of the server:

- It supports TLS 1.3 with AES-128-GCM and P-256.
- Its certificate chain ends at a root in the trust store of the devices. See
  [Limits](#limits).
- It returns the exact bytes of each file. It can redirect to another HTTPS URL,
  at most five times.
- It needs no password. The installer cannot send credentials, so each person
  who knows the URL can read the registry and the packages.

If a cache is in front of the server, clear it at each publication. A device
refuses an `index.json` that does not agree with its `index.json.sig`.

An upload that replaces the files one at a time also causes this error for a
short time. Use a host that replaces the site in one step. The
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

Give `cron` a `PATH` that contains `xila-package`. The repository seed must be on
the computer that signs. The root seed is not necessary. If the server is a
different computer, add the upload to the script.

Monitor the expiry on a different schedule. This command fails when the index
expires in less than 14 days:

```sh
xila-package registry verify-signed current registry/root.pub --now "$(($(date +%s) + 14 * 86400))"
```

It reads the local site. Also check the expiry date of the published index, as in
step 6, because a signature without an upload does not help the devices.

If you use a scheduled GitHub Actions workflow in a public repository, GitHub
disables the schedule after 60 days without activity in the repository.

### If the signature stops

After the expiry date, the installer refuses the index:

```text
package: example: index.json rejected: registry index has expired; compare the clock of this device with `date`
```

The devices cannot add the registry, and they cannot find, install or upgrade
its packages. The installed packages continue to operate. To correct the
problem, run `sign-registry.sh` and publish the site. No action on the devices is
necessary.

An installer older than Applications commit `0cc912c` does not check the expiry.
It continues to accept the old index.

## 8. Add the registry on a device

Only root can change the repositories. Use one of these three methods. The name
`example` is a local name that you select.

**Compare the fingerprint.** Run this command on the device:

```text
sudo package repository add example https://packages.example.com
```

The device prints the root key and its fingerprint, then asks for a
confirmation. Compare the fingerprint with the value of step 3, all eight
groups. Do not use a fingerprint that comes from the registry server. Answer `y`
only if the two values are equal. The device keeps this root key. It does not
ask again.

**Give the root key.** The device then asks no question. It refuses a registry
with another root key. Print the key as text on your computer:

```sh
printf 'ed25519+slh-dsa-sha2-128s:%s\n' "$(tail -c +2 registry/root.pub | base64 -w0)"
```

Then give this text to the device:

```text
sudo package repository add example https://packages.example.com --root-key <key>
```

Do not use `--yes` in place of the key. It accepts each root key that the server
sends.

**Put the registry in the storage image.** If you build the image of the device,
add the file `/configuration/system/packages/repositories/example.json`. Its
format is [repository.schema.json](../schemas/repository.schema.json). The name
of the file and the field `name` must be equal. The image tool of Platforms has no
option for this file, so you must change its source
([platforms#653](https://github.com/xila-project/platforms/issues/653)). This
command writes the file:

```sh
printf '{"format_version":2,"name":"example","url":"https://packages.example.com","root_key":"%s","root_version":0,"index_version":0}\n' "$(jq -r '.root_keys[0].public_key' registry/root.json)" > example.json
```

The registry `xila` of the project is in the published images. If a package
identifier is in two registries, the installer refuses it until you give
`--repository`. To use only your registry, run
`sudo package repository remove xila`.

## 9. Install and update

```text
package repository list
package search hello
sudo package install com.example.hello
```

To publish an update, increase `version` in `[package.metadata.xila]`. Build a new
archive with the same package key, and write a new entry. Use the new version in
the names of the two files and in the URL. Do not change the older entry and its
archive. Then sign and publish the site, and upgrade the package on the device:

```text
sudo package upgrade com.example.hello
package list
```

A package upgrades only from the registry that installed it. The device does not
search for updates by itself. The commands `package list --upgradable` and
`package upgrade --all` need the Cargo feature `package-updates`, which no
published image enables.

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
script and publish the site. The root key is the same, so the devices accept
the new repository key. No action on the devices is necessary.

A device trusts the old repository key until a `sudo package install` or
`sudo package upgrade` command reads the new root. The commands that change
nothing, such as `package search`, do not save the new version of the root.

A person with the old seed can sign an index with a very high version. A device
that accepted such an index refuses your correct index with the message
`metadata version is older than an accepted one`. Remove the registry on this
device and add it again.

## Replace the root key

The installer of Applications commit `0cc912c` cannot follow a new root key. It accepts
only the root key that it saved when you added the registry.
[Applications#589](https://github.com/xila-project/applications/pull/589) adds
this function. It is not merged, and no board image contains it. It also refuses
the registries that an older installer saved: remove each registry and add it
again after that update.

The registry side is available in `xila-package` 0.8.0. The change takes two
versions of the root, because the old key must authorize the new key.

**First version.** Sign it with the old root key, and name the new root key in
it. If the current version is 2:

```sh
mv registry/root.json registry/roots/2.json
mv registry/root.json.sig registry/roots/2.json.sig
xila-package key generate offline/root-2.seed offline/root-2.pub --suite ed25519+slh-dsa-sha2-128s
xila-package registry root offline/root.seed root-1 signing/repository-2.pub repository-2 3 registry/root.json --package-policy hybrid-required --next-root-public-key offline/root-2.pub --next-root-id root-2
```

Sign and publish the site. The current installer accepts this version, because
the old root key signed it. Do not change `registry/root.pub`.

**Second version.** Sign it with the new root key only:

```sh
mv registry/root.json registry/roots/3.json
mv registry/root.json.sig registry/roots/3.json.sig
xila-package registry root offline/root-2.seed root-2 signing/repository-2.pub repository-2 4 registry/root.json --package-policy hybrid-required
cp offline/root-2.pub registry/root.pub
```

Do not publish the second version while a device has an installer without
Applications#589. This device refuses it with the message
`example: root.json rejected: signature not made by a trusted key`. If you must
publish it, for example because the old root seed is stolen, do these steps on
each device, with the fingerprint of the new root key:

```text
sudo package repository remove example
sudo package repository add example https://packages.example.com
```

Use the same local name. The installed packages stay, and they can upgrade from
the registry with this name.

Keep all the files of `registry/roots/`. `registry sign` adds the current version
to the site, and it refuses a missing version.

## Limits

These facts are correct on 23 December 2026, for Platforms commit `08dc2d36`.

| Board image | Installation over HTTPS |
|---|---|
| WT32-SC01 Plus, `development-*` pre-releases | Yes, if the certificate chain of the server ends at ISRG Root X1 or Sectigo Public Server Authentication Root E46 |
| WT32-SC01 Plus, your own build | Yes, with your own [trust store publisher key and anchors](https://github.com/xila-project/platforms/blob/main/examples/boards/wt32-sc01-plus/README.md#verified-https) |
| ESP32-S3 generic | No: it has the installer and Wi-Fi, but no HTTPS client |
| WT32-SC01, ESP32 generic, ESP32-C6 generic | No: they have the installer, but no Wi-Fi and no HTTPS client |
| ESP32-C3 generic, Nano 33 BLE | No: they do not contain the installer |

- The [trust store of the development pre-releases](https://github.com/xila-project/platforms/blob/main/trust/README.md)
  has these two roots only. A certificate of a private authority needs your own
  build. A server that the trust store does not cover gives the message
  `response from <host> failed: Permission denied`.
- The device needs a network time synchronization before the first HTTPS
  connection. Network time is not authenticated
  ([core#1008](https://github.com/xila-project/core/issues/1008)).
- `package install <file>.xpk` also reads the registry over HTTPS. Without a
  network connection, only `--public-key` verifies the publisher
  ([applications#516](https://github.com/xila-project/applications/issues/516)).
- The images up to `development-2026-12-22-55a8ca2d63` contain an installer that
  does not check the expiry of the index.
- The commands of this guide were tested on Linux, with the `package` command in
  its host test environment. A local server without TLS replaced the HTTPS server.
  An installation from a private registry was not tested on a board or over
  HTTPS.
- `xila-package` has no command that withdraws a published version
  ([package_manager#169](https://github.com/xila-project/package_manager/issues/169)).
- No template and no reusable workflow exist for a new registry
  ([package_manager#78](https://github.com/xila-project/package_manager/issues/78)).
