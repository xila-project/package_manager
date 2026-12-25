# Reusable Xila Wasm packaging workflow

Call the published reusable workflow from another GitHub repository to produce a
validated Xila package from an existing **Wasm Actions artifact** and a
**versioned Xila archive manifest**. It does not compile your Wasm, run the
application or publish the package to `xila-project/registry`.

## Caller example

```yaml
name: Publish weather package
on:
  push:
    tags: [v*]

jobs:
  build-wasm:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # Example: substitute your actual Wasm build command here.
      - run: cargo build --release --target wasm32-wasip1
      - uses: actions/upload-artifact@v7
        with:
          name: weather-wasm
          path: target/wasm32-wasip1/release/weather.wasm

  package:
    needs: build-wasm
    permissions:
      contents: write # only needed for publish-release and publish-pages
      pages: read # only needed for publish-pages
    uses: Xila-Project/package_manager/.github/workflows/package-wasm.yml@main
    with:
      wasm-artifact: weather-wasm
      manifest-path: packaging/manifest.json
      # wasm-path: weather.wasm    # optional if artifact has one .wasm file
      artifact-name: weather-package
      upload-artifact: true
      publish-release: true
      publish-pages: true
      release-tag: ${{ github.ref_name }}
    secrets:
      XILA_DEV_SIGNING_SEED_B64: ${{ secrets.XILA_DEV_SIGNING_SEED_B64 }}
```

For a pull request, set `publish-release: false` and grant only
`contents: read`. For a production release, pin the reusable workflow
revision to an immutable Git commit, and set `builder-ref` to that same
commit rather than the default `main`.

To reuse a published Linux x86_64 `xila-package` executable instead of
installing Rust and compiling `xila-package-builder` in every `package` and
`sign` job, set both `builder-release` (for example
`xila-package-builder-v0.11.0`) and `builder-sha256` (the lowercase hexadecimal
SHA-256 digest of `xila-package-x86_64-unknown-linux-gnu.tar.gz`). When set,
both `package` and `sign` download that release archive, verify its SHA-256
digest, check that `xila-package --version` matches the release tag, and skip
compiling from source. When omitted, the workflow compiles
`xila-package-builder` from `builder-ref`. Keep `builder-ref` pinned so the
Python staging and signing helper scripts come from a reviewed commit. The
release must be compatible with those scripts: use the latest release that the
history of `builder-ref` contains. An older release that lacks a command that
the scripts call would only fail in `sign`, on `main`. The input
`data-directory` needs a `builder-ref` that is later than the 0.8.0 release
commit, because the script of that commit does not copy data files.

```yaml
    with:
      wasm-artifact: weather-wasm
      manifest-path: packaging/manifest.json
      builder-ref: <pinned-commit>
      builder-release: xila-package-builder-v0.11.0
      builder-sha256: f6c72fd9d5cc9b0c2c4bdaf402667188076b415cf296aaf7c93a507bbb09f99e
```

A **previous job must upload** the Wasm file using
`actions/upload-artifact`. The reusable workflow downloads it from the
same workflow run; ordinary files left on a different job's runner are
not shared between jobs. The manifest is read from the calling repository
at `manifest-path`, unless `manifest-artifact` is provided to download
a manifest produced by an earlier job.

## Required manifest

Use a format 3 developer manifest.

```json
{
  "format_version": 3,
  "name": "example.xila.weather",
  "version": "1.0.0",
  "target": "wasm32-wasip1",
  "xila_version": "0.1",
  "capabilities": []
}
```

The workflow stages the selected Wasm file in `executables/`. Set
`shortcuts-directory` to a directory relative to the manifest input to
include its shortcut descriptors. The workflow preserves the Wasm and
shortcut filenames. The builder generates and verifies the file inventory.

Set `data-directory` to a directory relative to the manifest input to include
data files, for example a model. The workflow copies its files to `data/` in
the package. The application opens them with the `@bundle/data/` paths that its
shortcut passes. The directory holds regular files only: the workflow refuses
symbolic links and subdirectories. A file name starts with an ASCII letter or
digit and contains only ASCII letters, digits, `.`, `_` and `-`.

## Publication behavior

By default it uploads `<name>-<version>-<target>.xpk` and
`<name>-<version>-<target>.xpk.sha256` as a 14-day GitHub Actions
artifact. Set `upload-artifact: false` if the archive should not be
retained unless used internally for release publication.

Setting `publish-release: true` signs the package (see below) and attaches
the `.xpk`, `.sha256` and `.pub` files to a GitHub Release in the **calling
repository**, creating the release if necessary. The `release-tag` must
already exist and reference the exact commit running the workflow. Publishing
is allowed on pushes to `main` (release-plz creates tags from the main push
itself, and tags created with `GITHUB_TOKEN` trigger no workflow) and on tag
pushes. The called workflow refuses to publish for pull request events and
does not create tags or overwrite release assets. The calling
job must explicitly grant `contents: write`; the package-building job
itself only has read access.

The output values `filename`, `sha256`, `artifact-name` and `pages-url` are
available as `needs.package.outputs.filename`, etc. This packaging
workflow is independent from release-plz. With release-plz, a simpler option
is to package with `sign-artifact: true` on `main`, run release-plz after the
package jobs, and `gh release upload` the already signed artifacts for each
entry of its `releases` output.

**Security and format status:** By default, CI packages are unsigned.
On trusted `main` pushes, `sign-artifact: true` (and `publish-release: true`) requires the caller
to pass the `XILA_DEV_SIGNING_SEED_B64` Actions secret (Base64 of the tagged private seed file). It signs the canonical manifest, verifies the package,
and publishes the signed archive together with its SHA-256 checksum and
suite-tagged public key. The **same public key** is stable across builds until
that secret is rotated. The Actions artifact contains:

- `<name>-<version>-<target>.xpk`
- `<name>-<version>-<target>.xpk.sha256`
- `<name>-<version>-<target>.xpk.pub`

Verify locally with `xila-package verify archive.xpk archive.xpk.pub`.

Generate one key pair for each package identifier, on your computer and outside
the repository:

```sh
xila-package key generate package.seed package.pub --suite ed25519+slh-dsa-sha2-128s
base64 < package.seed | tr -d '\n'
```

Always give `--suite`. Without it, the command makes an `ed25519` key, and the
official registry refuses a package that this key signed. Store the Base64 text
as the secret `XILA_DEV_SIGNING_SEED_B64` in the repository that calls the
workflow. Forward the secret explicitly, as the caller example shows. Keep an
offline copy of the seed file: each later version of the package needs the same
key, or a [rotation record](registry-trust.md).

Pull request artifacts remain unsigned. Devices obtain the package public key
from the signed registry entry and check it against their installed key on an
upgrade. See the [registry trust model](registry-trust.md).

## Archives on GitHub Pages

GitHub release downloads send no CORS headers, so a web page cannot download
an archive from a release. GitHub Pages sends
`Access-Control-Allow-Origin: *`. Set `publish-pages: true` together with
`publish-release: true` to also commit the signed `.xpk` to the `gh-pages`
branch of the calling repository at
`packages/<name>/<version>/<name>-<version>-<target>.xpk`. Use the
`pages-url` output as the archive URL of the registry entry. The release
keeps its copy of the archive as the record.

Requirements:

- The `gh-pages` branch exists. Start it as an orphan branch with an empty
  `.nojekyll` file, so that GitHub Pages serves the files without a Jekyll
  build.
- GitHub Pages publishes that branch: in the repository settings, or with
  `gh api --method POST repos/<owner>/<repository>/pages -f 'source[branch]=gh-pages' -f 'source[path]=/'`.
- The calling job grants `contents: write` to push and `pages: read` to read
  the site URL.

The workflow commits the archive, it does not deploy a Pages artifact: an
artifact deployment replaces the whole site and would remove the older
versions. A published archive is never replaced. If the path already holds the
same bytes, the job succeeds without a commit, so a failed run can start
again. If the path holds different bytes, the job fails: a registry entry pins
the SHA-256 and size of the archive. If one archive of a batch holds different
bytes, the job pushes nothing. When several releases push at the same time, or
a fetch fails, the job fetches the new branch tip and tries again, up to eight
times, with a jittered exponential backoff.

GitHub Pages deploys the branch asynchronously after the push. A push with
`GITHUB_TOKEN` usually starts the Pages build of the branch, but the job does
not rely on it: it downloads each URL until the response holds the archive
bytes (same SHA-256), and fails after 10 minutes (`serve-timeout` input of the
action). If the job fails there, read the Pages build of the repository, or
start one with `gh api --method POST repos/<owner>/<repository>/pages/builds`,
then run the job again. The archives that are already on the branch do not
change.

A Pages site holds at most 1 GB and has a soft limit of 100 GB of transfer per
month. Any other HTTPS host also works for installation on the device, but a
web page can download the archive only when the host sends CORS headers.

Other workflows can call the composite action directly, for example after a
release-plz release:

```yaml
    permissions:
      contents: write
      pages: read
    steps:
      - uses: xila-project/package_manager/.github/actions/publish-pages@<pinned-commit>
        id: pages
        with:
          packages: |
            example.xila.weather 1.0.0 dist/example.xila.weather-1.0.0-wasm32-wasip1.xpk
      - run: echo "${{ steps.pages.outputs.urls }}"
```
