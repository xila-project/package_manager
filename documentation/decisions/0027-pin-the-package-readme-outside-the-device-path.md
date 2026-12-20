# 0027. Pin the package README in a registry document outside the device path

- Status: Accepted
- Date: 2026-12-20
- Source: Recorded (https://github.com/xila-project/package_manager/issues/154)
- Crates: manifest, builder, manager
- Review trigger: a catalog needs images that it can verify, the device package store needs more than the README and the icon, or third-party packages publish presentation documents.

## Context

Catalogs need more than the one-line summary of a package: the website package pages, and later the device package store (xila-project/applications#532). A device must not download or store presentation content to install or update a package. A catalog must verify what it shows.

The device decodes the signed runtime manifest and the registry entry and requires their canonical encoding. A field in either document therefore costs every device its decoder and its bytes. A Cargo feature cannot remove it: a device build without the field rejects documents that contain it.

Library registries carry only a README, and images are links in the Markdown. crates.io resolves relative links and images against the `repository` URL at `HEAD`, so an image can change after a release. npm used the same rule for GitHub repositories. PyPI does not resolve relative links. Application stores add structured fields because their interfaces show grids and detail pages without parsing Markdown: Flathub AppStream metainfo and F-Droid metadata have an icon and a screenshot list, the Snap Store takes both in its dashboard, and the VS Code Marketplace has an `icon` field and screenshots in the README only. Flathub requires screenshot URLs of a tag or a commit, not of a branch. F-Droid index v2 pins each screenshot by SHA-256 and size.

## Decision

A presentation document describes one package version: its identity, an optional README and an optional desk icon. It has no screenshot list. It is canonical JSON of at most 1024 bytes (`schemas/package-presentation.schema.json`, format version 1).

- README: CommonMark in UTF-8, 1 to 32768 bytes, pinned by `size` and `sha256`. Its HTTPS `url` names the released revision in the form `https://<host>/<owner>/<repository>/<commit>/<path>`, the form of `raw.githubusercontent.com`. The commit is the full identifier (40 lowercase hexadecimal digits) and directly follows the repository. A 64-digit segment is refused, because GitHub allows branch and tag names of 64 hexadecimal digits. The URL has no query, fragment, percent-encoding, backslash, whitespace, empty segment or dot segment, so every client requests the same file. A dot segment such as `<commit>/../main/` would otherwise resolve to a branch. Relative links and images in the README resolve against this URL. A relative path below the README directory names a file of the same revision. A reference with `..` or a leading `/`, such as `../main/a.png`, can leave the revision, and an absolute URL can name any host. A catalog therefore loads a README image only when the resolved URL starts with `https://<host>/<owner>/<repository>/<commit>/`, and refuses every other image. This guarantee depends on how the host serves URLs: it holds for a host that serves files by commit at that path, such as `raw.githubusercontent.com`. Catalogs render the README without raw HTML.
- Icon: the text (1 to 8 characters) and RGB colour of a shortcut of the package, as the graphical shell draws it. A package list needs it without the archive: the website copies these values by hand today (#147), and the device store lists packages before it installs them. A raster icon is rejected: the graphical shell draws text icons.

The registry stores the document at `presentation/<identifier with dots as slashes>/<version>.json`. The repository key signs it under the domain `XILA-REGISTRY-PRESENTATION-V1\0`, as record 0011 requires for a new document kind. The index does not list it, because devices read the index. Published documents are immutable like entries.

The type lives in `xila-package-manifest` behind the `presentation` Cargo feature, so that the device store can decode it. Devices that only install and update packages leave the feature off.

## Impact on the design priorities

- RAM: 0 bytes for installation and update. The device never fetches the document. A store that decodes one holds at most 1024 bytes of JSON and its decoded strings.
- Flash memory: 0 bytes with the feature off, and 0 bytes with the feature on but unused. A store that calls `decode_presentation` adds 1,954 bytes. Measured on 2026-12-20 with a static library probe for `thumbv7em-none-eabihf`, `opt-level = "s"`, fat LTO and one codegen unit, that calls `decode_registry_entry` and `IndexedManifest::decode`: 230,263 bytes on `origin/main`, on the branch and with the feature on; 232,217 bytes with `decode_presentation`.
- CPU time: none on the installation path.
- Security and stability: the repository key, which already decides which package key a device trusts, pins the README. A catalog checks its size and SHA-256 before it renders it. A catalog that holds the root key also verifies the signature of the document with `TrustedRoot::verify_presentation`. The website catalog does not: it reads the document over HTTPS from the registry host (website decision record 0014, xila-project/website#306). A catalog cannot verify images. It loads a README image only when the resolved URL starts with `https://<host>/<owner>/<repository>/<commit>/`, as a relative path below the README directory does, and refuses every other image. This guarantee holds for a host that serves files by commit at that path, such as `raw.githubusercontent.com`. An absolute link to another host or to a branch can change after the release. A release page or source host compromised at the moment of registry intake can submit another README. A maintainer reviews the first publication of each package.
- Maintainability: one small document kind with its own schema, domain and path. No release asset to publish: the README stays in the source repository.

## Alternatives that were rejected

- A structured screenshot list pinned by SHA-256 and size, as F-Droid does. It verifies images, but it needs image validation, a publication step for each image and a list that the README already gives. Revisit it if a catalog needs verified images or a screenshot grid.
- The README inside the `.xpk` archive, as crates.io does. Every device downloads and stores it.
- The README digest in the signed runtime manifest or in the registry entry. Every device downloads the bytes and links the decoder.
- A document signed by the package key. It binds the README to the author, but every packaging workflow then signs a second document, and catalogs need the package key and its rotations to verify it.
- Relative links resolved against the default branch, as crates.io does. The images of a release then change with later commits.

## Consequences

- A package version without a presentation document shows only its metadata.
- A change of README needs a new package version, because published documents are immutable.
- A web catalog needs a source host that sends CORS headers. `raw.githubusercontent.com` sends `Access-Control-Allow-Origin: *`.

## References

- `crates/manifest/src/presentation.rs`, `schemas/package-presentation.schema.json`.
- Record 0011 (one signature domain per registry document kind).
- https://github.com/xila-project/package_manager/issues/154
- crates.io link rewriting: https://github.com/rust-lang/crates.io/blob/86e54ae494beda78330b4956a86f83098b9da2d5/crates/crates_io_markdown/src/lib.rs
- Flathub metainfo guidelines: https://docs.flathub.org/docs/for-app-authors/metainfo-guidelines
