# 0003. Keep the crates private and release the binary with release-plz in git-only mode

- Status: Superseded in part by [0030](0030-prepare-the-crates-for-crates-io.md) (the `publish = false` point)
- Date: 2026-10-26
- Source: Recorded (https://github.com/xila-project/package_manager/pull/10, https://github.com/xila-project/package_manager/pull/17, https://github.com/xila-project/package_manager/blob/main/release-plz.toml, README section "Versioning, GitHub releases and coverage")
- Crates: all
- Review trigger: the first crates.io publication (pull request #70) or the first Xila release

## Context

The workspace holds the crates verification, manifest, bundle, reader, writer, builder and manager. The host executable `xila-package` must be downloadable as a binary. Nothing is released to users yet. The crates are not ready for crates.io.

## Decision

Every crate is named `xila-package-*` and sets `publish = false`. No crate is sent to crates.io. release-plz runs in `git_only = true` mode and tracks only the native `xila-package-builder` binary. It creates the tag `xila-package-builder-v<version>` and a GitHub Release. The release holds archives of the `xila-package` executable for Linux x86_64 and ARM64, macOS ARM64 and Windows x86_64. It also holds SHA-256 checksums. Releases happen on `main` after the release-plz version bump pull request merges. A version that is already on `main` without a tag gets no release pull request, because `release_always` is false. This happened for the initial version and for 0.6.0, which a feature pull request set. A manual workflow run with `release_current_version=true` releases such a version once. Coverage uses `cargo-llvm-cov` pinned in `mise.toml`, uploaded to Codecov.

## Impact on the design priorities

- RAM: no runtime impact.
- Flash memory: no runtime impact.
- CPU time: no runtime impact.
- Security and stability: a committed `Cargo.lock` makes continuous integration (CI) and the published binaries reproducible. The `release_current_version` input refuses to run when the tag of the current version exists. A tag is therefore never republished.
- Maintainability: one release flow covers the whole workspace. Per-crate tags are not needed before 1.0.

## Alternatives that were rejected

- Publishing the library crates to crates.io now was rejected. The formats are experimental and the API is not frozen. Pull request #70 prepares the crates for a later crates.io publication.
- A hand-written release script per platform was rejected. Release-plz plus one workflow is used instead.

## Consequences

Consumers pin this repository by Git commit or branch. The builder release v0.5.0 is the reference binary for registry validation (see the registry repository).

## References

- `release-plz.toml`
- `.github/workflows/release.yml`
- README section "Versioning, GitHub releases and coverage"
