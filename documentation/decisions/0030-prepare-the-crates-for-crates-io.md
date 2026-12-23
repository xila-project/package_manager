# 0030. Prepare the crates for crates.io

- Status: Accepted
- Date: 2026-11-22
- Source: Recorded ([pull request 70](https://github.com/xila-project/package_manager/pull/70), commit `16e3c0a`, [Core issue 276](https://github.com/xila-project/core/issues/276))
- Crates: all
- Review trigger: the first crates.io publication

This record supersedes one point of record 0003: the crates no longer set `publish = false`. The other points of record 0003 stay.

## Context

Record 0003 made every crate private with `publish = false`. The Xila release policy (Core issue 276) states that the package manager libraries and `xila-package` go to crates.io, with their own semantic versions. It states that they go first, because they have no Xila dependencies.

## Decision

The crates do not set `publish = false`. Each dependency between crates of the workspace gives a version and a path. Each crate has a description. `mise run release:package` builds and verifies the crates.io archives and does not upload them.

`release-plz.toml` keeps `publish = false`. Release-plz therefore sends no crate to crates.io. It continues to create the tags and the GitHub releases of `xila-package-builder`.

## Impact on the design priorities

- RAM: no runtime impact.
- Flash memory: no runtime impact.
- CPU time: no runtime impact.
- Security and stability: the manifests no longer block a manual `cargo publish`.
- Maintainability: each dependency between crates of the workspace states its version in addition to its path.

## Alternatives that were rejected

No alternative is recorded.

## Consequences

No crate is on crates.io yet. The commit, the pull request and the issue do not record who publishes the crates or with which automation.

## References

- `release-plz.toml`
- `mise.toml`, task `release:package`
- `AGENTS.md`, section "Releases"
