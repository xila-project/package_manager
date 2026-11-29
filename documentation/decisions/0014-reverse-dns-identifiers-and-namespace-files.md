# 0014. Use reverse-DNS identifiers with signed namespace files

- Status: Accepted
- Date: 2026-11-22
- Source: Recorded (https://github.com/xila-project/package_manager/pull/82, https://github.com/xila-project/registry/issues/3)
- Crates: manifest, builder, manager
- Review trigger: the legacy xila.<name> grant is removed after the dev.xila migration

## Context

Package identifiers become paths on the file system (`packages/xila/clock/0.2.1.json`, `/applications/bundles/<identifier>/`, user data under the identifier). A flat identifier invites first-come squatting, and `author/identifier` ties identity to a person or key, so a handover would rename the package and break upgrades and user data.

## Decision

Identifiers are reverse-DNS with at least three components, for example `org.example.weather`. Components are lowercase letters, digits, `-` and `_`; each component is at most 63 bytes and starts and ends with a letter or digit; the whole identifier is at most 96 bytes. Mixed case is not allowed because identifiers become paths and FAT file systems ignore case. The legacy two-component form `xila.<name>` stays valid and is granted only by a developer key whose `namespaces` field is `["xila"]`. Authorization works by prefix: a signed `namespaces/<namespace>.json` file (domain `XILA-REGISTRY-NAMESPACE-V1\0`, signed by the repository key) lists the namespace's `owner` and its authorized `developer_keys`; a key listed for `org.example` may publish every identifier that starts with `org.example`. Files may not overlap and may list only existing keys. The owner is proven, not allocated: `kind: domain` with the namespace reversed, or `kind: github` / `gitlab` with exactly `io.github.<account>` / `io.gitlab.<account>`. One identifier rule is shared by the manifest, developer manifest, registry entry and transaction validation (`xila_package_manifest::namespace`). Identifiers are immutable once published.

## Impact on the design priorities

- RAM: validation is a bounded scan of at most 96 bytes.
- Flash memory: one extra signed file per namespace.
- CPU time: no measurable cost.
- Security and stability: prefix authorization at component boundaries (`org.example` covers `org.example.tools.clock` but not `org.examples.weather`) stops namespace squatting; ownership proofs stop first-come claims.
- Maintainability: adding a developer or rotating a key changes only the namespace file, not any identifier.

## Alternatives that were rejected

- Flat identifiers as crates.io does: rejected; they invite squatting and give no visible official-package signal.
- `author/identifier`: rejected because a key rotation or handover would rename the package, breaking upgrades and stranding user data. Authorship stays metadata, the key's `author` field.

## Consequences

The change is breaking: two-component identifiers other than `xila.<name>` are rejected. The official namespace for Xila's own packages is recorded in the registry repository (`dev.xila`).

## References

- `crates/manifest/src/namespace.rs`
- `schemas/registry-namespace.schema.json`
- https://github.com/xila-project/package_manager/pull/82
- https://github.com/xila-project/registry/issues/3
