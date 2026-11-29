# 0008. Carry the launcher shortcut as an ordinary signed file

- Status: Accepted
- Date: 2026-11-02
- Source: Recorded (https://github.com/xila-project/package_manager/pull/34, https://github.com/xila-project/package_manager/issues/33)
- Crates: builder, manifest
- Review trigger: issue #33 lands and the manifest drops the presentation fields

## Context

The graphical Shell must discover and display installed applications. It must never parse the signed package manifest, and Core must stay agnostic of bundles. Presentation fields such as the display name, icon and launcher visibility duplicated between the manifest and a Shell-owned descriptor.

## Decision

The launcher shortcut is a separate, ordinary file (`shortcut.json` at the bundle root) owned by the application source tree and validated against the public shortcut JSON Schema owned by the applications repository. The builder stages it into the bundle and includes its bytes and SHA-256 in the signed manifest inventory like any other file. Package builds may omit it for standalone executable packages. A change to the shortcut therefore invalidates the package signature. The Shell reads only the shortcut and never the manifest.

## Impact on the design priorities

- RAM: no impact; the shortcut is a small declared file.
- Flash memory: no extra copy; the shortcut ships once inside the archive.
- CPU time: no impact.
- Security and stability: presentation data is authenticated by the package signature, and the Shell never trusts unsigned metadata for launch decisions.
- Maintainability: one source of truth for presentation (the shortcut) and one for content (the signed manifest).

## Alternatives that were rejected

- Reading launcher metadata from the signed manifest: rejected because it makes the Shell parse the signed inventory and duplicates fields in two places.
- An unsigned shortcut outside the inventory: rejected because then the displayed name and icon would not be authenticated.

## Consequences

The manifest's `application` object keeps only install-relevant fields; moving presentation fields out completely is a planned format change (issue #33).

## References

- https://github.com/xila-project/package_manager/issues/33
- https://github.com/xila-project/package_manager/pull/34
- `docs/application-bundles.md`
