# 0008. Carry the launcher shortcut as an ordinary signed file

- Status: Superseded by record 0020
- Date: 2026-11-02
- Source: Recorded (https://github.com/xila-project/package_manager/pull/34, https://github.com/xila-project/package_manager/issues/33)
- Crates: builder, manifest
- Review trigger: issue #33 lands and the manifest drops the presentation fields

## Context

The graphical Shell must discover and display installed applications. It must never parse the signed package manifest. Core must stay agnostic of bundles. Presentation fields duplicated between the manifest and a Shell-owned descriptor. Examples are the display name, icon and launcher visibility.

## Decision

The launcher shortcut is a separate, ordinary file. It is `shortcut.json` at the bundle root. The application source tree owns it. It is validated against the public shortcut JSON Schema. The applications repository owns that schema. The builder stages it into the bundle. It includes its bytes and SHA-256 in the signed manifest inventory like any other file. Package builds may omit it for standalone executable packages. A change to the shortcut therefore invalidates the package signature. The Shell reads only the shortcut. It never reads the manifest.

## Impact on the design priorities

- RAM: no impact. The shortcut is a small declared file.
- Flash memory: no extra copy. The shortcut ships once inside the archive.
- CPU time: no impact.
- Security and stability: presentation data is authenticated by the package signature. The Shell never trusts unsigned metadata for launch decisions.
- Maintainability: the shortcut is the one source of truth for presentation. The signed manifest is the one for content.

## Alternatives that were rejected

- Reading launcher metadata from the signed manifest was rejected. It makes the Shell parse the signed inventory. It duplicates fields in two places.
- An unsigned shortcut outside the inventory was rejected. The displayed name and icon would not be authenticated.

## Consequences

The manifest's `application` object keeps only install-relevant fields. Moving presentation fields out completely is a planned format change (issue #33).

## References

- https://github.com/xila-project/package_manager/issues/33
- https://github.com/xila-project/package_manager/pull/34
- `documentation/application-bundles.md`
