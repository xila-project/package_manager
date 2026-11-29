# 0016. Use a bounded deterministic planner instead of a SAT solver

- Status: Accepted
- Date: 2026-11-22
- Source: Recorded (https://github.com/xila-project/package_manager/pull/72, https://github.com/xila-project/package_manager/issues/29)
- Crates: manager
- Review trigger: a signed dependencies field lands in the manifests, or plans hit the limits

## Context

The optional repository layer needs dependency planning. A full solver (libapt, a SAT solver) is far too large for a 256 KB device, and an unbounded search can loop forever on crafted inputs.

## Decision

`xila_package_manager::planner` (feature `planner`, `no_std` plus `alloc`) is a bounded, deterministic planner. Input: requests, installed records, the device environment (target, Xila version) and options (limits, upgrade, allow downgrade). The catalog lists versions newest first from an index verified by the trust module and fetches only the entries it considers, checking each with the repository key. Selection picks one version per package: the first version that satisfies every requirement known so far; selections are never revisited, and a later unsatisfiable requirement is reported as `Conflict` instead of triggering a search. Steps are ordered so each package comes after its dependencies. Typed errors reject `Missing`, `Incompatible`, `Unsatisfiable`, `Conflict`, `Cycle`, `Downgrade`, `Substituted`, `DuplicateInstalled` and `Limit`. Default limits: 32 packages, 128 fetched entries, 16 dependencies per package, depth 8. Requirements are written `*`, `=VERSION`, `>=VERSION` or `^VERSION` (Cargo caret); only `=` accepts prereleases. The planner mutates nothing and has no transport, HTTP or TLS dependency; the caller downloads archives and verifies them with `publisher_key`.

## Impact on the design priorities

- RAM: only selected candidates are kept; the index is the one already verified. Limits bound the working set.
- Flash memory: no solver code; the planner is a few thousand lines of `no_std` code. Not measured separately.
- CPU time: deterministic, bounded by the limits. Not measured.
- Security and stability: every candidate is authenticated before selection; limits make denial of service predictable; the planner fails closed with typed errors.
- Maintainability: one syntax for requirements, shared with the manifest fields.

## Alternatives that were rejected

- Porting APT's resolver or a SAT solver: rejected; far too large for the device and unbounded on crafted graphs. The planner refuses unmanageable graphs predictably instead.
- A full in-memory catalog: rejected; the planner streams entries from the verified index.

## Consequences

Adding a signed `dependencies` field to manifests and registry entries is a format change and must land together with the other pending format changes to avoid two format bumps (issue #29).

## References

- `crates/manager/src/planner.rs`
- https://github.com/xila-project/package_manager/issues/29
- https://github.com/xila-project/package_manager/pull/72
