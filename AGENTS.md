# Design priorities

Treat Xila as an optimization problem. The goal is to give the most features. Every change must respect these constraints, in this order of importance:

1. RAM. Xila must run on devices with as little as 256 KB of RAM.
2. Flash memory, a little less important than RAM.
3. CPU time, a little less important than flash memory.
4. Security and stability, a little less important than CPU time.
5. Maintainability: a small code base, a consistent style and a clear structure.

When two constraints conflict, the higher one wins. A refactor that removes code but adds RAM or flash memory needs a measured reason before merge. Do not remove a security or stability check to save lines. Measure RAM and flash memory on a 32-bit target when a change adds shared, generic or async code.

# Releases

The package manager is an independent leaf repository. Its crates use their own
SemVer versions and per-crate tags such as `xila-package-builder-vX.Y.Z`. Before
1.0, a breaking change bumps a crate's minor version and compatible changes
bump its patch version. Publish these crates before the Xila SDK and Tools.
Package and registry format versions follow their own lifecycles. Run
`mise run release:package` to check the crates.io archives. The manifest and
verification libraries come first, then bundle and manager, then writer,
reader and builder.

Packages declare the minimum Xila version as `major.minor`. Before Xila 1.0 the
minor must match. From 1.0 onward the major must match and the running minor
must be at least the declared minor.

See [the Xila release policy](https://github.com/xila-project/core/issues/276).

# Design decisions

Read `documentation/decisions/` before you change a design that a record covers, and add or supersede a record when you make a design choice.
