# Fuzzing the package and registry parsers

This directory holds the cargo-fuzz harnesses for every parser that reads
bytes or text from a package or registry file. See
<https://github.com/xila-project/package_manager/issues/91> for the design
decision and the list of targets.

The harnesses live in their own Cargo workspace on purpose: they are built
only with a nightly toolchain by the fuzzing jobs, so the crates keep their
MSRV of 1.100 and their default build on stable is unchanged.

## Run locally

```sh
mise run fuzz:setup   # nightly toolchain with rust-src, plus cargo-fuzz
mise run fuzz:run     # every target for 120 seconds each
FUZZ_SECONDS=600 mise run fuzz:run   # longer local run
FUZZ_TARGET=archive mise run fuzz:run   # one target
```

Corpora, build artifacts and crash files stay in `fuzz/corpus`, `fuzz/target`
and `fuzz/artifacts` and are never committed. To keep them outside the
repository, run with `CARGO_TARGET_DIR` and `FUZZ_CORPUS` pointing elsewhere,
for example under `~/.cache/xila-scratch/fuzzing/`.

The JSON targets are seeded from `tests/fixtures` and
`crates/builder/tests/fixtures`; the archive targets are seeded by
`cargo run --release --example make_seeds -- <corpus-root>`, which writes a
signed and an unsigned package plus damaged variants. No target uses the
network.

## Runs in the continuous integration

| Run | Jobs | Time for each target |
| --- | --- | --- |
| Pull request that changes a crate that a harness uses, a seed or a harness | one job | 5 seconds |
| Every Monday at 06:00 UTC, or started by hand | six jobs, three targets each | 1800 seconds |

libFuzzer runs each seed before the time limit applies. The pull request run
thus finds a harness that does not build, a seed that fails and a shallow
fault. A deeper fault appears in the weekly run, not in the pull request that
adds it. Each run tests all its targets, also after one of them fails.

## Targets

| Target | Parser under test |
| --- | --- |
| `firmware_manifest` | Canonical firmware manifest and board identifier round-trip |
| `manifest` | `xila_package_manifest::decode` / `encode` round-trip |
| `developer_manifest` | `decode_developer` / `encode_developer` round-trip |
| `archive` | in-memory and streaming TAR readers, signed and unsigned |
| `archive_roundtrip` | `write_package` then every reader returns the same manifest |
| `file_inventory` | `FileHasher`, `Inventory`, `verify_bytes`, digest decoding |
| `signature_key` | `PublicKey::from_slice` / `verify_slice`, `decode_sha256` |
| `registry_entry` | `decode_registry_entry` round-trip |
| `rotation` | `decode_rotation` round-trip and public key decoding |
| `namespace` | `decode_namespace` round-trip, `Namespace::matches_identifier` |
| `trust_root` | `decode_root` round-trip, named-key decoding |
| `trust_index` | `decode_index` round-trip, `Index::file`, index listings, and `TrustedRoot::read_index` in two chunks against `decode_index` |
| `repository_origin` | `decode_repository` / `decode_origin` round-trips |
| `transaction` | `decode_transaction` round-trip, temporary names |
| `version` | `XilaVersion`, `SemanticVersion`, `VersionRequirement`, identifiers, targets |
| `trust_chain` | `TrustedRoot` bootstrap/verify chain on untrusted bytes |
| `presentation` | `decode_presentation` / `encode_presentation` round-trip |
| `fleet_list` | `decode_fleet_list` round-trip, `Fleet::verify_list`, `Fleet::floor` and `Fleet::next_key` on untrusted files |
| `fleet_report` | `decode_fleet_report` on untrusted reports, compared with `FleetReportEncoder` |
