# Golden signed-data fixtures

Fixed, public test vectors for the exact signed bytes described in
[documentation/signed-data.md](../../../documentation/signed-data.md). The keys
are test keys, never secrets; they exist only to make signing reproducible.

| File | Content |
|---|---|
| `test-root.seed`, `test-repository.seed`, `test-package.seed` | `XILA-SEED-V1` framed Ed25519 seeds of the root, repository and package keys |
| `test-fleet.seed`, `test-fleet.pub` | The seed and the public key of the fleet key |
| `test-root.pub`, `test-repository.pub`, `test-package.pub`, `test-next.pub` | The suite-tagged 33-byte public keys |
| `root.json` + `root.json.sig` | Registry root signed by the root key |
| `index.json` + `index.json.sig` | Registry index signed by the repository key |
| `packages/dev/xila/clock/0.1.0.json` + `.sig` | Registry entry signed by the repository key; pins the package key and the archive |
| `rotations/dev/xila/clock/2.json` + `.sig` | Rotation record signed by the previous package key |
| `fleet/1/north.list` | Fleet list: the signature of the fleet key, then the document. It pins `clock.xpk` |
| `fleet/report.json` | Report of a device of this fleet, without a signature. Its digest is an example value |
| `manifest.json` + `manifest.sig` | Package manifest and its detached signature (the `.xila/manifest.json` and `.xila/manifest.sig` entries of the archive) |
| `executables/clock.wasm` | The one payload file listed in the manifest inventory |
| `clock.xpk` | The complete archive built by `xila-package-writer` from the manifest, signature and payload |

The fixtures are produced by the host signing code
(`SigningKey::sign_document` in `crates/builder/src/key.rs`). Regenerate them
after an intentional format change with:

```sh
cargo test -p xila-package-builder --lib golden -- --ignored --nocapture
```

then commit the result. `golden_fixtures_match_the_host_signer` in the same
module fails whenever the checked-in bytes are not reproduced exactly.

`fleet/report.json` has no key, so this command does not write it. A test in
`crates/manifest/src/fleet_report.rs` compares it with the encoder of the device,
and its failure shows the new text.

Consumers:

- `crates/builder/src/golden.rs` re-signs every document and compares bytes;
- `crates/verification/tests/golden.rs` verifies each signature with the
  `no_std` verifier and rejects one-byte changes;
- `crates/manager/tests/golden.rs` runs the whole trust chain over the
  fixtures;
- `crates/reader/tests/golden.rs` streams `clock.xpk` through
  `StreamingVerifier` with the pinned package key.
