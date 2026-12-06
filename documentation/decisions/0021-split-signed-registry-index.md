# 0021. Split the signed registry index into hashed buckets and package indexes

- Status: Accepted. Not implemented yet (issue #110)
- Date: 2026-12-06
- Source: Recorded (https://github.com/xila-project/package_manager/issues/110)
- Crates: manifest, manager, builder
- Review trigger: the registry passes 10,000 packages, a bucket passes 32 KiB, or the `package` executable reuses one HTTPS connection for several requests

## Context

`index.json` (format 2, record 0011) lists every registry entry with its path, SHA-256 and size. One entry costs about 155 bytes (1 December 2026, `registry.xila.dev`, 1,556 bytes for 10 entries). Published versions are immutable, so the file only grows. A device must hold the whole file in memory to check its signature. The `package` executable caps it at 256 KiB, which is the complete RAM of the smallest supported board. With one version per package, the file has 155 KB at 1,000 packages and 1.55 MB at 10,000 packages.

## Decision

Index format 3 replaces format 2. The complete format is in [registry-split-index.md](../registry-split-index.md).

- `index.json` is the only signed index file. A repository key signs it with the domain `XILA-REGISTRY-INDEX-V3\0`. It holds `version`, `expires` and the SHA-256 and size of each bucket file. It has 1, 2, 4, 8, 16, 32 or 64 buckets and at most 8 KiB.
- A bucket file `buckets/<number>.jsonl` has one line for each package: the identifier and the SHA-256 and size of the package index. The bucket number of a package comes from the first bits of the SHA-256 of its identifier.
- A package index `packages/<identifier path>/index.jsonl` has one line for each version: the version, the target, the minimum Xila version and the SHA-256 and size of the registry entry.
- Bucket files and package indexes use JSON Lines. Each line is one canonical `miniserde` document of at most 320 bytes. These files have no signature. The digest chain from `index.json` authenticates them.
- Registry entries keep format 4 and their repository key signature. A device authenticates an entry with the digest chain and does not fetch the entry signature.
- The index does not list key rotation records. The previous package key signs each record, and the chain must end at the key that the authenticated entry pins.
- `version` and `expires` keep their meaning. A device stores the highest accepted `version` in its repository configuration file and refuses a lower one.
- The trust model does not change. The root key signs `root.json`. The repository key signs `index.json` and the entries. The package key signs the package manifest and the rotation records.

## Impact on the design priorities

- RAM: the device holds `index.json` (279 bytes at 10 packages, 1.6 KB at 1,000, 6.0 KB at 10,000, 8 KiB at most) and then one line of 320 bytes at a time. The format 2 buffer is 1.5 KB today and reaches the 256 KiB cap at about 1,650 entries. The numbers come from the format, with generated identifiers of 31 bytes on average. They are not measured on hardware.
- Flash memory: the device adds a line reader with a streaming SHA-256 check and removes the index list code. Not measured. The implementation pull request must measure it on a 32-bit target.
- CPU time: a lookup uses 7 HTTPS requests in place of 6, and each request opens a TLS connection. It downloads 3 KB at 10 packages, 11 KB at 1,000 and 28 KB at 10,000, where format 2 needs at least 155 KB and 1.55 MB. It checks one Ed25519 signature less, because it does not check the entry signature.
- Security and stability: one signed file fixes the digest of every other file, so a device never accepts files from two publications. A replaced file fails the digest check. A bucket that does not list a package is an authenticated answer. Rollback and expiry protection stay as in record 0011.
- Maintainability: one streaming check serves the bucket files and the package indexes. The registry repository keeps its content and its signing command.

## Alternatives that were rejected

- Stream the single index: rejected. A device then needs a streaming Ed25519 check, which `ed25519-dalek` provides only in its `hazmat` interface without the strict rules. Each lookup also downloads the complete file.
- Keep the single index and raise the caps: rejected. It conflicts with the RAM priority.
- Sign each package index and drop the top-level file: rejected. A device cannot detect a withheld package index or prove that a package does not exist. Each publication needs one signature for each package.
- One top-level file that lists every package: rejected. It has 130 KB at 1,000 packages and 1.3 MB at 10,000.
- Buckets by identifier prefix: rejected. Reverse-DNS identifiers share prefixes such as `io.github`, so the buckets do not balance. With the hash, the largest bucket is 1.18 times the mean at 10,000 packages.
- Version lines directly in the buckets, without package indexes: rejected. A bucket then grows with every published version. At 10,000 packages with 5 versions each, a lookup downloads about 120 KB.
- A constant `index.json` of 0.3 KB that names one hashed list of buckets: deferred. It saves at most 6 KB of RAM at 10,000 packages and adds one HTTPS request to every lookup. It is the next step when 64 buckets are not sufficient.
- Hashes in file names (TUF consistent snapshots): rejected. The site is small and replaced as a whole. A device that reads during a publication gets a digest mismatch and tries again.
- Binary records: rejected. JSON stays the only data format (record 0002).

## Consequences

The format change is breaking, with no compatibility layer. A device that reads format 2 rejects a format 3 site, because the signature domain differs. The order is package_manager (library and builder), then registry (pinned `xila-package` only), then applications (`package` executable). `MAX_INDEX_FILES` and the 1 MiB `MAX_INDEX_BYTES` go away. The device cap `MAX_INDEX_BYTES` in Applications becomes 8 KiB. Record 0011 keeps its decision on signature domains. This record replaces its description of the content of `index.json` and its reason for the entry signatures.

## References

- [Split registry index](../registry-split-index.md)
- https://github.com/xila-project/package_manager/issues/110
- https://doc.rust-lang.org/cargo/reference/registry-index.html
- https://theupdateframework.github.io/specification/latest/
