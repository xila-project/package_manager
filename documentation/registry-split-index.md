# Split registry index (index format 3)

This document specifies index format 3. Decision record
[0021](decisions/0021-split-signed-registry-index.md) gives the reasons.

Status: specified, not implemented. The code and the published registry use
index format 2, which [registry-trust.md](registry-trust.md) describes.
Issue [#110](https://github.com/xila-project/package_manager/issues/110) tracks
the implementation.

## Terms

- **Index**: the signed file `index.json`.
- **Bucket file**: a file that lists a part of the packages of the registry.
- **Package index**: a file that lists the versions of one package.
- **Entry**: the registry entry of one package version (format 4, not changed).
- **Digest**: the SHA-256 of the exact bytes of a file, as 64 lowercase
  hexadecimal digits.

## Files

Paths are relative to the registry root. The identifier path is the identifier
with each dot replaced by a directory separator.

| File | Content | Authenticated by |
|---|---|---|
| `root.json`, `root.json.sig` | Root format 1, not changed | Root key |
| `index.json`, `index.json.sig` | Version, expiry and the digest and size of each bucket file | Repository key, domain `XILA-REGISTRY-INDEX-V3\0` |
| `buckets/<number>.jsonl` | One line for each package | Digest in `index.json` |
| `packages/<identifier path>/index.jsonl` | One line for each version | Digest in the bucket file |
| `packages/<identifier path>/<version>.json` | Entry format 4, not changed | Digest in the package index |
| `packages/<identifier path>/<version>.json.sig` | Entry signature, not changed | Repository key, domain `XILA-REGISTRY-ENTRY-V3\0` |
| `rotations/<identifier path>/<generation>.json`, `.sig` | Rotation record, not changed | Previous package key |

`xila-package registry sign` generates `index.json`, the bucket files and the
package indexes in the published site. The registry repository does not store
them. The unsigned `catalog.json` for the website does not change.

### `index.json`

```json
{"$schema":"https://raw.githubusercontent.com/xila-project/package_manager/main/schemas/registry-index.schema.json","format_version":3,"version":1796147814,"expires":1798739814,"buckets":[{"sha256":"<digest>","size":1169}]}
```

- `format_version` is 3.
- `version` increases at each publication. It is the signing time in seconds.
- `expires` is the expiry time in Unix seconds and is higher than `version`.
- `buckets` has 1, 2, 4, 8, 16, 32 or 64 records. Record `i` gives the digest
  and the size of bucket file `i`. An empty bucket file has size 0.
- The file has at most 8,192 bytes. With 64 buckets it has about 6,080 bytes.
- The signature is the raw 64-byte Ed25519 signature of record 0011 over
  `XILA-REGISTRY-INDEX-V3\0`, the length and the exact file bytes.

### Bucket files

The bucket number of a package is the first `b` bits of the SHA-256 of its
identifier, where the index has `2^b` buckets. With one bucket the number is 0.
With more buckets it is the first digest byte shifted right by `8 - b` bits.
The file name is the number as two lowercase hexadecimal digits, from
`buckets/00.jsonl` to `buckets/3f.jsonl`.

```json
{"name":"dev.xila.clock","sha256":"bba8faa9ea37b285adec1f9c4dcf8f2da8df4b11f392b52d761122ec9986233c","size":153}
```

- `name` is the package identifier.
- `sha256` and `size` are the digest and the size of the package index.
- Lines are in ascending byte order of `name`, without duplicates.

The builder uses the smallest number of buckets for which each bucket file has
at most 16 KiB. When 64 buckets are not sufficient, it uses 64 buckets and the
bucket files grow. A verifier accepts each permitted number of buckets.

### Package indexes

```json
{"version":"0.3.0","target":"wasm32-wasip1","xila_version":"0.1","sha256":"a293f93eec5875f0c5f390dcdfc218cd149eb0aa350ff28a6d63b5a49357ab9a","size":795}
```

- `version`, `target` and `xila_version` are equal to the same fields of the
  entry. They let a device select a version before it fetches an entry.
- `sha256` and `size` are the digest and the size of the entry.
- Lines are in ascending byte order of `version`, without duplicates.
- A package index has at least one line.

### Line format

Bucket files and package indexes use JSON Lines. Each line is the canonical
`miniserde` encoding of one record, followed by one line feed (byte `0x0A`).
A file has no empty line, no carriage return and no byte order mark. The format
of the lines belongs to index format 3, so a line has no version field.

## Limits

| Limit | Value | Reason |
|---|---|---|
| `index.json` | 8,192 bytes | The only index file that a device holds in memory |
| Buckets | 64 | Keeps `index.json` below its limit |
| Line | 320 bytes | The longest valid version line has 273 bytes, the longest bucket line 199 |
| Bucket file | 1 MiB | Bounds a download. A device reads it as a stream |
| Package index | 1 MiB | Bounds a download. About 6,800 versions of 153 bytes |
| Entry | 64 KiB (`MAX_MANIFEST_BYTES`) | Not changed. Published entries have 766 to 814 bytes |

## Signatures and keys

| Key | Signs | Change |
|---|---|---|
| Root | `root.json` | None |
| Repository | `index.json` and each entry | The index domain becomes `XILA-REGISTRY-INDEX-V3\0` |
| Package | Package manifest and rotation records | None |

Bucket files and package indexes have no signature. A device accepts a file
only when its size and its digest are equal to the values in the file one
level above. The chain starts at the signed `index.json`.

The entry signature stays for host tools and mirrors, which can check one
entry without the index. A device does not fetch it.

The index does not list rotation records. A device accepts a rotation chain
only when the previous package key signs each record and the last key is equal
to the key of the authenticated entry
(`xila_package_manager::trust::verify_key_continuity`). A list in the index
adds no protection to this check. `registry check` and `registry verify-signed`
continue to check each published rotation record.

## Freshness and rollback

- **Rollback.** A device stores the highest accepted `version` in the field
  `index_version` of its repository configuration file
  (`/configuration/system/packages/repositories/<name>.json`, repository
  format 1, about 250 bytes). It refuses an index with a lower `version`. An
  equal `version` is the same publication. The device replaces the file with
  a write and a rename, and only when the root version or the index version
  increases. That is one flash write for each publication, at most.
  Read-only commands do not write.
- **Freeze.** A device with a trustworthy clock refuses an index at or after
  `expires`. A device without a clock cannot check the expiry. The registry
  signs for 30 days and signs again each week.
- **Consistency.** Each lower file is accepted only through the digests of one
  verified `index.json`. A device cannot combine files of two publications.
- **Replaced file.** The size or the digest differs. The device rejects the
  file.
- **Removed package.** The new bucket file does not list the package. This is
  an authenticated answer: the package is not in the registry.
- **Withheld file.** The bucket file lists the package, but the server does
  not return the package index. The device reports a repository error. It does
  not report that the package does not exist.
- **Publication during a lookup.** File names do not change between
  publications. A device can read a new `index.json` and an old lower file, or
  the reverse. The digest check fails. The device starts again from
  `index.json` one time, then reports the error.

## Device procedure

Lookup of the package `name`, with an optional exact version:

1. Fetch and verify `root.json` as today.
2. Fetch `index.json` (at most 8,192 bytes) and its signature. Verify the
   signature with the repository keys. Decode the file. Check `version` and
   `expires`. Keep `version`, and the digest and size of the bucket of `name`.
   Release the buffer.
3. If the bucket size is 0, the package does not exist. Otherwise read the
   bucket file as a stream. Keep the record whose `name` is equal.
4. Read the package index as a stream. Keep the record of the exact version,
   or of the newest release that is compatible with the device target and the
   running Xila version (`trust::compatible` rules, semantic version order,
   no prerelease).
5. Fetch the entry with the size of the record as the limit. Check its size
   and digest. Decode it. Check that its identifier, version, target and Xila
   version are equal to the request and to the record. Apply the package key
   checks of `verify_entry`.
6. Download and verify the archive as today.

Stream rules for steps 3 and 4:

- Stop with an error when the stream is longer than the expected size.
- Update the SHA-256 state with each received chunk.
- Collect one line in a buffer of 320 bytes. A longer line is an error.
- Decode each complete line with `miniserde`. Keep at most one record.
- Use the kept record only after the end of the stream, when the size and the
  digest are correct.

No step allocates memory in proportion to the size of a bucket file or of a
package index.

`package search` reads each bucket file in turn with the same rules and prints
the identifiers that match. That is 1 request for each bucket and about
130 bytes for each package.

## Sizes

Computed on 6 December 2026 from the format, with generated identifiers of
31 bytes on average (`io.github.<account>.<name>`), 5 versions for each
package, and the 10 published `dev.xila` packages. Not measured on hardware.

| Packages | Buckets | `index.json` | Bucket file, mean | Bucket file, largest | One flat list | Lookup download |
|---|---|---|---|---|---|---|
| 10 (published) | 1 | 279 B | 1,169 B | 1,169 B | 1,169 B | 3.1 KB |
| 1,000 | 16 | 1,630 B | 8,124 B | 10,070 B | 130 KB | 11.4 KB |
| 10,000 | 64 | 6,013 B | 20,304 B | 24,058 B | 1.30 MB | 27.9 KB |
| 100,000 | 64 | 6,077 B | 203 KB | 213 KB | 13.0 MB | 211 KB |

"One flat list" is the size of a single top-level file with one line for each
package. It shows why the second level is necessary. "Lookup download" is
`index.json`, its signature, one mean bucket file, one package index with
5 versions and one entry of 800 bytes.

A third level is not necessary below about 16,000 packages, where the mean
bucket file reaches 32 KiB. Above that, a lookup stays correct and uses the
same RAM, but it downloads more.

## Device RAM

Buffers of the index data in the `package` executable. The HTTP head buffer
(8,192 bytes) and the TLS buffers exist today and are not counted.

| Step | Buffers | 10 packages | 1,000 | 10,000 | Maximum |
|---|---|---|---|---|---|
| `index.json` | File, 27 bytes of signature prefix, 64 bytes of signature | 0.4 KB | 1.7 KB | 6.1 KB | 8.3 KB |
| Bucket file | Line (320 B), SHA-256 state (about 110 B), one record (40 B) | 0.5 KB | 0.5 KB | 0.5 KB | 0.5 KB |
| Package index | Line (320 B), SHA-256 state, one record (about 180 B) | 0.6 KB | 0.6 KB | 0.6 KB | 0.6 KB |
| Entry | File | 0.8 KB | 0.8 KB | 0.8 KB | 64 KiB |

The peak of a lookup is the largest row, because each step releases its
buffers before the next step. An installation adds the archive download and
the manifest check, which do not change.

Requirements for the library, so that these numbers hold:

- The signature check of `index.json` uses the receive buffer with the domain
  and the length in front of the file. It does not copy the file.
- The decoder of `index.json` keeps one bucket record. It does not build the
  list of the buckets. A decoder that builds the list adds about 100 bytes for
  each bucket (6.4 KB at 64 buckets).

Format 2 for comparison: the device holds the complete index, a copy with the
signature prefix and the decoded list, which is about 3 times the file size.
The file has 1,556 bytes today and 155 bytes for each entry.

## Migration

Index format 3 replaces format 2. No compatibility layer exists, as for each
format change before 1.0.

1. **package_manager.** The manifest crate gets the format 3 types, the line
   encodings and the limits. The manager crate gets the bucket selection, the
   stream check and the planner catalog on top of it. `registry sign` writes
   the new files and `registry verify-signed` checks them. The JSON Schema of
   the index changes. The manifest, manager and builder crates get a minor
   version.
2. **registry.** The pinned `xila-package` version changes. The entries,
   `root.json` and `tools/sign.sh` do not change. The next publication writes
   a format 3 site.
3. **applications.** The `package` executable follows the device procedure.
   Its `MAX_INDEX_BYTES` becomes 8,192. Platforms then updates its lockfile.

A device with a format 2 `package` executable rejects the format 3 site with a
signature error, because the domain differs. It cannot install from the
registry until its firmware has the new executable. Installed packages
continue to work. To keep this period short, publish the format 3 site only
when the Applications pull request is ready to merge. The stored
`index_version` stays valid, because `version` is still the signing time.

## Comparison with other designs

| Design | Element | Index format 3 |
|---|---|---|
| crates.io sparse index | One file for each crate, one JSON line for each version, fetched on demand | Same for the package index |
| crates.io sparse index | No signature, trust in HTTPS | Digest chain from a signed file |
| TUF | Root role | `root.json` and the root key |
| TUF | Timestamp and snapshot roles | Both in `index.json`: version, expiry and the digests of all lower files, signed by the repository key |
| TUF | Targets role | Bucket files, package indexes and entries, authenticated by digest and not by a key of their own |
| TUF | Hashed bin delegation | Buckets by the hash of the identifier |
| TUF | Delegated targets | The package key that an entry pins signs the package manifest |
| TUF | Consistent snapshots (hash in file names) | Not used. A digest mismatch causes one more attempt |
| TUF | Signature thresholds | Not used. One of at most 4 repository keys signs |
