# 0037. Read the registry index as a stream

- Status: Proposed
- Date: 2026-12-25
- Source: Recorded (https://github.com/xila-project/package_manager/issues/110)
- Crates: verification, manager
- Review trigger: the index passes 150 KB, or the format of the index changes

## Context

`verify_index` needed the complete `index.json` in memory, and the installer
collected the download in a buffer that doubles. An index with 250 entries needed
106 KB, with one block of 64 KB. A board with 256 KB of RAM does not have this
memory, and an allocation that fails stops the device.

A device needs only the records of the packages that it installs. The files are
sorted, and only one encoding of an index is valid, so a reader can check the
bytes one by one.

## Decision

`TrustedRoot::read_index` gives an `IndexReader`. The caller gives it the file in
chunks of any size. The reader:

- adds each chunk to the hash of each repository key that has the suite of the
  signature. The signed message contains the key, so one hash for all is not
  possible. A hybrid signature adds one SHA-256 state;
- compares the bytes with the canonical encoding in a state machine, without a
  JSON decoder. It checks the limits, the order and the values that
  `decode_index` checks;
- copies only the records that the caller wants (`Wanted`): all, the named
  packages with their rotations, or the newest version for each name that contains
  a text.

**Nothing leaves the reader before the signature check.** `update` returns no
result. `finish` checks the length and the signature first. Only then does it
report a problem of the content, a rollback or the expiry. A wrong signature thus
gives `InvalidSignature` and no other information.

**The length comes first.** The signed message has the length before the document.
The caller gives the `Content-Length` of the response. Without it, the caller can keep
the file in memory and use `verify_index`. A file with another length does not verify.

**One parser.** `verify_index` uses the same reader for a file in memory. It returns
an index without `schema`, because the reader does not keep it.

**Limit of the kept records.** The records are in memory before the signature check,
so a server without a key can choose their number. The caller gives a limit in bytes.
The reader counts 48 bytes, the path, the digest and the reason for each record, and
returns `Error::OutOfMemory` above the limit. Without a limit, the reader could use all
the free memory, and an allocation in another part of the device would then fail.

Each copy also asks for its memory first and gives the same error. This protects the
reader, not the other parts of the device.

The format of the index does not change.

## Impact on the design priorities

Measured on 2026-12-25 against `a4e33ac`, with a repository key of the suite
`ed25519`.

Peak heap on `wasm32-wasip1` (32-bit), with sizes rounded to 8 bytes and without the
overhead of the allocator. "Before" is the download buffer and `verify_index`. "After" is
`read_index` with chunks of 2,048 bytes. Each package has 5 versions, or 2 in the
first row.

| Entries | File | Before | After, one package | After, ten packages | After, search of all |
|---:|---:|---:|---:|---:|---:|
| 28 | 4,191 | 13,288 | 1,008 | 4,800 | 3,040 |
| 250 | 35,937 | 106,248 | 1,728 | 9,264 | 9,376 |
| 1,000 | 143,187 | 423,720 | 1,728 | 9,264 | 35,392 |

- RAM: the heap depends on the wanted records, not on the size of the file. The largest
  block for 250 entries and one package is 592 bytes in place of 65,536. The
  `IndexReader` value has 792 bytes, in the stack or the future of the caller. It is
  not in the table. A package with 600 versions needs 131,776 bytes without a limit, and
  36,064 bytes with a limit of 32 KiB.
- Flash memory: 1,840 bytes more on `thumbv7em-none-eabihf` (99,808 to 101,648), and
  1,904 bytes more with the hybrid suite. The code to download is not included.
- CPU time: the same hash and signature checks. The state machine reads each byte one
  time, and no decoder allocates for each record. Not measured on a board.
- Security and stability: too many wanted records are an error, not a stop of the
  device, when the limit is below the free memory. A test compares the parser with `decode_index` after each small
  change of a document.
- Maintainability: a parser for one document, about 450 lines. A change of the index
  format must change it.

## Alternatives that were rejected

- The split index of issue 110: one more request and one more signature for each
  package, and a change of the format in all repositories. It becomes useful when
  the download itself is too large. It can be published next to `index.json`
  later.
- The JSON decoder on each record: it needs a buffer for one record and accepts
  other encodings, so a second check of the bytes is necessary.
- To write the index to the flash memory and read it two times: it wears the flash
  memory, and the file could change between the check and the use.

## Consequences

An index of up to 1 MiB, the limit of the format, can be read when the wanted records are
below the limit of the caller. A package with too many versions gives an error, also when
the registry is honest.

`package search` without a text keeps one record for each package. When they do not
fit, the command gives an error, and a longer text helps.

A document with a wrong JSON type or syntax gives `NoncanonicalDocument` in place
of `InvalidJson`. This is also the error for another `format_version` or `$schema`.

[Record 0002](0002-miniserde-json-and-canonical-encodings.md) wants one decoder for signed
bytes. The index now has a second one. The comparison tests and the fuzz target check that
the two accept the same documents.

## References

- [Split the registry index](https://github.com/xila-project/package_manager/issues/110)
- [Record 0021](0021-verify-signatures-in-parts-and-expand-keys-on-demand.md)
