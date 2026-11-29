# 0017. Keep version 1 packages uncompressed and defer per-file LZ4

- Status: Accepted
- Date: 2026-11-22
- Source: Recorded (https://github.com/xila-project/package_manager/issues/27, https://github.com/xila-project/package_manager/pull/77, https://github.com/xila-project/package_manager/blob/main/documentation/package-container-proposal.md)
- Crates: reader, writer, manifest
- Review trigger: packages pass about 512 KiB, or a slow link becomes a primary install path

## Context

WebAssembly (Wasm) payloads compress well. A compressed package would download faster. The device must decode it before it can verify or install it. The reader memory must stay bounded.

## Decision

Version 1 packages stay uncompressed USTAR (record 0004). Per-file LZ4 is deferred. The decision was measured on the six published `wasm32-wasip1` packages. Those are 610,304 archive bytes and 580,301 payload bytes. Whole-file LZ4 gives 59.6 percent of the payload size. LZ4 in independent 4 KiB blocks gives 67.7 percent. LZ4 HC 12 gives 49.4 percent. Deflate 9 gives 40.9 percent. Installed files are stored expanded. A streaming install never keeps the archive. Compression therefore saves only download bytes, about 25 to 50 KiB per package. It does not save flash memory or write cycles. That does not justify a decoder buffer (about 8 KiB), extra reader code, a format version bump and decompression-bomb limits. Revisit LZ4 when packages routinely exceed about 512 KiB. Revisit LZ4 when a slow link (serial, Bluetooth Low Energy) becomes a primary install path. If LZ4 is adopted, use independent blocks of at most 4 KiB. Keep uncompressed entries valid. Sign the encoding with the stored and expanded lengths. Hash the expanded bytes. Measure reader code size, peak heap and throughput on a constrained microcontroller.

## Impact on the design priorities

- RAM: no decoder buffer. Peak memory stays at the record 0004 budget. Not measured on hardware.
- Flash memory: installed size equals the payload size. Compression would not reduce it.
- CPU time: no decompression on the device. Not measured.
- Security and stability: no decompression-bomb surface. The signed hashes cover the exact stored bytes.
- Maintainability: one encoding, one format version. No decoder to maintain.

## Alternatives that were rejected

- Per-file LZ4 now was rejected on the measurements above. The gain is download bytes only.
- Whole-archive compression was rejected for the same reason plus a non-streaming reader.

## Consequences

The revisit condition (package size or slow link) is part of the decision. The measurements were made on host, not on hardware.

## References

- `documentation/package-container-proposal.md`
- https://github.com/xila-project/package_manager/issues/27
- https://github.com/xila-project/package_manager/pull/77
