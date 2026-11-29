# 0004. Use a restricted uncompressed USTAR container for .xpk packages

- Status: Accepted
- Date: 2026-10-26
- Source: Recorded (https://github.com/xila-project/package_manager/pull/8, https://github.com/xila-project/package_manager/pull/20, https://github.com/xila-project/package_manager/pull/31, https://github.com/xila-project/package_manager/pull/77, https://github.com/xila-project/package_manager/issues/27)
- Crates: reader, writer, manifest, bundle
- Review trigger: Core issue #402 freezes the format, or packages pass about 512 KiB

## Context

A package must be verifiable on a microcontroller in one forward pass, with memory bounded independently of the archive size. The reader gets 512-byte blocks from flash, a file system or a network stream. Earlier candidates included CPIO, SWUpdate, APK, IPK and custom framing.

## Decision

A `.xpk` file is a restricted, uncompressed USTAR archive. The first entry is `.xila/manifest.json`, the versioned JSON manifest. The second entry is the optional detached Ed25519 signature `.xila/manifest.sig`. The declared payload files follow in manifest order. The manifest is capped at 64 KiB raw and lists at most 128 files, each with its path, length and SHA-256. The reader `StreamingVerifier` consumes one 512-byte block at a time through `extract`. It verifies the header signature before any payload is accepted. It hashes each file as its chunks arrive. It accepts the package only when `finish` succeeds. Extraction returns each declared file in the same pass. An installer therefore stages files without parsing the TAR twice. The reader rejects undeclared entries, unsafe paths, duplicate or missing files, skipped nonzero blocks and trailing garbage. The archive uses the pinned `tar-no-std` parser.

## Impact on the design priorities

- RAM: bounded by the manifest and the caller's 512-byte block. One SHA-256 state and one Ed25519 verifier are also held. The manifest holds at most 64 KiB raw until the signature passes. It holds at most 128 parsed entries afterwards. The bound is independent of archive and file size. The signed manifest buffer is freed right after authentication (pull request #69).
- Flash memory: no decompression code and no second archive parser on the device.
- CPU time: one pass over the archive. Not measured on hardware.
- Security and stability: verification fails closed. Nothing is extracted or executed before the header signature verifies. The package is proven only at `finish`.
- Maintainability: the host writer produces deterministic archives. Host and reader share the parser rules.

## Alternatives that were rejected

- CPIO, SWUpdate, APK, IPK and custom framing were rejected. Restricted USTAR is simple, deterministic and verifiable block by block.
- Buffering the whole archive in memory was rejected. It does not fit on 256 KB devices.
- Per-file compression was deferred. See record 0017.
- A custom XPK framing was measured in the earlier monorepository. On a synthetic corpus it was about 1 percent smaller than ustar. It was rejected because the evidence was not enough to own a permanent proprietary format. CPIO `newc` stayed a candidate (core commit 78d90bf6, `docs/packages/container-format-evaluation.md`, 2026-10-20). The original design proposal in closed pull request #1 reached the same profile. That profile is restricted USTAR, manifest first, detached Ed25519 signature second.

## Consequences

The version 1 manifest and its limits (64 KiB, 128 files) are part of the format. The format is experimental until the first release. The installer must keep staged files quarantined until `finish` succeeds.

## References

- `crates/reader`, `crates/writer`
- `documentation/package-container-proposal.md`
- https://github.com/xila-project/package_manager/issues/27
- https://github.com/xila-project/package_manager/pull/1
- https://github.com/xila-project/core/blob/78d90bf6/docs/packages/container-format-evaluation.md
