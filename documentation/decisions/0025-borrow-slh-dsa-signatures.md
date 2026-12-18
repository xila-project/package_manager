# 0025. Borrow SLH-DSA signatures during verification

- Status: Proposed
- Date: 2026-12-18
- Source: Recorded (https://github.com/xila-project/package_manager/issues/145)
- Crates: verification
- Review trigger: RustCrypto releases multipart verification from borrowed signature bytes, or the upstream verifier changes.

## Context

The WT32-SC01 Plus limits a frame to 14,482 bytes. RustCrypto `slh-dsa`
0.2.0 decodes a 7,856-byte signature into owned arrays. The frame reaches
19,904 bytes even when the caller already holds the encoded signature.

## Decision

Use the verification routine from [minisign-verify 0.3.2](https://github.com/jedisct1/rust-minisign-verify/blob/98b672329991efbed8714b3ca8850670faaeddd8/src/crypto/slh_dsa.rs).
Its public interface does not expose this routine. Keep the MIT notice and
the source revision with the code. Adapt the routine to hash borrowed
message parts with RustCrypto SHA-256. Keep its signature slices and fixed
arrays for 14 FORS roots and 35 Winternitz chains. This is a local copy of
a third-party verifier, an exception to the dependency approach in record
0001. Keep the builder on RustCrypto for signing.

Keep the suite, signed bytes, empty context and hybrid checks of record 0022.
Use the same verification code on the host and the device.

## Impact on the design priorities

Linked probes on 18 December 2026 used size optimization, fat link-time
optimization and one code generation unit. Issue #145 gives the setup.

| Target | Frame before | Frame after | Flash before | Flash after |
| --- | ---: | ---: | ---: | ---: |
| ESP32-S3 | 19,904 | 2,048 | 40,281 | 33,946 |
| RV32IMC | 19,856 | 2,000 | 39,307 | 32,764 |

All sizes are in bytes. Neither probe needs heap or static RAM. A frame
excludes callees. The board still needs an installation stack measurement.
Median host time per check fell from 478 to 412 microseconds in this run.

The local adaptation needs independent review. Test it with the NIST and
OpenSSL vectors, modified signatures and hybrid signatures from the builder.
Check upstream fixes until the local copy can be removed.

## Alternatives and consequences

- Borrowing the parsed result still constructs the arrays. It raised the
  Xtensa frame to 24,128 bytes.
- A local RustCrypto experiment decoded one FORS tree or XMSS layer at a
  time. The frame fell to 1,808 bytes on Xtensa. The interface needs an
  upstream release or a fork of the signing and verification crate.
- A separate stack needs an allocator and keeps the large working set.
- Keep the Platforms exception until the firmware uses this change and its
  stack check passes without the exception.
