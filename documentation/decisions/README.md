# Design decisions

This folder holds the decision records of this repository. Each record is one Markdown file named `NNNN-short-title.md`, where `NNNN` is a four-digit number in date order inside this repository. A record states one design decision, the context, the reasons, the impact on the design priorities (RAM, flash memory, CPU time, security and stability, maintainability), the rejected alternatives and the consequences. The header of a record gives its status, its date, its source, the crates or packages it concerns (`Crates:`), and the event or measurement that should make someone revisit it (`Review trigger:`). Records are written in ASD-STE100 Simplified Technical English: one idea per sentence, short active sentences, present tense, the same term for the same concept, no em or en dashes. A record has `Source: Recorded (link)` when a pull request, issue, commit or document states the decision, or `Source: Inferred` when the code and the history show a deliberate choice without a recorded decision. Never rewrite an accepted record: a change of decision is a new record that supersedes the old one, and the old one gets `Superseded by NNNN`. Read this folder before you change a design that a record covers, and add or supersede a record when you make a design choice.

| Number | Title                                                                            | Status   | Date       |
| ------ | -------------------------------------------------------------------------------- | -------- | ---------- |
| 0001   | Share one no_std verification library                                            | Accepted | 2026-10-26 |
| 0002   | Use miniserde for JSON, with one owner for the canonical encodings               | Accepted | 2026-10-26 |
| 0003   | Keep the crates private and release the binary with release-plz in git-only mode | Superseded in part by 0030 | 2026-10-26 |
| 0004   | Use a restricted uncompressed USTAR container for .xpk packages                  | Accepted | 2026-10-26 |
| 0005   | Keep two manifests and sign the complete file inventory                          | Accepted | 2026-10-28 |
| 0006   | Share the no_std inventory, hash and signing code between host and device        | Accepted | 2026-10-28 |
| 0007   | Store executables in executables/ inside a bundle                                | Accepted | 2026-11-02 |
| 0008   | Carry the launcher shortcut as an ordinary signed file                           | Superseded | 2026-11-02 |
| 0009   | Generate and check registry documents only with xila-package                     | Accepted | 2026-11-02 |
| 0010   | Sign packages in CI with a secret-backed Ed25519 key                             | Accepted | 2026-11-02 |
| 0011   | Use one signature domain per registry document kind                              | Accepted | 2026-11-04 |
| 0012   | Expose the xila-package command line as a library                                | Accepted | 2026-11-18 |
| 0013   | Declare the minimum Xila version in packages instead of an ABI number            | Accepted | 2026-11-21 |
| 0014   | Use reverse-DNS identifiers with signed namespace files                          | Accepted | 2026-11-22 |
| 0015   | Check native target compatibility by architecture rules                          | Accepted | 2026-11-22 |
| 0016   | Use a bounded deterministic planner instead of a SAT solver                      | Accepted | 2026-11-22 |
| 0017   | Keep version 1 packages uncompressed and defer per-file LZ4                      | Accepted | 2026-11-22 |
| 0018   | Install packages as crash-consistent journaled transactions                      | Accepted | 2026-11-22 |
| 0019   | Build project packages with the language toolchain                              | Accepted | 2026-11-29 |
| 0020   | Keep named shortcuts in the signed file inventory | Accepted | 2026-11-29 |
| 0021   | Verify signatures in parts and expand trusted keys on demand                     | Accepted | 2026-12-06 |
| 0022   | Tag signature suites and introduce the Ed25519 and SLH-DSA hybrid                 | Accepted | 2026-12-08 |
| 0023   | Remap local source paths in package builds                                        | Accepted | 2026-12-10 |
| 0024   | Index the manifest over its bytes instead of decoding a copy                      | Accepted | 2026-12-12 |
| 0025   | Borrow SLH-DSA signatures during verification | Accepted | 2026-12-18 |
| 0026   | Delegate firmware signing to a separate role | Proposed | 2026-12-18 |
| 0027   | Pin the package README in a registry document outside the device path | Accepted | 2026-12-20 |
| 0028   | Sign TLS trust anchor files with a publisher key outside the package trust chain | Accepted | 2026-12-20 |
| 0029   | Publish each root version and save the root keys on the device | Accepted | 2026-12-22 |
| 0030   | Prepare the crates for crates.io | Accepted | 2026-11-22 |
| 0031   | Install an older version only on an explicit request | Accepted | 2026-12-23 |
| 0032   | Apply the version rule to a bundle without an origin record | Accepted | 2026-12-24 |
| 0035   | Withdraw a version with a state in the signed index | Accepted | 2026-12-25 |
| 0036   | Sign with an external program | Proposed | 2026-12-25 |
| 0037   | Read the registry index as a stream | Accepted | 2026-12-25 |
| 0046   | Package a Python application with its libraries | Accepted | 2026-12-31 |
