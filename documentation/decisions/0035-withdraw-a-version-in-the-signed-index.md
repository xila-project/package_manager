# 0035. Withdraw a version with a state in the signed index

- Status: Accepted
- Date: 2026-12-25
- Source: Recorded (https://github.com/xila-project/package_manager/issues/169)
- Crates: manifest, manager, builder
- Review trigger: the split index (issue 110) lands, or a device can receive a new index without a request

## Context

Published entries and archives are immutable. A version with a security problem
stayed installable, and nothing told the owner of a device about it.

## Decision

A record of `files` in `index.json` can have the member `withdrawn`. Its value is
the reason: 1 to 96 printable ASCII characters without `"` and `\`, and without a
space at either end. An invalid reason makes the index invalid, so a terminal can
show an accepted one. Only a package version can have it, not a key rotation.

**Device.** `candidates` and `check_listed` return `Withdrawn`, so an installer
that uses one of them refuses the version. `index_versions` and the planner skip
it. An upgrade never goes back to an older version by itself. An installed version
stays and runs. `withdrawal` gives the reason for a warning. When no newer version
exists, the user can install an older one that is not withdrawn on an explicit
request ([record 0031](0031-explicit-downgrade-of-one-package.md)). This is
refused across a key rotation. The user must then remove the package first. A
local archive with a developer key reads no index, so no withdrawal applies to it.

**Format version.** It stays 3. The member is absent without a withdrawal, so
such an index does not change. A reader without this record refuses an index with
a withdrawal, because the bytes are not canonical for it. It does not ignore the
state. Until the first withdrawal, old and new installers read the same registry.

**Who withdraws.** The repository key alone, because it signs the index.

- It can already leave a version out of the index, so it gets no new power.
- The package key does not have to agree. Its owner can have lost it, and a thief
  who has it would refuse. The withdrawal is most necessary in these cases.
- The package key alone cannot withdraw. A thief could withdraw the corrected
  versions and keep the devices on a bad one.
- The registry checks the identity of the publisher before it accepts a request.
  A withdrawal does not revoke a stolen package key. The registry must also
  refuse new entries and rotations from this key.
- A thief with the repository key can withdraw each version and hide a
  withdrawal. The correction is a new root without this key.

**Source.** `xila-package registry withdraw` writes `withdrawals/<path>` in the
checkout for the entry `packages/<path>`, and `registry reinstate` removes it.
The two need no key and have `--dry-run`. `registry sign` copies the reason to
the index. The entry and the archive stay published.

## Replay of an old index

| Case | Result |
|---|---|
| The device accepted and saved the index with the withdrawal, or a later one | Refused: the version is below the saved `index_version` |
| The device did not see it, and the old index expired | Refused, if the clock is correct |
| The device did not see it, and the old index did not expire | **Accepted.** An attacker on the path, or a server that keeps the old files, can hide the withdrawal until `expires`: 30 days by default |
| The device only showed the new index, for example with `package search` | **Accepted** as in the third row: these commands do not save the version |
| The repository was removed and added again | **Accepted** as in the third row: the saved version starts at 0 |
| The clock of the device is late | **Accepted** also after `expires` |
| The flash memory of the device was restored | **Accepted** as in the third row: the saved version is old too |
| An entry is checked by its signature only | **Not covered.** The signature proves the origin, and the state is only in the index |

A shorter `--expires-in-days` limits the third case. The registry then signs more often.

## Impact on the design priorities

- RAM: 16 bytes for each index record in the decoded list on a 32-bit target, and
  no byte in the file without a withdrawal. A withdrawal adds at most 111 bytes
  to the file. With the split index, the member moves to the version line. The
  device then keeps one record, and the line buffer grows from 320 to 384 bytes.
- Flash memory: 728 bytes on `thumbv7em-none-eabihf`, without the planner.
- CPU time: one more comparison for each record.
- Security and stability: the refusal is in the library, not only in the command.
  It has no Cargo feature, because a reader without it refuses the index.
- Maintainability: one member, no new signed document.

## Alternatives that were rejected

- No entry in the index: a device with the package gets no information.
- A separate list in the index: it uses less memory for the decoded list, but a
  device that reads a stream must keep it until it finds the version.
- `"withdrawn":null` in each record: 17 bytes for each record in the download.
- A state in the entry: an entry is immutable and has no protection against a replay.

## Consequences

`check_listed` refuses a withdrawn entry. A host tool that checks a complete site
uses `check_file`. An older `xila-package` ignores `withdrawals/` and publishes no
state, so a registry must update it before the first withdrawal.

An installer without this change refuses the complete index of a registry with one
withdrawn version, so it cannot install the corrected version. Do the first
withdrawal only when the devices have the new installer.

## References

- [Split the registry index](https://github.com/xila-project/package_manager/issues/110)
