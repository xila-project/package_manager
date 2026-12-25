# 0043. Limit a synchronization and not the life of a key

- Status: Proposed
- Date: 2026-12-26
- Source: [Issue 235](https://github.com/xila-project/package_manager/issues/235)
- Crates: manifest, manager, writer, builder
- Review trigger: a package or a fleet changes its key more than 32 times between two synchronizations of a device

## Context

A key of a package or a fleet had at most generation 33. The limit bounded the
work of a device, but it also bounded the life of the identifier: after 32
changes, no other key was possible.

A list of a fleet has two limits, 32 names and 4,096 bytes. The documentation
gave the two limits the same weight.

The manifest accepted a path of 200 bytes of UTF-8. The archive writer accepts
only 99 bytes of ASCII, so a valid manifest could describe a package that cannot
be written.

## Decision

- A key generation has no maximum. `MAX_ROTATION_RECORDS` limits the chain to 32
  records in one synchronization.
- The library applies this limit. `trust::rotation_generations` gives the
  generations of the records to read, or an error before the first download.
  `verify_key_continuity` uses it too. `Fleet::next_key` has the generation of the
  saved key as a parameter and uses the same function.
- `registry download` is not a device. It verifies all the records of a package,
  one at a time and without a limit.
- The limit of 4,096 bytes for a list of a fleet stays. It is the real limit.
  `fleet sign` gives the length of a list that is too long, and does not sign it.
- A path of a manifest has at most `MAX_PATH_BYTES` (99) printable ASCII bytes.
  The manifest checks it, thus the writer and the bundle builder do not.

## Alternatives

- A lower limit of names for a fleet. The length of a list depends on the length
  of the identifiers, so each number of names is wrong for some lists.
- A rule in the documentation that each caller counts the records. A caller can
  forget it, and the compiler does not show the error.
- A type that holds the present key and verifies each record. The installer
  verifies the records of a package again before the activation, so the device
  would verify each signature two times.
- A saved key after each record of a package. A device could then follow a longer
  chain in parts, but it would trust a key that no installed package uses.

## Consequences

- The document formats and their versions do not change. An older reader refuses
  generation 34.
- A device that is more than 32 generations behind the entry of a package refuses
  the upgrade. The owner removes the package and installs it again.
- A device that is more than 32 changes behind the key of its fleet refuses each
  list, because it saves a key only with an accepted list. The owner configures
  the fleet again on this device, with the present key.
