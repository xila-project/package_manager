# 0034. Change the fleet key with a signed record

- Status: Accepted (maintainer, 2026-12-25)
- Date: 2026-12-24
- Source: Recorded (https://github.com/xila-project/package_manager/issues/204)
- Crates: manifest, manager
- Review trigger: an owner cannot visit the devices after a theft of the fleet key and the fleet source, or the rotation record gets a new format

## Context

A device trusts one fleet key ([0033](0033-pin-exact-packages-in-fleet-lists.md)). The owner must be able to replace this key without a visit to each device.

## Decision

The present fleet key signs a record that names the next key. The record is the rotation record of a package key, with the name of the fleet in `name` and its own signature domain. The fleet source serves it at `rotations/<generation>.json`.

- `Fleet::next_key` accepts a record only for this fleet, from the stored key and for the next generation. A generation cannot be skipped.
- The device looks for a record only when its key did not sign the list. It saves the new key only when it accepts a list of this key. An incorrect record thus cannot block a device.
- The version floor starts again with the new key. `Fleet::verify_list` ignores a floor of another key generation, and `Fleet::floor` refuses a saved list of another key. The holder of the previous key can have signed the highest version.
- A change from a hybrid key to an Ed25519 key is refused, as for a package key.
- The owner can sign the record to a spare key in advance, and keep the record and the spare seed in another place.

The device has no second recovery key. After a theft of the fleet key and of the fleet source, the thief can publish a record and a list first. A device that accepted a list of the new key of the thief needs a visit of a person. The maintainer accepted this.

## Impact on the design priorities

- RAM: no static data. One record of at most 1,024 bytes and its signature are in memory at a time.
- Flash memory: 160 bytes for `Fleet::next_key`, measured on 25 December 2026 as in record 0033.
- CPU time: one signature verification for each record, only after a change of the key.
- Security and stability: a stolen key without the fleet source has no effect. The owner can publish a prepared record at once.
- Maintainability: `verify_rotation` and the new function share one implementation, with the domain as an argument.

## Alternatives that were rejected

- The domain of the package record for the two records. A key that serves a package and a fleet with the same name could then change the two with one record.
- A second permanent recovery key on the device. It corrects the theft of the key and of the fleet source, but it adds a stored key, a second kind of record and a second key to protect.
- A record that is effective without a list. A mistake of the owner could then lock all the devices out.

## Consequences

- The owner publishes the record and the lists of the new key in the same step, and keeps all the published records.
- The first accepted list of a new key fixes the key of the device. A record alone has no effect.
- A device without the Cargo feature `slh-dsa-sha2-128s` refuses a change to a hybrid key and continues to trust the previous key, also a stolen one. It needs a firmware update. The owner cannot change the fleet back to an Ed25519 key. An owner must stay on Ed25519 unless each device has the hybrid suite.
- A device follows at most 32 changes of the fleet key in one synchronization ([0043](0043-limit-a-synchronization-and-not-the-life-of-a-key.md)).

## References

- [package_manager#204](https://github.com/xila-project/package_manager/issues/204)
- [0011](0011-one-signature-domain-per-registry-kind.md), one signature domain for each kind of document
- [Registry trust](../registry-trust.md), the rotation records of the package keys
