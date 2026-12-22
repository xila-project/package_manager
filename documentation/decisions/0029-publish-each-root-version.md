# 0029. Publish each root version and save the root keys on the device

- Status: Accepted
- Date: 2026-12-22
- Source: [Applications issue 580](https://github.com/xila-project/applications/issues/580)
- Crates: manifest, manager, builder
- Review trigger: the number of root versions makes the walk of a device too slow, or a device gets a trusted store for the root document

## Context

A root key of the previous root signs each new `root.json`. A device that only
knows the pinned key cannot accept a root that another key signed. It needs each
version between its last root and the current one. The registry published only
the current `root.json`, and `registry root` could list only one root key. Thus
no change of the root key was possible without new firmware.

A device also had no function to start from saved keys. `TrustedRoot::bootstrap`
takes the keys that the firmware pins, and it applies the rules for a pin.

## Decision

- The registry publishes version `N` of the root at `roots/N.json`, with its
  signature at `roots/N.json.sig`. `root.json` stays the current version, and
  the file in `roots/` for that version has the same bytes. These files are not
  in the index: a device reads them before it can trust a repository key.
- In a checkout, `roots/` holds only the retired versions. `registry sign` adds
  the current one. `registry check` and `registry verify-signed` refuse a
  missing version and a version that the one before it did not authorize.
  `registry check --previous` refuses a new root when the approved one is not in
  `roots/`, and a change to a published version.
- The key that signs a root must be in the `root_keys` of that root. A device
  saves these keys and can then authenticate the same `root.json` at the next
  synchronization. Without this rule, the device could not do so after a change
  of the key.
- A change of the root key takes two versions. The old key signs the first one,
  which lists the two keys. The new key signs the second one, which lists only
  the new key. `registry root --next-root-public-key --next-root-id` writes the
  first one.
- `TrustedRoot::resume` accepts a root from the saved keys, the saved version
  and the saved policy floor. When no saved key signed `root.json`, the device
  applies each file of `roots/` in turn, from the saved version.

## Alternatives

- **Save the full `root.json` on the device.** It gives the same result, but the
  device stores the repository keys, the policies and the identifiers two times.
- **Put several signatures on one root.** The old and the new key sign the same
  document, so one version is sufficient. It needs a new signature format, and a
  device that skips this version still needs the older files.
- **Permit a signer that the root does not list.** One version less, but the
  device must then save the signer apart from the root keys, and the removed key
  stays trusted for that version.

## Consequences

- An older root that does not list its signer is refused. The published root of
  the Xila registry, version 3, lists its signer.
- A device reads one document and one signature of at most 7,921 bytes for each
  version that it follows, one at a time.
- A stolen root key that a later root removed cannot sign a root for a device
  that already accepted the later root. A device that did not yet see that root
  still trusts the old key.
