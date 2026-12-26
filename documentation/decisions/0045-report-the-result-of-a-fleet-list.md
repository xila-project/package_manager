# 0045. Report the result of a fleet list to the owner

- Status: Proposed
- Date: 2026-12-26
- Source: Recorded (https://github.com/xila-project/package_manager/issues/204)
- Crates: manifest
- Review trigger: a device gets its own key, a receiver needs a proof of the content, or a list can have more than 32 names

## Context

A device that follows a fleet list (record 0033) changes its packages without a
person. The owner sees a failed installation only on the device itself. Issue 204
leaves the report of a device to its owner as a separate, optional step.

Devices in the field have different firmware versions. A receiver thus reads
reports from older and from newer devices at the same time.

## Decision

A device sends one JSON document of at most 2,048 bytes to an HTTPS address that
its owner configures. The Cargo feature `fleet-report` of the manifest crate has
the format. It is off by default. The [README of the
crate](../../crates/manifest/README.md#fleet-reports) describes each member.

**Content.** The report names the fleet, the group, the target and the version of
Xila of the firmware, and the saved list. It has one word for the result. It names
only the packages that differ from the list. A reader with the list thus knows the
version of each other package.

**Privacy.** The report says nothing about the packages that the list does not name,
also not their number. An owner can do nothing with this number, and it tells something
about the person who uses the device. The report has no name of a network, no serial
number, no path and no message of an error. A message can contain a path or an
address, so it stays on the device. The credential identifies the device. In addition to
the members, the receiver learns these facts:

- the installed version of each package of the list, also if a person installed this
  version from another source;
- the time of each report. A device sends one after each start and at least once each
  day, so the receiver sees when it starts and when it is off;
- the network address of the connection, and thus the approximate place.

The owner must tell a person who uses the device about these facts. The guide of the
fleets says it.

**Two limits.** A device writes at most 2,048 bytes, because the text is in its RAM. A
receiver accepts 8,192 bytes, because it is a computer and it can be older than the
device: with one limit, it would refuse the first longer report of a later device. For
the same reason the receiver has no limit for the number of differences.

**Fixed words.** A result and a reason are words of a fixed set. A receiver can
count and translate them, and the text of a message can change. The result `failed` is
for a problem of the device itself, for example its storage. Without it, the owner would
examine the server.

**Identity.** The report does not name the device. The credential of the request
identifies the sender. A name in the report would be a second identity that can
differ from the first one.

**Growth.** A reader ignores a member that it does not know, and accepts a word that
it does not know if the word has 1 to 32 characters `a`-`z`, `0`-`9` and `-`. A new member
that a reader can ignore keeps `format_version`. A change that a reader must not
ignore increases it. This is the rule of record 0041.

**Reserved member.** The settings of a fleet are only a proposal
([issue 245](https://github.com/xila-project/package_manager/issues/245)). If they
are accepted, their result has its place in this member:

```json
"settings":{"sha256":"<digest of the settings document>","result":"<one word>"}
```

A record about the settings defines the words. No code writes or reads this member
now, and no other use of the name `settings` is permitted.

**No signature.** The report gives information only. No device and no command
installs, removes or signs something because of a report. HTTPS protects it on its
way, and the credential identifies its sender.

**Destination.** The file `fleet.report` of the device has the address and the
credential. A fleet list cannot set or change it: the fleet key selects packages, and
must not select who receives information about a device. The credential can differ from
`fleet.credential`, which can be the same for a complete group.

**Encoder.** The device writes the text directly from borrowed values. It refuses a
value that needs an escape sequence. When the next difference does not fit, the
report has the number of the remaining ones in `more_packages`.

## Impact on the design priorities

- RAM: one text of at most 2,048 bytes while the device builds and sends it. No static
  data.
- Flash memory: none with the feature off. With it, not measured in this crate. The
  installer that uses the encoder measures it.
- Security: the decoder reads data of an unknown sender. It has a size limit, and it
  checks each value. A fuzz target runs it.

## Alternatives that were rejected

- The number of the packages that the list does not name. The owner cannot remove
  them without their names.
- One text for the firmware. A receiver would have to divide it, and its form could
  change.
- A complete list of the installed packages. It is larger, and shows packages that
  the fleet does not manage.
- The message of the installer. It can contain private data, and a program cannot
  count it.
- A binary format. The other documents of a fleet are JSON, and the report is sent
  some times each day at most.
- A signature with a key of the device. A device has no key of its own now. It would
  need a creation, a storage and a change of this key.
- An exact list of permitted words in the decoder. A new firmware would then stop its
  own reports until the receiver has a new version.
- An owned structure and the encoder of `miniserde` on the device. It needs a second
  copy of each name in memory.

## Consequences

- A person who has the credential of a device can send a false report for it.
- The receiver knows the versions of the packages of a device, and thus their known
  defects. It must protect the reports.
- A receiver shows a later word without an explanation until it has a new version.
