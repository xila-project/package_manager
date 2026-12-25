# 0040. Download the registry files for a device without a network

- Status: Proposed
- Date: 2026-12-25
- Source: Recorded (https://github.com/xila-project/applications/issues/516)
- Crates: builder
- Review trigger: the layout of the registry changes, the builder gets an HTTP client for another reason, or a supported computer has no `curl`

## Context

The installer of a device can read the signed registry files from a local directory. A person must get exactly these files, with their signatures, at their paths in the registry. The rules for the necessary files are not simple: the rotation records and the old root versions depend on the package and on the pinned key. An error must show on the computer and not on the device.

## Decision

- `xila-package registry download REPOSITORY ARCHIVE OUTPUT` writes these files for one archive.
- The repository file of the device gives the address and the root key. The archive gives the name and the version.
- `RegistryCopy` verifies the files. `fleet sign` already uses this code for a local copy of a registry. It now reads its files from a directory or from a download, and the download keeps each file that the verification reads. So the directory has the files that a device needs, and no second list of files exists.
- The command also verifies all rotation records up to the key of the version, because it does not know which key the device installed.
- The program `curl` makes the requests. Each file has the size limit of its format.
- The files go to a temporary directory. It gets the name `OUTPUT` only after all checks.

`RegistryCopy` followed `roots/` also when the repository file named the version of the present root. An installer refuses this. The code now has the same rule.

## Impact on the design priorities

- RAM, flash memory and CPU time: no change on a device. This is host code.
- Security and stability: the server and the connection are not trusted. The device verifies all files again.
- Maintainability: one verification for `fleet sign` and for the download. No new crate.

## Alternatives that were rejected

- An HTTP client crate with TLS. It adds a TLS library, its cryptography and a list of root certificates to the builder and to the `xila` command line, and it needs updates for their security problems. `curl` is part of Windows, macOS and most Linux systems, and it uses the certificates and the proxy of the computer.
- Download the complete registry, then use `registry verify-signed`. A device needs only a few of its files.
- Give the name and the version instead of the archive. The command could then not check that the archive is the published one.
- Ask the device for its installed key and its accepted root version. The command would then need a connection to the device. The additional records are small.

## Consequences

- The tests use a function in place of `curl`. The only test that starts `curl` checks that it refuses other protocols.
- A computer without `curl` gets an error message.
- Copying the directory to the device is not part of this command.
