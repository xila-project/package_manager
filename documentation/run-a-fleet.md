# Run a fleet

This guide is for the owner of several devices. It shows how to give each device
the exact packages that you select. The formats and the reasons are in the
decision records [0033](decisions/0033-pin-exact-packages-in-fleet-lists.md) and
[0034](decisions/0034-change-the-fleet-key-with-a-signed-record.md).

- A **fleet** is all the devices that trust your fleet key.
- A **group** is the devices of the fleet that read the same list.
- The **fleet source** is an HTTPS address that serves the lists. A static server
  is sufficient. It must answer without a redirect.

The installer on the device does not read fleet lists yet. This guide covers only
the commands of the owner.

## What the fleet key can do

The fleet key selects packages. A device installs only a package that one of its
trusted registries lists, and it checks the registry entry and the package key as
for each other installation.

A person with the fleet key and the fleet source can select each package and each
version that these registries list, can remove packages, and can change the fleet
key. Keep the seed on a computer that is not the server.

## Files of the fleet source

| Path below the address | Content |
|---|---|
| `1/<group>.list` | The list of one group, with its signature |
| `rotations/<generation>.json` and `.sig` | A change of the fleet key |

A public fleet source shows the names of the groups, the packages and their
versions.

## Create the keys

```sh
xila-package key generate ./fleet.seed ./fleet.pub
xila-package key generate ./spare.seed ./spare.pub
xila-package fleet rotate com.example.greenhouses 2 \
  ./fleet.seed ./spare.pub ./prepared/2.json
```

The last command prepares the change to the spare key. Keep `prepared/` and
`spare.seed` in another place than `fleet.seed`. You need them after a loss or a
theft of the fleet key.

Ed25519 is the recommended suite. A list of the hybrid suite has 7,856 more bytes
of signature on each device. A fleet key can change from Ed25519 to hybrid, but not
back.

Before you change to a hybrid key, make sure that the firmware of each device has
the Cargo feature `slh-dsa-sha2-128s`. Another device refuses the change, and
continues to trust the previous key, also a stolen one, until a firmware update.
Stay on Ed25519 unless all the devices have the hybrid suite.

An [external signer file](signed-data.md#external-signer) can replace each seed
file, so that the key stays in a key server.

## Sign and publish a list

1. Write the source of the list, for example `north.json`. See [the command
   reference](../crates/builder/README.md#8-sign-and-verify-the-lists-of-a-fleet).
2. Put the repository file and a copy of the signed site of each registry in
   `registries/`.
3. Show the difference from the previous list:

   ```sh
   xila-package fleet sign ./north.json ./fleet.seed ./site \
     --registries ./registries --dry-run
   ```

4. Run the same command without `--dry-run`.
5. Verify the complete site:

   ```sh
   xila-package fleet verify ./site ./fleet.pub
   ```

6. Copy `site/` to the server.

Use a small test group first. A signed list can select a package with a defect.

Keep `site/` between two signatures. The command takes the previous version from
it. A list with a lower version than the last one is refused by the devices.

A package that you delete from the source stays on the devices. To remove it, put
its name in `remove`.

## Look for withdrawn versions

A registry can [withdraw a version](registry-trust.md#withdraw-a-version) after you
signed a list with it, for example because of a security problem. A device that already
has this version keeps it, and does not report it when it reads the list. Look for these
versions on a computer, for example one time each day in a scheduled job:

1. Get a new copy of the signed site of each registry in `registries/`. The command
   uses no network, and an old copy does not show a new withdrawal.
2. Compare the lists with the registries:

   ```sh
   xila-package fleet verify ./site ./fleet.pub --registries ./registries
   ```

The command shows the package, the version, the reason and the lists that name it. It
ends with an error if it finds a withdrawn version, and also if it cannot verify a list
or a registry, for example after the index expired. The job needs only the public key of
the fleet.

Then select another version in the source of each list, and sign it. A lower version
needs `--allow-older`.

## Prepare a storage image

```sh
xila-package fleet device ./site north https://fleet.example.com ./fleet.pub ./image
```

The command verifies the site and writes `fleet.json` and `fleet.list`. It shows the
fleet, the group, the version of the list and its packages. Read them: the owner of
the fleet key can select the programs of this device, and the device asks no
question. Put the two files in `/configuration/system/packages/` of the image. The
device then refuses each list that is older than this one, also at its first
connection.

A fleet source can ask for an `Authorization` header. Put the value of this header
in the file `fleet.credential` in the same directory, with the mode `0600`. The
command does not write this file.

`--allow-services` approves the services of the listed packages. They start at
each boot without a login. A native service can take full control of the device.
`--restart` permits a restart after a change of a package with services.

## Add a device that already runs

A device needs no new image to enter a fleet. Write the files as for an image, then
move them to the device. On the device, root copies them to
`/configuration/system/packages/` in this order:

1. If the device is in another fleet, leave it first, as described below. The device
   could otherwise send the new credential to the earlier fleet source.
2. Copy `fleet.list`.
3. If the fleet source needs it, copy `fleet.credential` as described below.
4. Copy `fleet.json` last, under another name. Then rename it to `fleet.json` with `mv`.
   The device is in the fleet when this file is there.

`cp` writes a file in several steps, and `mv` changes the name in one step. A power cut
during these steps thus leaves the device outside the fleet, and never with an
incomplete `fleet.json`.

```sh
cd /configuration/system/packages
sudo cp /temporary/fleet/fleet.list fleet.list
sudo cp /temporary/fleet/fleet.json fleet.json.new
sudo mv fleet.json.new fleet.json
```

No other user of the device must be able to read the credential, also during the copy.
Before you move the files to the device, make a directory that only you can read:

```sh
mkdir /temporary/fleet
chmod 0700 /temporary/fleet
```

`cp` gives a new file the default mode, but it keeps the mode of an existing file. Make
the file first, then copy the value and remove the first copy:

```sh
sudo touch fleet.credential
sudo chmod 0600 fleet.credential
sudo cp /temporary/fleet/fleet.credential fleet.credential
sudo rm /temporary/fleet/fleet.credential
```

To leave the fleet, root removes `fleet.json` first, then `fleet.list` and
`fleet.credential`. The installed packages stay.

## Change the fleet key

1. Copy the prepared record and its signature to `site/rotations/`.
2. Sign the list of each group again, with the spare seed.
3. Run `fleet verify`. It refuses a list that the previous key signed.
4. Copy the complete `site/` to the server in one step.
5. Prepare the next record, from the spare key to a new spare key.

Keep all the published records, for devices that were off for a long time. A device
follows at most 32 changes of the key in one synchronization, and saves the new key
only with an accepted list. A device that is more than 32 changes behind thus refuses
each list. Write its files again with `fleet device`, which uses the present key. Then
leave the fleet on the device, and [add the device again](#add-a-device-that-already-runs).

| Event | Action |
|---|---|
| The key is lost, and the record is prepared | Do the steps above |
| The key is lost, without a record and without a copy | Create a new fleet. Configure each device again |
| The key is stolen, and the server is safe | Do the steps above at once |
| The key and the server are stolen | Take the server back first, then do the steps above. A device that accepted a list of the thief's new key needs a visit |

## Limits

- A list has no expiry date. A server that shows an old list stops the updates,
  and no device reports it. Compare the public file with your file from another
  network.
- A device without `fleet.list` accepts each old list of the present key.
- A list has at most 4,096 bytes and at most 32 names. The bytes are the real
  limit: a list of 28 packages can be too long. `fleet sign` refuses a list that
  is too long, before it signs.
