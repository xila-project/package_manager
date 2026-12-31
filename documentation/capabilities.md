# Capabilities

A WebAssembly program is untrusted code. It starts with its standard streams only.
The `capabilities` array of `xila-package.json` asks for more directories and
devices:

```json
"capabilities": ["storage", "devices.audio?"]
```

A final `?` marks a capability as optional. The program also starts on a device that
does not have it, and opening its files fails. Without the `?`, the launch fails.

| Name | The program sees | Access | Approval |
|---|---|---|---|
| `storage` | its private directory in the home of the user, with `configuration`, `data` and `cache` | read and write | no |
| `resources` | the directory of its installed package | read | no |
| `documents` | the `documents` directory in the home of the user. `XILA_DOCUMENTS` has its path | read and write | yes |
| `network.connect` | the network clients, `/devices/network/*_client` | read and write | yes |
| `network.listen`, `network.resolve` | nothing. They are rights of a [service](application-bundles.md) | - | yes |
| `devices.<class>` | each device in `/devices/<class>` | read and write | yes |

A program sees each directory at its path in the system. It reads the paths of its
private directory from `XILA_APPLICATION_CONFIGURATION`, `XILA_APPLICATION_DATA`
and `XILA_APPLICATION_CACHE`. A shortcut gives the path of a resource as an
argument: the Shell replaces `@bundle/` with the directory of the package.

The device classes are `adc`, `audio`, `can`, `dac`, `gpio`, `human_interface`,
`i2c`, `i2s`, `nn` (neural networks), `one_wire`, `pwm`, `sensors`, `spi` and
`uart`.

## Rules

- A package has at most 32 entries, and each name occurs one time.
- A name has at most 64 bytes: `a`-`z`, `0`-`9`, `_`, and periods between parts.
- The builder refuses a name that it does not know.
- A device refuses to install a package with an unknown required name. It installs a
  package with an unknown optional name, shows the name, and leaves it out of the
  installed manifest. A later firmware that knows the name gives it only after a new
  approval.
- A native package can ask only for the `network.` names, which its services need.
  Native code is trusted, and nothing limits it.
- A Python package can ask for no capability. Its program has the rights of native code.
- A manifest never contains a path. The firmware decides which directory a name
  opens.

## Approval

The administrator approves the names with `yes` in the last column at the
installation. The manifest that the installer writes is the record of the approval. It
is the signed manifest without the unknown optional names. An upgrade with the same
package key keeps the approval, unless the new version asks for more or changes from
WebAssembly to native code.

A signature does not approve a capability. A capability does not add a permission:
the user who starts the program must have access to the file or the device.

A capability gives a complete class. `devices.audio` includes each speaker and each
microphone of the device.
