## hsulab device reset

Start a new device chain with this computer

### Synopsis

Start a new device chain with this computer, after you lost the devices in the old one. Every device in the
old chain stops signing, grants that depend on them end, and each of your machines needs
"sudo hsulab machine reset-lock" once. A reset needs a sign-in from the last 5 minutes; when yours is older,
the browser sign-in opens first.

With a passkey you can reset in the Portal instead (Security › Signing devices); the passkey then starts the chain.

```
hsulab device reset [flags]
```

### Examples

```
  hsulab device reset
```

### Options

```
  -h, --help[=true|false]   help for reset
      --yes[=true|false]    reset without asking
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab device](hsulab_device.md)	 - Add a computer to your signed devices

