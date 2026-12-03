## hsulab device

Add a computer to your signed devices

### Synopsis

Add this computer, or another one, to your signed devices.

An account with a passkey starts its device chain with the passkey. "device link" asks for a code,
shows the words of this computer's key, and opens the signing page in the Portal, where a passkey
signs the link. "device approve" does the same from a computer that is already signed in, after you
compare the words on both screens.

### Options

```
  -h, --help[=true|false]   help for device
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line
* [hsulab device approve](hsulab_device_approve.md)	 - Approve a pending device from this computer
* [hsulab device link](hsulab_device_link.md)	 - Add this computer to your signed devices from the Portal
* [hsulab device reset](hsulab_device_reset.md)	 - Start a new device chain with this computer

