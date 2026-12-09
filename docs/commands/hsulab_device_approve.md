## hsulab device approve

Approve a pending device from this computer

### Synopsis

Approve a device that asked for a code: a computer that ran "hsulab device link", or a passkey you are
adding in the Portal (Security › Signing devices). This computer must already be in your signed devices. The words
and the name are shown first, and you confirm before anything is signed.

```
hsulab device approve <code> [flags]
```

### Examples

```
  hsulab device approve ABCDE-FGHJK
```

### Options

```
  -h, --help[=true|false]   help for approve
      --yes[=true|false]    approve without asking (the words are still printed)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab device](hsulab_device.md)	 - Authorize computers to manage your Connect machines

