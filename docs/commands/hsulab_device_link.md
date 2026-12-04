## hsulab device link

Add this computer to your signed devices from the Portal

### Synopsis

Create a pending link for this computer's key, show its words and code, open the signing page in the
Portal, and wait until the link is signed. The page asks your passkey to sign once.

```
hsulab device link [flags]
```

### Examples

```
  hsulab device link
  hsulab device link --no-browser
```

### Options

```
      --device-name string        name shown in your signed devices (default: this host name)
  -h, --help[=true|false]         help for link
      --no-browser[=true|false]   print the signing link instead of opening a browser
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab device](hsulab_device.md)	 - Let a computer sign for your machines

