## hsulab device reset

Reset signing so only this computer signs

### Synopsis

Reset signing so only this computer signs, after you lost every passkey and computer that signed. Everything
that signed before stops, grants that depend on them end, and each of your machines needs
"hsulab connect machine reset-lock" once (without sudo: it asks for it). A reset needs a sign-in from the last 5 minutes; when yours is older,
the browser sign-in opens first.

With a passkey you can reset in the Portal instead (帳號安全 › Passkey › 重設簽署); the passkey then signs.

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

* [hsulab device](hsulab_device.md)	 - Authorize computers to manage your Connect machines

