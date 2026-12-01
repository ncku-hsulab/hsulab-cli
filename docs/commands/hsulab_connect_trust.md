## hsulab connect trust

Trust a machine's new encryption key after you reinstalled it

### Synopsis

hsulabd stops connecting to a machine whose encryption key changed, because that can also mean
someone is impersonating it. Run this only when you reinstalled or reset that machine yourself.

```
hsulab connect trust <machine> [flags]
```

### Options

```
  -h, --help[=true|false]   help for trust
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)

