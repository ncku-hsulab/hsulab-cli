## hsulab connect machine list

List machines you own or that are shared with you

```
hsulab connect machine list [flags]
```

### Examples

```
  hsulab connect machine list
  hsulab connect machine list --jq '.[] | select(.online) | .name'
```

### Options

```
      --all[=true|false]    administrators: every machine, read-only
  -h, --help[=true|false]   help for list
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

