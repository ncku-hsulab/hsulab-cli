## hsulab connect machine show

Show a machine's hardware, services and grants

```
hsulab connect machine show <machine> [flags]
```

### Examples

```
  hsulab connect machine show gpu1
  hsulab connect machine show gpu1 --jq .grants
```

### Options

```
  -h, --help[=true|false]   help for show
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

