## hsulab connect service list

List the services of all machines you can see, or of one

### Synopsis

Lists published services only: an empty list does not mean there are no machines. For machines, use
hsulab connect machine list.

```
hsulab connect service list [machine] [flags]
```

### Examples

```
  hsulab connect service list
  hsulab connect service list gpu1
```

### Options

```
  -h, --help[=true|false]   help for list
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect service](hsulab_connect_service.md)	 - List the services of the machines you can see

