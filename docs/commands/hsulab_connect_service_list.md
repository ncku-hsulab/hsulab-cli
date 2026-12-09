## hsulab connect service list

List the published services you can use

### Synopsis

Lists the services you can mount, from every machine or from one. The JSON is the same as
hsulab connect list. Machines you reach only with SSH publish nothing here; see hsulab connect machine
list and hsulab connect ssh status.

```
hsulab connect service list [machine] [flags]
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

* [hsulab connect service](hsulab_connect_service.md)	 - Published services you can use, and their mounts on this computer

