## hsulab connect service list

List the services you can use

### Synopsis

Lists every service you can use on your own machines and on machines shared with you, including shared
ports nobody named. JSON also has the Connect IP, the protocol, the port and what opens each one.

```
hsulab connect service list [machine] [flags]
```

### Examples

```
  hsulab connect service list
  hsulab connect service list gpu1
  hsulab connect service list --jq '.[] | select(.type == "web") | .open'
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

* [hsulab connect service](hsulab_connect_service.md)	 - List the services you can use

