## hsulab expose list

List this computer's exposures (running temporary ones and services)

### Synopsis

List the routes this computer exposes: temporary ones whose `hsulab expose` is still
running, and services kept by a background agent. When signed in, each entry also shows the
Portal's view (last seen, or that the route is gone).

```
hsulab expose list [flags]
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

* [hsulab expose](hsulab_expose.md)	 - Publish a service on this computer through the lab gateway

