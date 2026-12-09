## hsulab service list

List this computer's exposures (running temporary ones and services)

### Synopsis

List the routes this computer exposes: temporary ones whose `hsulab service` is still
running, and services kept by a background agent. When signed in, each entry also shows the
Portal's view (last seen, or that the route is gone).

```
hsulab service list [flags]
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

* [hsulab service](hsulab_service.md)	 - Publish a service on this computer through the lab gateway

