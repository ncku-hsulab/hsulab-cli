## hsulab service stop

Delete an exposure's route and stop it on this computer

### Synopsis

Delete the route of one of this computer's exposures (by name, hostname or route ID, as
`hsulab service list` shows) and stop it: a running temporary exposure stops as on Ctrl-C;
a service's background agent is stopped and uninstalled. Asks first unless --yes is given.

```
hsulab service stop <name|id> [flags]
```

### Options

```
  -h, --help[=true|false]   help for stop
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab service](hsulab_service.md)	 - Publish a service on this computer through the lab gateway

