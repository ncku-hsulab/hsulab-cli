## hsulab route publish

Publish pending route changes to the gateway

### Synopsis

Publish every pending route change as a new signed gateway configuration. Members can
publish only when all pending changes are their own.

```
hsulab route publish [flags]
```

### Options

```
  -h, --help[=true|false]   help for publish
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

