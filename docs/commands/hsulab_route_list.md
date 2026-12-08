## hsulab route list

List routes and the publication state

### Synopsis

List the routes you can see. ZONE (歸屬) is whose name space a route lives in: member
(someone's own service, with their personal prefix: <name>.<prefix>.apps.hsulab.net), lab
(<name>.apps.hsulab.net) or infra (<name>.infra.hsulab.net); --zone shows only one.

```
hsulab route list [flags]
```

### Examples

```
  hsulab route list
  hsulab route list --zone lab
  hsulab route list --zone member -o json --jq '.routes[].hostname'
```

### Options

```
  -h, --help[=true|false]   help for list
      --zone string         only routes in this zone (歸屬): member, lab or infra
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

