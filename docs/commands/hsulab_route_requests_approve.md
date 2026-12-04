## hsulab route requests approve

Add the person to the guest list and email them the app's address

```
hsulab route requests approve <route> <email|id> [flags]
```

### Options

```
      --expires string      when access ends: 30d, 12h, 2w, a date (2026-12-31) or never (default: the route's setting)
  -h, --help[=true|false]   help for approve
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route requests](hsulab_route_requests.md)	 - Approve or decline external people asking for access to a route

