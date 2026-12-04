## hsulab route guests add

Add people to the guest list (--invite also emails them the app's address)

```
hsulab route guests add <route> <email>... [flags]
```

### Options

```
      --expires string        when access ends: 30d, 12h, 2w, a date (2026-12-31) or never (default: the route's setting)
  -h, --help[=true|false]     help for add
      --invite[=true|false]   email them the app's address
      --note string           note for the route's managers
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route guests](hsulab_route_guests.md)	 - List, add or remove the external people admitted to a route

