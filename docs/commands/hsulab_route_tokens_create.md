## hsulab route tokens create

Create a service token (shown once)

```
hsulab route tokens create <route> --name <name> [flags]
```

### Options

```
      --directory-rate-limit int   directory API requests per hour (default: the Portal's)
      --expires string             lifetime such as 720h, or a date (RFC 3339); default never
  -h, --help[=true|false]          help for create
      --name string                what the token is for (required)
      --rate-limit int             gateway requests per minute (default: the Portal's)
      --scope strings              gateway (call the route) and/or directory (read the app directory API) (default [gateway])
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route tokens](hsulab_route_tokens.md)	 - Service tokens: let a program call a route's token rules (shown once)

