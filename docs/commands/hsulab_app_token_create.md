## hsulab app token create

Create an access token for one or more routes (shown once)

```
hsulab app token create --name <name> --route <route>... [flags]
```

### Options

```
      --directory-rate-limit int   --admin: directory API requests per hour
      --expires string             lifetime such as 720h, or a date; default never
  -h, --help[=true|false]          help for create
      --name string                what the token is for (required)
      --rate-limit int             --admin: gateway requests per minute
      --route strings              route it may open: hostname, label or ID (repeatable, required)
      --scope strings              --admin: gateway and/or directory (default [gateway])
```

### Options inherited from parent commands

```
      --admin[=true|false]   all access tokens, with scopes and rate limits (administrators)
      --jq string            filter JSON output with a jq expression
  -o, --output string        output format: table, json or yaml
```

### SEE ALSO

* [hsulab app token](hsulab_app_token.md)	 - Access tokens: let a program open your routes' token-protected paths (shown once)

