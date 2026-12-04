## hsulab app token update

Change a token's rate limit (--admin; 0 removes it)

```
hsulab app token update <token> --rate-limit <n> [flags]
```

### Options

```
  -h, --help[=true|false]   help for update
      --rate-limit int      gateway requests per minute; 0 removes the limit
```

### Options inherited from parent commands

```
      --admin[=true|false]   all access tokens, with scopes and rate limits (administrators)
      --jq string            filter JSON output with a jq expression
  -o, --output string        output format: table, json or yaml
```

### SEE ALSO

* [hsulab app token](hsulab_app_token.md)	 - Access tokens: let a program open your routes' token-protected paths (shown once)

