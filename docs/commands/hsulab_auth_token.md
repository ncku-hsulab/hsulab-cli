## hsulab auth token

Print a short-lived access token for scripts

### Synopsis

Print a short-lived (about five minutes) bearer token for the Portal or website API.
Prefer `hsulab api`, which refreshes tokens automatically. Treat the output as a secret.
For a long-lived token for scripts and CI, create an API 權杖 with `hsulab token create`.

```
hsulab auth token [flags]
```

### Options

```
  -h, --help[=true|false]   help for token
      --resource string     API the token is for: portal or website (default "portal")
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab auth](hsulab_auth.md)	 - Sign in to the Portal and manage the CLI's credentials

