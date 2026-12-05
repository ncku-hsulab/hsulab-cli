## hsulab auth status

Show which account the CLI is signed in as

### Synopsis

Show the stored sign-in and check with the Portal that it is still accepted. When HSULAB_TOKEN holds an
API 權杖, commands use it instead of the sign-in, and status says so.

```
hsulab auth status [flags]
```

### Options

```
  -h, --help[=true|false]   help for status
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab auth](hsulab_auth.md)	 - Sign in to the Portal and manage the CLI's credentials

