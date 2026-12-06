## hsulab token rotate

Give a token a new secret; the old one keeps working for a while

### Synopsis

Give the token a new secret, shown once. The old secret keeps working for --overlap hours (0–24,
default 24), long enough to update the CI secret; rotating again ends the older one at once. When
every script has the new secret, end the old one: hsulab token revoke-previous. Scopes and the end
date stay. Needs a recent identity check (hsulab auth verify).

```
hsulab token rotate <id|name|prefix> [flags]
```

### Examples

```
  hsulab token rotate ci-deploy
  hsulab token rotate ci-deploy --overlap 2 --yes
```

### Options

```
  -h, --help[=true|false]   help for rotate
      --overlap int         hours the old secret keeps working (0–24) (default 24)
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab token](hsulab_token.md)	 - Manage your API tokens (API 權杖) for scripts and CI

