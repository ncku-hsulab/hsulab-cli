## hsulab token revoke-previous

End a rotated token's old secret now

### Synopsis

After hsulab token rotate, the old secret keeps working until the time rotate printed. Once every
script uses the new secret, end the old one now. The new secret is not affected.

```
hsulab token revoke-previous <id|name|prefix> [flags]
```

### Examples

```
  hsulab token revoke-previous ci-deploy
```

### Options

```
  -h, --help[=true|false]   help for revoke-previous
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab token](hsulab_token.md)	 - Manage your API tokens (API 權杖) for scripts and CI

