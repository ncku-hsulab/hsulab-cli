## hsulab token create

Create an API token; the secret is shown once

### Synopsis

Create an API token for a script or CI. Give it a name you will recognize, only the scopes it needs
(hsulab token scopes lists them) and an end date: --expires takes days (90 or 90d), weeks (12w)
or 1y, at most a year; the Portal's default is used when it is left out.

The secret is printed once, on standard output. Store it in your CI's secret store right away;
it can't be shown again (rotate the token to get a new one). Needs a recent identity check:
run hsulab auth verify first if the Portal asks for one.

```
hsulab token create --name <name> --scope <scope>… [--expires 90d] [flags]
```

### Examples

```
  hsulab token create --name ci-deploy --scope apps:read --scope apps:write --expires 90d
  hsulab token create --name status-bot --scope status:read --expires 1y -o json
```

### Options

```
      --expires string      when it ends: days (90, 90d), weeks (12w) or 1y; at most a year (default: the Portal's)
  -h, --help[=true|false]   help for create
      --name string         a name you will recognize, e.g. the script or CI job (required)
      --scope strings       what the token may do, repeatable (hsulab token scopes lists them)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab token](hsulab_token.md)	 - Manage your API tokens (API 權杖) for scripts and CI

