## hsulab app create

Create an application

### Synopsis

Create an application. For OIDC and SAML applications, configure the protocol afterwards
with `hsulab app sso set-oidc` or `set-saml`.

```
hsulab app create [flags]
```

### Examples

```
  hsulab app create --type oidc --slug grafana --name Grafana --url https://grafana.apps.hsulab.net --role member
  hsulab app create --type bookmark --slug wiki --name Wiki --url https://wiki.example.org --role member
```

### Options

```
      --category string          directory category (required)
      --description string       short description
      --directory-role strings   role that sees it in the directory (repeatable; default: the access roles)
  -h, --help[=true|false]        help for create
      --name string              display name (required)
      --role strings             role allowed to sign in (repeatable)
      --slug string              URL-safe identifier (required)
      --type string              bookmark, oidc, saml or forward-auth (required)
      --url string               where the application lives (required)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications and their single sign-on settings

