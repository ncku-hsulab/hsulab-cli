## hsulab app token

Access tokens: let a program open your routes' token-protected paths (shown once)

### Synopsis

Personal access tokens act for you on routes whose path rules accept tokens (token or
sso-or-token). The token is shown once. Creating one needs a recent sign-in
(`hsulab auth login --step-up`).

--admin manages every access token instead (administrators): scopes, rate limits and rotation.
Tokens that belong to one route (service tokens) are `hsulab route tokens`.

### Examples

```
  hsulab app token create --name backup-script --route notebook --expires 720h
  hsulab app token list
  hsulab app token revoke backup-script
  hsulab app token create --admin --name monitor --route grafana --scope gateway,directory --rate-limit 600
```

### Options

```
      --admin[=true|false]   all access tokens, with scopes and rate limits (administrators)
  -h, --help[=true|false]    help for token
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services
* [hsulab app token create](hsulab_app_token_create.md)	 - Create an access token for one or more routes (shown once)
* [hsulab app token list](hsulab_app_token_list.md)	 - List access tokens (never the secrets)
* [hsulab app token revoke](hsulab_app_token_revoke.md)	 - Revoke a token immediately
* [hsulab app token rotate](hsulab_app_token_rotate.md)	 - Replace a token's secret (--admin; shown once)
* [hsulab app token update](hsulab_app_token_update.md)	 - Change a token's rate limit (--admin; 0 removes it)

