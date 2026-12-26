## hsulab app sso set-oidc

Configure OpenID Connect for an application

### Synopsis

Replace the application's OIDC settings. Callback URLs must match exactly (https, or http
only on localhost). Public clients (--auth-method none) cannot receive refresh tokens.
A disabled application rejects every sign-in; --enable enables it after saving.

```
hsulab app sso set-oidc <app> [flags]
```

### Examples

```
  hsulab app sso set-oidc grafana --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth --enable
  hsulab app sso set-oidc my-spa --auth-method none --redirect-uri http://localhost:5173/callback
```

### Options

```
      --auth-method string               client_secret_basic, client_secret_post or none (default "client_secret_basic")
      --enable[=true|false]              enable the application after saving (no effect when it is already enabled)
      --fresh-strong-auth[=true|false]   require fresh strong authentication at each sign-in (omit to keep the current setting, =false to disable)
  -h, --help[=true|false]                help for set-oidc
      --no-pkce[=true|false]             do not require PKCE (confidential HTTPS clients only)
      --post-logout-uri strings          exact post-logout URL (repeatable)
      --redirect-uri strings             exact callback URL (repeatable, required)
      --scope strings                    allowed scopes (default [openid,profile,email,roles])
      --signing-alg string               ID token signing algorithm: ES256 or RS256 (default "ES256")
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app sso](hsulab_app_sso.md)	 - Show and configure an application's OIDC or SAML settings

