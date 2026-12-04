## hsulab app create

Create a bookmark, a single sign-on app or a self-hosted service

### Synopsis

Create an application of one of the Portal's three kinds:

  bookmark   書籤: a link in the directory; it does not protect its destination.
               --url
  sso        單一登入應用: a service that signs people in with HsuLab over OIDC or SAML.
               --protocol oidc|saml --url, and optionally its settings now:
               OIDC --redirect-uri …, SAML --metadata @sp.xml (needs a recent sign-in);
               or later with `hsulab app sso set-oidc|set-saml`.
               Create a client secret with `hsulab app sso secret` (shown once).
  hosted     自架服務: a service you run, given an address by the gateway (a route).
               --via direct  --upstream IP:PORT [--protocol http|https --insecure]
               --via connect --machine NAME --service NAME   (HsuLab Connect)
               plus who may open it (--access, --role, --rule, --allow, --externals) and
               where (--ingress, --subdomain; the subdomain defaults to --slug).
               The app's slug becomes route-<subdomain>; the route also answers to --slug.

--role is who may use it (sso: who may sign in; bookmark: who sees it; hosted: with
--access roles). --directory-role, --listed and --category place it in 我的應用. You become
its owner; hand it on with `hsulab app owner set`.

```
hsulab app create --kind bookmark|sso|hosted [flags]
```

### Examples

```
  hsulab app create --kind bookmark --slug wiki --name Wiki --url https://wiki.example.org --role member
  hsulab app create --kind sso --protocol oidc --slug grafana --name Grafana \
    --url https://grafana.apps.hsulab.net --role member \
    --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
  hsulab app create --kind hosted --via direct --slug notebook --name Notebook --upstream 10.70.20.15:8888
  hsulab app create --kind hosted --via connect --slug lab-gpu --name "GPU Jupyter" \
    --machine gpu-01 --service jupyter --access roles --role member
```

### Options

```
      --access string                 who may open it: public, sso (any signed-in account), roles (--role required) or external (external people only) (default "sso")
      --allow strings                 source IP or CIDR allowed to connect (repeatable; default anywhere)
      --auth-method string            sso oidc: client_secret_basic, client_secret_post or none (default "client_secret_basic")
      --category string               directory category (bookmark, sso: required)
      --connect-mode string           hosted --via connect: auto, direct or tunnel (default "auto")
      --description string            short description
      --directory-role strings        roles that see it in the directory (with --listed)
      --encrypted[=true|false]        sso saml: encrypt assertions
      --externals[=true|false]        also let external people sign in (by email; manage them with hsulab route externals and `hsulab route guests`)
  -h, --help[=true|false]             help for create
      --ingress string                where the URL works: wan (public internet, *.apps.hsulab.net) or internal (lab network or VPN only, *.int.hsulab.net) (default "wan")
      --insecure[=true|false]         hosted --via direct: accept an invalid upstream TLS certificate
      --kind string                   bookmark, sso or hosted (required)
      --listed[=true|false]           show it in the Portal's app directory
      --machine hsulab machine list   hosted --via connect: machine name or ID (see hsulab machine list)
      --metadata string               sso saml: SP metadata XML, @file or - for stdin
      --name string                   display name (required)
      --name-id string                sso saml: NameID subject, username or email (default "subject")
      --no-pkce[=true|false]          sso oidc: do not require PKCE
      --post-logout-uri strings       sso oidc: exact post-logout URL (repeatable)
      --protocol string               sso: oidc or saml; hosted --via direct: http (default) or https
      --redirect-uri strings          sso oidc: exact callback URL (repeatable)
      --role strings                  who may use it (repeatable): sso: who may sign in; bookmark: who sees it; hosted: with --access roles
      --rule stringArray              path rule PREFIX[:METHODS]=MODE[@members|@externals], MODE is public, sso, sso-or-token or token (repeatable)
      --scope strings                 sso oidc: allowed scopes (default [openid,profile,email,roles])
      --service string                hosted --via connect: the service name the machine declares
      --signing-alg string            sso oidc: ES256 or RS256 (default "ES256")
      --slug string                   URL-safe identifier (bookmark, sso: required)
      --subdomain string              hosted: hostname label (default: --slug)
      --token-header string           header that carries access tokens for token rules (default Authorization)
      --upstream string               hosted --via direct: the service's IP:PORT
      --url string                    where it lives (bookmark, sso: required)
      --via string                    hosted: how the gateway reaches the service: direct (an address it can connect to) or connect (a machine's service through HsuLab Connect)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services

