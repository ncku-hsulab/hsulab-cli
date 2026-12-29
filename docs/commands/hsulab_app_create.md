## hsulab app create

Create a bookmark, a single sign-on app or a self-hosted service

### Synopsis

Create an application of one of the Portal's three kinds:

  bookmark   書籤: a link in the app directory; it does not protect its destination.
               --url
  sso        單一登入應用: a service that signs people in with HsuLab over OIDC or SAML.
               --protocol oidc|saml --url, and optionally its settings now:
               OIDC --redirect-uri …, SAML --metadata @sp.xml (needs a recent sign-in);
               or later with `hsulab app sso set-oidc|set-saml`.
               Create a client secret with `hsulab app sso secret` (shown once).
  hosted     自架服務: 用 名稱.apps.hsulab.net 開放你架的服務 (served by a route).
               直接連線:       --via direct  --upstream IP:PORT [--protocol http|https --insecure]
               HsuLab Connect: --via connect --machine NAME --service NAME
                               [--connect-mode auto (自動) | direct (直連) | relay (經中繼)]
               存取保護 --access public (免登入) | sso | roles (單一登入) | external (外部人員),
               plus --role, --rule, --allow, --externals; where: --ingress, --subdomain
               (the subdomain defaults to --slug).
               The app's slug becomes route-<subdomain>; the route also answers to --slug.

--role is who may use it (sso: who may sign in; bookmark: who sees it; hosted: with
--access roles). 顯示在應用目錄 (--listed), 類別 (--category) and --directory-role place it in
the app directory; 位置 is set with hsulab app order.

Whatever you create is yours, administrators included: a hosted app is your own service by
default (--zone member, under your personal prefix) and a bookmark or SSO app is owned by you.
Administrators choose --zone lab or infra for the lab's apps and can hand any app to a person or
the admin role (管理員) afterwards with `hsulab app owner set`.

A new application may start disabled (an SSO app always does: every sign-in fails until it is
enabled). The result shows its status and, while disabled, the next step: for an SSO app
without settings `hsulab app sso set-oidc|set-saml … --enable`, otherwise
`hsulab app enable`. JSON output carries `enabled` and `next`.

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
      --access string                    存取保護, who may open it: public (免登入), sso (單一登入: any HsuLab account), roles (單一登入, --role required) or external (外部人員 only) (default "sso")
      --allow strings                    source IP or CIDR allowed to connect (repeatable; default anywhere)
      --auth-method string               sso oidc: client_secret_basic, client_secret_post or none (default "client_secret_basic")
      --category string                  類別: the app directory category (bookmark, sso: required)
      --connect-mode string              hosted --via connect: auto (自動), direct (直連) or relay (經中繼) (default "auto")
      --description string               short description
      --directory-role strings           roles that see it in the app directory (with --listed)
      --encrypted[=true|false]           sso saml: encrypt assertions
      --externals[=true|false]           also let 外部人員 (external people) sign in (by email; manage them with hsulab route externals and hsulab route guests)
      --fresh-strong-auth[=true|false]   sso oidc: require fresh strong authentication at each sign-in (requires --redirect-uri)
  -h, --help[=true|false]                help for create
      --ingress string                   where the URL works: wan (public internet, *.apps.hsulab.net) or internal (lab network or VPN only, *.int.hsulab.net) (default "wan")
      --insecure[=true|false]            hosted --via direct: accept an invalid upstream TLS certificate
      --kind string                      bookmark, sso or hosted (required)
      --listed[=true|false]              顯示在應用目錄: show it in the app directory
      --machine string                   hosted --via connect: machine name or ID (see hsulab connect machine list)
      --member-id strings                require sign-in and replace the member list with these user UUIDs, including the owner (repeatable)
      --metadata string                  sso saml: SP metadata XML, @file or - for stdin
      --name string                      display name (required)
      --name-id string                   sso saml: NameID subject, username or email (default "subject")
      --no-pkce[=true|false]             sso oidc: do not require PKCE
      --post-logout-uri strings          sso oidc: exact post-logout URL (repeatable)
      --protocol string                  sso: oidc or saml; hosted --via direct: http (default) or https
      --redirect-uri strings             sso oidc: exact callback URL (repeatable)
      --role strings                     who may use it (repeatable): sso: who may sign in; bookmark: who sees it; hosted: with --access roles
      --rule stringArray                 path rule PREFIX[:METHODS]=MODE[@members|@externals], MODE is public, sso, sso-or-token or token (repeatable)
      --scope strings                    sso oidc: allowed scopes (default [openid,profile,email,roles])
      --service string                   hosted --via connect: the service name the machine declares
      --signing-alg string               sso oidc: ES256 or RS256 (default "ES256")
      --slug string                      URL-safe identifier (bookmark, sso: required)
      --subdomain string                 hosted: hostname label (default: --slug)
      --token-header string              header that carries access tokens for token rules (default Authorization)
      --upstream string                  hosted --via direct: the service's HOST:PORT, an IP address or an in-cluster Service <svc>.<ns>.svc
      --url string                       where it lives (bookmark, sso: required)
      --via string                       hosted: direct (直接連線: an address the gateway connects to) or connect (HsuLab Connect: a machine's service) (default "connect")
      --zone string                      hosted: member (<name>.<prefix>.apps.hsulab.net under your personal prefix, owned by you; the default for everyone, administrators included), lab (<name>.apps.hsulab.net) or infra (<name>.infra.hsulab.net, always wan); lab and infra are for administrators (default "member")
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services

