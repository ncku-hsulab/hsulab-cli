## hsulab expose

Publish a service on this computer through the lab gateway

### Synopsis

Give a service running on this computer an HTTPS address through the lab gateway.

  hsulab expose 8080             temporary: until Ctrl-C (like a tunnel)
  hsulab expose 8080 --service   permanent: a background agent keeps it
  hsulab expose --test           try it with a built-in "who am I" page
  hsulab expose list             what this computer exposes
  hsulab expose stop <name>      delete one (and stop its agent)

Temporary (default). The command stays in the foreground, prints the URL and reports when
the service comes up or stops answering; if nothing listens yet it waits instead of failing.
Ctrl-C deletes the route. If the computer sleeps or the process dies, the Portal deletes the
route about two minutes after the last heartbeat. If someone deletes the route on the web,
the command says so and exits with status 7; it never creates the route again.

Permanent (--service). The route stays, and a background agent for your user (launchd on
macOS, a systemd user unit on Linux, a Task Scheduler task on Windows; no administrator
rights) reports "last seen" to the Portal. The route survives the computer being off; the
agent removes itself when the route is deleted on the web. Stop it with `hsulab expose stop`.

Where the URL works (--ingress):
  wan (default)       https://<name>.apps.hsulab.net, on the public internet
  internal            https://<name>.int.hsulab.net, only on the lab network or VPN
(When the Portal has no public entrypoint, the default falls back to internal and says so.)

Who may open it (--access):
  sso (default)       anyone signed in to HsuLab
  roles --role X      only people with role X (repeat --role for more)
  public              anyone, without signing in

The hostname comes from --subdomain: --subdomain notebook gives notebook.apps.hsulab.net.
Without it the hostname is random, a "<word>-<8 hex>" label such as heron-0c41f7aa. --name sets
only the display name shown in the Portal and the app directory, never the URL.

How the gateway reaches the service (--via):
  auto (default)      HsuLab Connect when this computer is an enrolled machine (hsulab machine
                      add) and --host is not given, otherwise a direct connection
  connect             through this computer's hsulabd and the Connect relay: works behind NAT
                      and for services bound to 127.0.0.1. The CLI signs the port as a public
                      service in the machine's policy (an expose-<port> service, removed again
                      when the exposure stops) with this computer's device key.
  direct              the gateway connects to this computer's address (below)

Direct: before creating anything, the CLI picks this computer's address inside a network the Portal
approved for upstreams, checks that the port accepts connections on that address (a service
bound only to 127.0.0.1 cannot be reached: bind it to 0.0.0.0), and asks the gateway to
connect. WebSocket upgrades are proxied; --protocol ws also checks the upgrade handshake.

--test starts a small web server on a free port and exposes it temporarily. Its page shows
who the gateway says you are, the identity headers your service would receive, and whether
the signed X-HsuLab-Identity header verifies; /api/whoami returns the same as JSON.

```
hsulab expose <port> [flags]
```

### Examples

```
  # Jupyter on port 8888, until Ctrl-C, for anyone signed in to HsuLab
  hsulab expose 8888

  # The same, but only reachable on the lab network or VPN
  hsulab expose 8888 --ingress internal

  # A fixed name, only for lab members, kept running in the background
  hsulab expose 3000 --subdomain notebook --access roles --role member --service

  # See what your service would receive from the gateway
  hsulab expose --test

  # HTTPS upstream with a self-signed certificate
  hsulab expose 8443 --protocol https --insecure

  hsulab expose list
  hsulab expose stop notebook
```

### Options

```
      --access string             存取保護, who may open it: public (免登入), sso (單一登入: any HsuLab account), roles (單一登入, --role required) or external (外部人員 only) (default "sso")
      --allow strings             source IP or CIDR allowed to connect (repeatable; default anywhere)
      --category string           類別: the app directory category
      --directory-role strings    roles that see it in the app directory (with --listed)
      --disabled[=true|false]     create the route disabled
      --externals[=true|false]    also let 外部人員 (external people) sign in (by email; manage them with hsulab route externals and `hsulab route guests`)
  -h, --help[=true|false]         help for expose
      --host string               upstream IP address (default: this machine's address in an approved network)
      --ingress string            where the URL works: wan (public internet, *.apps.hsulab.net) or internal (lab network or VPN only, *.int.hsulab.net) (default "wan")
      --insecure[=true|false]     accept an invalid TLS certificate from an https upstream
      --listed[=true|false]       顯示在應用目錄: show it in the app directory
      --name string               display name in the Portal and app directory only; the URL comes from --subdomain (default: the hostname label)
      --probe-path string         path requested when probing the service (default "/")
      --protocol string           upstream protocol: http, https, ws or wss (ws/wss also verify WebSocket upgrades) (default "http")
      --role strings              role allowed when --access roles (repeatable)
      --rule stringArray          path rule PREFIX[:METHODS]=MODE[@members|@externals], MODE is public, sso, sso-or-token or token (repeatable)
      --service[=true|false]      permanent: keep the route and run a background agent on this computer instead of staying in the foreground
      --skip-probe[=true|false]   skip the local and gateway reachability checks
      --subdomain string          name in the URL, e.g. notebook → notebook.apps.hsulab.net (default: generated, e.g. heron-0c41f7aa)
      --test[=true|false]         expose a built-in "who am I" test page (no port needed; temporary)
      --token-header string       header that carries access tokens for token rules (default Authorization)
      --via string                how the gateway reaches the service: auto, connect (HsuLab Connect) or direct (default "auto")
  -y, --yes[=true|false]          accepted for scripts; expose never asks
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line
* [hsulab expose list](hsulab_expose_list.md)	 - List this computer's exposures (running temporary ones and services)
* [hsulab expose stop](hsulab_expose_stop.md)	 - Delete an exposure's route and stop it on this computer

