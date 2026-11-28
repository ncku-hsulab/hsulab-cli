## hsulab expose

Publish a local service through the lab gateway

### Synopsis

Create a Portal app route to a service on this machine and publish it.

Before creating anything the CLI checks the network position: it picks this machine's
address inside a network the Portal approved for upstreams, checks that the port accepts
connections on that address (not only on 127.0.0.1), and asks the gateway to connect to it.
WebSocket upgrades are proxied for http and https routes; --protocol ws also verifies the
upgrade handshake through the gateway.

The subdomain defaults to a generated "<word>-<8 hex>" label. Access defaults to any
signed-in Portal account (--access sso); use --access public or --access roles --role X.
Routes are internal (LAN/VPN) unless --ingress wan is given.

```
hsulab expose <port> [flags]
```

### Examples

```
  hsulab expose 8080
  hsulab expose 3000 --subdomain notebook --access roles --role member
  hsulab expose 8443 --protocol https --insecure --name "Lab GPU dashboard"
  hsulab expose 9000 --protocol ws --rule /api=token --ingress wan
```

### Options

```
      --access string             who may open it: public, sso (any signed-in account) or roles (--role required) (default "sso")
      --allow strings             source IP or CIDR allowed to connect (repeatable; default anywhere)
      --category string           directory category
      --directory-role strings    roles that see it in the directory (with --listed)
      --disabled[=true|false]     create the route disabled
  -h, --help[=true|false]         help for expose
      --host string               upstream IP address (default: this machine's address in an approved network)
      --ingress string            entrypoint: internal (LAN/VPN) or wan (public internet) (default "internal")
      --insecure[=true|false]     accept an invalid TLS certificate from an https upstream
      --listed[=true|false]       show it in the Portal's app directory
      --name string               display name (default: the hostname label)
      --no-publish[=true|false]   save the route without publishing the gateway configuration
      --probe-path string         path requested when probing the service (default "/")
      --protocol string           upstream protocol: http, https, ws or wss (ws/wss also verify WebSocket upgrades) (default "http")
      --role strings              role allowed when --access roles (repeatable)
      --rule stringArray          path rule PREFIX[:METHODS]=MODE, MODE is public, sso, sso-or-token or token (repeatable)
      --skip-probe[=true|false]   skip the local and gateway reachability checks
      --subdomain string          hostname label (default: generated, e.g. heron-0c41f7aa)
      --token-header string       header that carries access tokens for token rules (default Authorization)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line

