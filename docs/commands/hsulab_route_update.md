## hsulab route update

Change a route; only the given flags are changed

```
hsulab route update <id|hostname|label> [flags]
```

### Examples

```
  hsulab route update heron-0c41f7aa --access roles --role member
  hsulab route update notebook --upstream 10.70.20.15:8888
  hsulab route update notebook --disable
```

### Options

```
      --access string            who may open it: public, sso (any signed-in account), roles (--role required) or external (external people only)
      --allow strings            source IP or CIDR allowed to connect (repeatable; default anywhere)
      --category string          directory category
      --directory-role strings   roles that see it in the directory (with --listed)
      --disable[=true|false]     disable the route
      --enable[=true|false]      enable the route
      --externals[=true|false]   also let external people sign in (by email; manage them with hsulab route externals and `hsulab route guests`)
  -h, --help[=true|false]        help for update
      --ingress string           where the URL works: wan (public internet, *.apps.hsulab.net) or internal (lab network or VPN only, *.int.hsulab.net)
      --insecure[=true|false]    accept an invalid upstream TLS certificate
      --listed[=true|false]      show it in the Portal's app directory
      --name string              display name
      --protocol string          upstream protocol: http or https
      --role strings             role allowed when --access roles (repeatable)
      --rule stringArray         path rule PREFIX[:METHODS]=MODE[@members|@externals], MODE is public, sso, sso-or-token or token (repeatable)
      --subdomain string         new hostname label
      --token-header string      header that carries access tokens for token rules (default Authorization)
      --upstream string          new upstream IP:PORT
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

