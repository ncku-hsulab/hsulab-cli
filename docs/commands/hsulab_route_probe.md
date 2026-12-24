## hsulab route probe

Ask the gateway whether it can reach an upstream

```
hsulab route probe <host:port> [flags]
```

### Examples

```
  hsulab route probe 10.70.20.15:8888
  hsulab route probe grafana.monitoring.svc:80 --path /login
  hsulab route probe 10.70.20.15:8443 --protocol https --insecure
```

### Options

```
  -h, --help[=true|false]        help for probe
      --insecure[=true|false]    accept an invalid TLS certificate
      --path string              path to request (default "/")
      --protocol string          http or https (default "http")
      --websocket[=true|false]   also test a WebSocket upgrade
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

