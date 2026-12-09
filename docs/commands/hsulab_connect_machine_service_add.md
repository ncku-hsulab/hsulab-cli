## hsulab connect machine service add

Publish a service on a machine

```
hsulab connect machine service add [machine] --name <name> --port <port> [flags]
```

### Options

```
  -h, --help[=true|false]           help for add
      --name string                 service name: lowercase letters, digits and hyphens, at most 40 characters
      --port int                    port on the machine
      --protocol string             http, tcp or udp (default "http")
      --public-route[=true|false]   let a public app route send web traffic to it (hsulab service, app create --via connect)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine service](hsulab_connect_machine_service.md)	 - List and change the services a machine publishes

