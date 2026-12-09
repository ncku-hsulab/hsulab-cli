## hsulab connect machine service update

Change a service's port, protocol or public-route setting

### Synopsis

Changes only the flags you give. Turning --public-route off stops the app routes that use the
service; it asks first when there are any, unless --yes is given.

```
hsulab connect machine service update [machine] --name <name> [--port] [--protocol] [--public-route] [flags]
```

### Options

```
  -h, --help[=true|false]           help for update
      --name string                 service name: lowercase letters, digits and hyphens, at most 40 characters
      --port int                    port on the machine
      --protocol string             http, tcp or udp (default "http")
      --public-route[=true|false]   let a public app route send web traffic to it (hsulab service, app create --via connect)
  -y, --yes[=true|false]            do not ask before stopping app routes that use the service
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine service](hsulab_connect_machine_service.md)	 - List and change the services a machine publishes

