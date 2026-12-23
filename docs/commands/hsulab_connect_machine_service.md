## hsulab connect machine service

List and change the services a machine publishes

### Synopsis

A service is a port on the machine that HsuLab Connect may reach: people you grant access
mount it, and with --public-route an app route (hsulab service, hsulab app create --via connect)
may send public web traffic to it once the gateway may reach the port
(hsulab connect machine mesh <machine> --add-gateway-port <port> --sign; hsulab service does both).

Each change signs the machine's next policy version with this computer's device key, like the
dashboard does. It works on the machine itself and on any other computer you authorized; the
machine accepts it only from an approved device. <machine> may be left out on an enrolled
machine to mean this one.

### Examples

```
  hsulab connect machine service list gpu1
  hsulab connect machine service add gpu1 --name web --port 8000 --public-route
  hsulab connect machine service update gpu1 --name web --public-route=false
  hsulab connect machine service remove gpu1 --name web
```

### Options

```
  -h, --help[=true|false]   help for service
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd
* [hsulab connect machine service add](hsulab_connect_machine_service_add.md)	 - Publish a service on a machine
* [hsulab connect machine service list](hsulab_connect_machine_service_list.md)	 - List a machine's services
* [hsulab connect machine service remove](hsulab_connect_machine_service_remove.md)	 - Stop publishing a service
* [hsulab connect machine service update](hsulab_connect_machine_service_update.md)	 - Change a service's port, protocol or public-route setting

