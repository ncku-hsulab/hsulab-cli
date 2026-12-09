## hsulab connect machine

Machines: list, show, add, access requests and the services they publish

### Synopsis

The machine commands of HsuLab Connect, the same as `hsulab machine`:

  hsulab connect machine list                    machines you own or that are shared with you, SSH-only ones too
  hsulab connect machine show gpu1
  hsulab connect machine add                     enroll this computer (PERSONAL unless --kind LAB)
  hsulab connect machine requests                review access requests
  hsulab connect machine service list gpu1       what gpu1 publishes (change it with add, update, remove)

`connect machine service` changes what the remote machine publishes and signs its policy. Mounting a published
service on this computer is `hsulab connect service mount`.

### Options

```
  -h, --help[=true|false]   help for machine
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)
* [hsulab connect machine add](hsulab_connect_machine_add.md)	 - Enroll this computer or a remote machine with HsuLab Connect
* [hsulab connect machine list](hsulab_connect_machine_list.md)	 - List machines you own or that are shared with you
* [hsulab connect machine requests](hsulab_connect_machine_requests.md)	 - Review, approve or deny access requests to your machines
* [hsulab connect machine service](hsulab_connect_machine_service.md)	 - List and change the services a machine publishes
* [hsulab connect machine show](hsulab_connect_machine_show.md)	 - Show a machine's hardware, services and grants

