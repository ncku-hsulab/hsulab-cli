## hsulab connect service

Published services you can use, and their mounts on this computer

### Synopsis

Lists the services machines publish to you and mounts them on this computer. Mounting changes only
your mounts (on this computer and your mount preference in HsuLab Connect), never what the machine
publishes; that is hsulab connect machine service.

### Examples

```
  hsulab connect service list
  hsulab connect service list gpu1
  hsulab connect service mount jupyter.gpu1 --port 18888
  hsulab connect service unmount jupyter.gpu1
  hsulab connect service forward jupyter.gpu1 --as-admin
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

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)
* [hsulab connect service forward](hsulab_connect_service_forward.md)	 - Reach a published service as a Portal administrator, until Ctrl-C
* [hsulab connect service list](hsulab_connect_service_list.md)	 - List the published services you can use
* [hsulab connect service mount](hsulab_connect_service_mount.md)	 - Mount a published service on this computer
* [hsulab connect service unmount](hsulab_connect_service_unmount.md)	 - Stop mounting a service on this computer

