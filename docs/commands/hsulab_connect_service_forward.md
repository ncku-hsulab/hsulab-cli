## hsulab connect service forward

Reach a published service as a Portal administrator, until Ctrl-C

### Synopsis

Listens on 127.0.0.1 and carries each connection to the service as a Portal administrator. It
works when the machine's owner lets administrators reach its services (hsulab connect machine admins
forward <machine> on) and you are a current administrator; the machine checks both. It runs until
Ctrl-C and changes no mounts. Services shared with you are mounted with hsulab connect service mount.

```
hsulab connect service forward <service>.<machine> --as-admin [--port N] [flags]
```

### Examples

```
  hsulab connect service forward jupyter.gpu1 --as-admin
  hsulab connect service forward jupyter.gpu1 --as-admin --port 18888
```

### Options

```
      --as-admin[=true|false]   reach the service as a Portal administrator
  -h, --help[=true|false]       help for forward
      --port int                listen on this local port (default: the service's port, else any free port)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect service](hsulab_connect_service.md)	 - Published services you can use, and their mounts on this computer

