## hsulab connect port

Owner: keep a port of one of your machines open on this computer

### Synopsis

Keeps one port of one of your machines open on this computer, as <machine>.hsulab.internal:<port>, for as long
as you keep it: a background agent serves it with this computer's device key, and it comes back after a restart.
Only the machine's owner can do this; a declared service is mounted with hsulab connect service mount instead.

Remove it with hsulab connect port rm <machine> <port>. hsulab connect status shows the state of each one.

```
hsulab connect port <machine> <port> [flags]
```

### Examples

```
  hsulab connect port gpu1 5432
  hsulab connect port rm gpu1 5432
```

### Options

```
  -h, --help[=true|false]   help for port
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)
* [hsulab connect port rm](hsulab_connect_port_rm.md)	 - Stop keeping an owner port open on this computer

