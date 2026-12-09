## hsulab connect port

Owner: open any port of a machine for a while

### Synopsis

Opens any port of one of your machines on this computer. With this computer's device key (after
hsulab auth login) the command opens its own tunnel and listens on 127.0.0.1:<port> (or --local-port)
until --for ends (default 1h, at most 24h) or you press Ctrl-C. The machine's policy must allow
any-port access for its owner.

A computer without a device key can use only declared services, through hsulabd.

```
hsulab connect port <machine> <port> [flags]
```

### Options

```
      --close[=true|false]   close a port hsulabd opened earlier
      --for duration         how long the port stays open, for example 30m or 2h (default 1h)
  -h, --help[=true|false]    help for port
      --local-port int       listen on this local port instead (default: the same port)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)

