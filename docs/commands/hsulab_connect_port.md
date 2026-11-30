## hsulab connect port

Owner: open any port of a machine for a while

### Synopsis

Opens a port of one of your machines on this computer, at <machine>.hsulab.internal:<port>.
It ends after --for (default 1h, at most 24h), when you run it with --close, or when hsulabd
restarts. The machine's policy must allow any-port access for its owner.

```
hsulab connect port <machine> <port> [flags]
```

### Options

```
      --close[=true|false]   close the port now
      --for duration         how long the port stays open, for example 30m or 2h (default 1h)
  -h, --help[=true|false]    help for port
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)

