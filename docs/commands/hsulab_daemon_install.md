## hsulab daemon install

Install hsulabd as a system service and start it

### Synopsis

Copies this hsulab binary to the system location, creates the daemon's state directory,
records you as the owner, and registers the service so it starts at boot. Nothing is enrolled
until you run `hsulab connect machine add`.

```
hsulab daemon install [flags]
```

### Options

```
  -h, --help[=true|false]   help for install
      --portal string       Portal origin this daemon trusts (default: production); set once at install
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab daemon](hsulab_daemon.md)	 - Install and inspect the hsulabd machine service

