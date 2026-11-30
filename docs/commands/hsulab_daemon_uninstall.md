## hsulab daemon uninstall

Stop and remove the hsulabd service

### Synopsis

Stops the service and removes its definition and binary. The machine key and policy stay
unless --purge is given: then everything the daemon created is removed (its keys, policy and
ledger entries). Local accounts the daemon created are never deleted by this command.

```
hsulab daemon uninstall [flags]
```

### Options

```
  -h, --help[=true|false]    help for uninstall
      --purge[=true|false]   also delete the machine key, policy and ledger
  -y, --yes[=true|false]     do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab daemon](hsulab_daemon.md)	 - Install and inspect the hsulabd machine service

