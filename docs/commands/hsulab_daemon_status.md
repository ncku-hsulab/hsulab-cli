## hsulab daemon status

Show whether hsulabd is running and connected

### Synopsis

Shows whether hsulabd runs and is connected, the administrator roster version, and when Portal's
directory was last refreshed. A directory older than ten minutes is marked stale. --output json includes
rosterVersion, rosterState (verified, legacy, invalid or conflict) and directoryRefreshedAt.

```
hsulab daemon status [flags]
```

### Options

```
  -h, --help[=true|false]   help for status
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab daemon](hsulab_daemon.md)	 - Install and inspect the hsulabd machine service

