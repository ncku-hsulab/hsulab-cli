## hsulab daemon log-level

Set how much hsulabd writes to its log, then restart it

### Synopsis

Sets the daemon's log level and restarts the service so it applies. The default is warn, which
keeps routine events (sessions, path changes, update checks) out of the log. Use info or debug only for
a short time: a busy machine writes a lot at debug. The log keeps at most about 8 MB (four 2 MB files) on
macOS and Windows; on Linux journald keeps it. Pass default to go back to warn.

```
hsulab daemon log-level <debug|info|warn|error|default> [flags]
```

### Options

```
  -h, --help[=true|false]   help for log-level
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab daemon](hsulab_daemon.md)	 - Install and inspect the hsulabd machine service

