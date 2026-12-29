## hsulab daemon handoff

Transfer local daemon access in place (administrator, interactive)

### Synopsis

Changes the OS account allowed to use this machine's Connect network access. Restarts hsulabd. Does not transfer Portal ownership, signing credentials or remote SSH mappings. Use the new account's own login and hsulab connect ssh setup afterwards.

```
hsulab daemon handoff <local-user> [flags]
```

### Options

```
  -h, --help[=true|false]   help for handoff
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab daemon](hsulab_daemon.md)	 - Install and inspect the hsulabd machine service

