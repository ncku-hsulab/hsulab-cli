## hsulab daemon genesis

Pin the enrolling signers and accept the first machine policy

### Synopsis

Reads {"signers": [...], "envelope": {...}} from --file or stdin and gives it to hsulabd.
It works once per machine. `hsulab connect machine add --ssh` calls it over SSH.

```
hsulab daemon genesis [flags]
```

### Options

```
      --file string         JSON request file, or - for stdin (default "-")
  -h, --help[=true|false]   help for genesis
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab daemon](hsulab_daemon.md)	 - Install and inspect the hsulabd machine service

