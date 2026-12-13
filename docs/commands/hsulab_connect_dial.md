## hsulab connect dial

Connect stdin and stdout to a TCP port on a Connect machine

### Synopsis

Use a machine name or its .hsulab.internal name. The local daemon uses the signed Connect directory. SSH requires a Connect certificate and an authorized account.

```
hsulab connect dial <host> <port> [flags]
```

### Examples

```
  hsulab connect dial gpu1.hsulab.internal 5432
```

### Options

```
  -h, --help[=true|false]   help for dial
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Manage and reach machines over HsuLab Connect 2

