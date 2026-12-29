## hsulab connect network

Show visible Mesh sources, destinations and allowed ports

### Synopsis

Read-only Mesh ACL snapshot. JSON includes nodes, selectors and grants. Resolve grant.to against nodes and grant.selector against selectors. An SSH scope still needs an authorized account. Check hsulab connect ssh status <machine> before diagnosing a login. Use hsulab connect machine mesh <machine> to preview changes.

```
hsulab connect network [flags]
```

### Options

```
  -h, --help[=true|false]   help for network
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Manage and reach machines over HsuLab Connect 2

