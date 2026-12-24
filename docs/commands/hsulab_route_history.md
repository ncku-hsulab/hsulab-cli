## hsulab route history

List a route's saved revisions: who changed what, newest first

### Synopsis

List a route's revisions, newest first: when, who (and whether from the web or the CLI) and
which settings changed. Undo a change with `hsulab route revert <route> --to <revision>`.

```
hsulab route history <route> [flags]
```

### Examples

```
  hsulab route history notebook
  hsulab route history notebook --limit 50 -o json
```

### Options

```
  -h, --help[=true|false]   help for history
      --limit int           how many revisions to list (default 20)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

