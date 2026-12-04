## hsulab route revert

Restore a route's settings from an earlier revision (saved as a new revision)

### Synopsis

Restore the route's settings as they were at --to. The restore is saved as a new revision, so
it can itself be undone. It fails with exit status 5 when someone changed the route meanwhile.

```
hsulab route revert <route> --to <revision> [flags]
```

### Examples

```
  hsulab route history notebook
  hsulab route revert notebook --to 12
```

### Options

```
  -h, --help[=true|false]         help for revert
      --to hsulab route history   revision to restore (see hsulab route history)
  -y, --yes[=true|false]          do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

