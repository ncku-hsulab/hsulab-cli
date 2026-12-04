## hsulab app order

Put applications in this order in the directory

### Synopsis

Place the applications in the order given within their directory section (類別): the first
one at the top of its section, each next one right after the one before it in the same section.
The Portal renumbers the section 10, 20, 30… on each move. With --category the apps first move
to that category. One change per app: if a change fails, the command stops, lists the apps it
already moved and exits with the error; run it again to finish.

```
hsulab app order <slug>... [flags]
```

### Examples

```
  hsulab app order grafana notebook wiki
  hsulab app order --category 監控 grafana prometheus
```

### Options

```
      --category string     also move the apps to this category
  -h, --help[=true|false]   help for order
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services

