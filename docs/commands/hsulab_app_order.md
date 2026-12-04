## hsulab app order

Put applications in this order in the directory

### Synopsis

Give the applications directory positions 10, 20, 30… in the order given (one change per
app). With --category the apps also move to that category. If a change fails, the command
stops, lists the apps it already moved and exits with the error; run it again to finish.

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

