## hsulab site content discard

Drop a published item's unpublished changes

### Synopsis

Drop a published item's unpublished changes. It takes effect at once and does not ask first.
<kind> is blog, news or page; `hsulab site content list` shows the IDs.

```
hsulab site content discard <kind> <id> [flags]
```

### Examples

```
  hsulab site content discard blog <id>
  hsulab site content discard blog <id> --version 7
```

### Options

```
  -h, --help[=true|false]   help for discard
      --version int         the version you reviewed (default: the current one); a newer one is refused (exit 5)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

