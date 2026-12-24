## hsulab site content publish-update

Make a published item's unpublished changes public

### Synopsis

Make a published item's unpublished changes public. It takes effect at once and does not ask first.
<kind> is blog, news or page; `hsulab site content list` shows the IDs.

```
hsulab site content publish-update <kind> <id> [flags]
```

### Examples

```
  hsulab site content publish-update blog <id>
  hsulab site content publish-update blog <id> --version 7
```

### Options

```
  -h, --help[=true|false]   help for publish-update
      --version int         the version you reviewed (default: the current one); a newer one is refused (exit 5)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

