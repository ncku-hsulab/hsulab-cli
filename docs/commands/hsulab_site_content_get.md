## hsulab site content get

Show one item, or export it as an editable content file

```
hsulab site content get <kind> <id> [flags]
```

### Examples

```
  hsulab site content get blog 6c1e… --jq .body
  hsulab site content get page 9a0d… --export about.html
```

### Options

```
      --export string       write the item as a content file (front matter + HTML body); - for stdout
  -h, --help[=true|false]   help for get
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

