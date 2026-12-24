## hsulab site content list

List content you can manage

```
hsulab site content list [flags]
```

### Examples

```
  hsulab site content list --mine
  hsulab site content list --kind blog --query gpu --all
```

### Options

```
      --all[=true|false]    every item; without it only the first page
  -h, --help[=true|false]   help for list
      --kind string         all, blog, news or page (default "all")
      --mine[=true|false]   only content you author
      --query string        search titles and slugs
      --status string       all, DRAFT or PUBLISHED (default "all")
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

