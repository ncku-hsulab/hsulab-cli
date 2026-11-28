## hsulab site content preview

Render a content file the way the website will publish it (saves nothing)

### Synopsis

Render a content file the way the website will publish it. Nothing is saved; local images
are uploaded so the preview shows them, and uploads no saved body uses are deleted after
24 hours.

```
hsulab site content preview --file <post.md> [flags]
```

### Options

```
      --file string         content file, - for stdin (required)
  -h, --help[=true|false]   help for preview
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

