## hsulab site content create

Create a draft from a content file

```
hsulab site content create --file <post.md> [flags]
```

### Examples

```
  hsulab site content create --file gpu-cluster.md
  hsulab site content create --file gpu-cluster.md --publish   # public at once
```

### Options

```
      --file string            content file (Markdown/HTML with front matter), - for stdin (required)
  -h, --help[=true|false]      help for create
      --kind kind              blog, news or page (default: front matter kind)
      --publish[=true|false]   publish immediately after creating
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

