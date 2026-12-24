## hsulab site content translate

Create the other-language draft of a post

### Synopsis

Create the other-language draft of a post. It takes effect at once and does not ask first.
<kind> is blog, news or page; `hsulab site content list` shows the IDs.

```
hsulab site content translate <kind> <id> [flags]
```

### Examples

```
  hsulab site content translate blog <id>
  hsulab site content translate blog <id> --version 7
```

### Options

```
  -h, --help[=true|false]   help for translate
      --version int         the version you reviewed (default: the current one); a newer one is refused (exit 5)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

