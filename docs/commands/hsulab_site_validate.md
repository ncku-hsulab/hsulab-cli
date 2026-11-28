## hsulab site validate

Check a content file against the rich-text rules

### Synopsis

Check a content file (Markdown or HTML, with optional front matter) and report every
element, attribute, style or link the website would refuse. Exits 6 when there are problems.
--remote also asks the website's own sanitiser, which is the final authority.

```
hsulab site validate <file|-> [flags]
```

### Examples

```
  hsulab site validate post.md
  hsulab site validate --format html --remote body.html
```

### Options

```
      --format string         body format: markdown, html or plain (default: from front matter or extension)
  -h, --help[=true|false]     help for validate
      --remote[=true|false]   also validate with the website (requires sign-in)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site](hsulab_site.md)	 - Write and manage website content

