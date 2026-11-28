## hsulab site schema

Print the rich-text schema: allowed HTML elements, attributes, styles and links

### Synopsis

Print the machine-readable rules for stored rich text (JSON). Bodies must use only these
elements and attributes; links must follow the link rules. --remote fetches the schema
from the website instead of the copy built into this CLI.

```
hsulab site schema [flags]
```

### Options

```
  -h, --help[=true|false]     help for schema
      --remote[=true|false]   fetch the schema from the website
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site](hsulab_site.md)	 - Write and manage website content

