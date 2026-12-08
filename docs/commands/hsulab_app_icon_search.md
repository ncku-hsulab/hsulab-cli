## hsulab app icon search

Find 圖示庫 icon names (Hugeicons free icons) for --icon

### Synopsis

List the Hugeicons free icons whose names contain every word, as the dashboard's 圖示庫
search does. The list ships with the CLI (the icon set the Portal uses); it needs no sign-in.
NAME is what --icon takes; ALSO lists other names of the same glyph.

```
hsulab app icon search <words>... [flags]
```

### Examples

```
  hsulab app icon search server
  hsulab app icon search arrow down
  hsulab app icon search book -o json --jq '.[].name'
```

### Options

```
  -h, --help[=true|false]   help for search
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app icon](hsulab_app_icon.md)	 - Set or remove an application's icon: an image, or a 圖示庫 glyph on a color

