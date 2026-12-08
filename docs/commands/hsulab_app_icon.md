## hsulab app icon

Set or remove an application's icon: an image, or a 圖示庫 glyph on a color

### Examples

```
  hsulab app icon search server
  hsulab app icon set-preset grafana --icon DashboardSpeed01Icon --color 1D5FD1
  hsulab app icon set grafana ./grafana.png
  hsulab app icon remove grafana
```

### Options

```
  -h, --help[=true|false]   help for icon
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services
* [hsulab app icon remove](hsulab_app_icon_remove.md)	 - Remove the icon (the directory shows the name's first letter)
* [hsulab app icon search](hsulab_app_icon_search.md)	 - Find 圖示庫 icon names (Hugeicons free icons) for --icon
* [hsulab app icon set](hsulab_app_icon_set.md)	 - Upload an icon (PNG, JPEG or WebP, not animated; it is fitted into a square)
* [hsulab app icon set-preset](hsulab_app_icon_set-preset.md)	 - Use a 圖示庫 icon: a Hugeicons free glyph centered on a tile of the color

