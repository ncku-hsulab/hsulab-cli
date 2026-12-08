## hsulab app icon set-preset

Use a 圖示庫 icon: a Hugeicons free glyph centered on a tile of the color

### Synopsis

Use a 圖示庫 icon, as the dashboard's icon picker does: a Hugeicons free glyph centered on a
full tile of the color you pick. The glyph's color is derived from the background (a dark shade
on light colors, a light tint otherwise). Find names with `hsulab app icon search`.

```
hsulab app icon set-preset <app> --icon <name> --color <RRGGBB> [flags]
```

### Examples

```
  hsulab app icon set-preset grafana --icon DashboardSpeed01Icon --color 1D5FD1
  hsulab app icon set-preset wiki --icon book-open-01 --color "#1F7A4D"   # any name icon search lists, any case
```

### Options

```
      --color string                  the tile's background as RRGGBB or "#RRGGBB"; the glyph color is derived from it
  -h, --help[=true|false]             help for set-preset
      --icon hsulab app icon search   Hugeicons free icon name, e.g. Home01Icon (find one with hsulab app icon search)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app icon](hsulab_app_icon.md)	 - Set or remove an application's icon: an image, or a 圖示庫 glyph on a color

