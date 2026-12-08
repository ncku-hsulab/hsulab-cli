## hsulab app links icon set-preset

Use a 圖示庫 icon for a link, on a colored tile or with no background

### Synopsis

Use a 圖示庫 icon (a Hugeicons free glyph) for a link. With --color it sits on a tile of that
color, as an app icon does. With --no-background (透明) only the glyph is drawn on the link's
chip, in the chip's text color (light and dark) or in --glyph-color. Find names with
`hsulab app icon search`.

```
hsulab app links icon set-preset <app> <link> --icon <name> (--color <RRGGBB> | --no-background) [flags]
```

### Examples

```
  hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --color 1D5FD1
  hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --no-background
  hsulab app links icon set-preset grafana 管理 --icon Settings01Icon --no-background --glyph-color C62A36
```

### Options

```
      --color string                  the tile's background as RRGGBB or "#RRGGBB"; the glyph color is derived from it
      --glyph-color string            with --no-background: the glyph's color as RRGGBB or "#RRGGBB" (default: the chip's text color)
  -h, --help[=true|false]             help for set-preset
      --icon hsulab app icon search   Hugeicons free icon name, e.g. Home01Icon (find one with hsulab app icon search)
      --no-background[=true|false]    no tile (透明): the glyph sits on the link's chip, in its text color
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app links icon](hsulab_app_links_icon.md)	 - Set or remove a link's icon, shown before its label in 我的應用

