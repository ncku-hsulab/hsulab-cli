## hsulab app links icon

Set or remove a link's icon, shown before its label in 我的應用

### Examples

```
  hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --no-background
  hsulab app links icon upload grafana 文件 ./docs.png
  hsulab app links icon remove grafana 文件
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

* [hsulab app links](hsulab_app_links.md)	 - Extra links shown under an application in 我的應用 (docs, admin page, …)
* [hsulab app links icon remove](hsulab_app_links_icon_remove.md)	 - Remove a link's icon
* [hsulab app links icon set-preset](hsulab_app_links_icon_set-preset.md)	 - Use a 圖示庫 icon for a link, on a colored tile or with no background
* [hsulab app links icon upload](hsulab_app_links_icon_upload.md)	 - Upload a link's icon (PNG, JPEG or WebP, as for an app icon)

