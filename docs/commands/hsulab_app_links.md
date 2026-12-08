## hsulab app links

Extra links shown under an application in 我的應用 (docs, admin page, …)

### Examples

```
  hsulab app links add grafana --label 文件 --url https://grafana.com/docs
  hsulab app links add grafana --label 管理 --url https://grafana.apps.hsulab.net/admin --role admin
  hsulab app links order grafana 管理 文件
  hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --color 1D5FD1
  hsulab app links remove grafana 文件
```

### Options

```
  -h, --help[=true|false]   help for links
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services
* [hsulab app links add](hsulab_app_links_add.md)	 - Add a link
* [hsulab app links icon](hsulab_app_links_icon.md)	 - Set or remove a link's icon, shown before its label in 我的應用
* [hsulab app links list](hsulab_app_links_list.md)	 - List an application's links
* [hsulab app links order](hsulab_app_links_order.md)	 - Put the links in this order (links not named keep their place after them)
* [hsulab app links remove](hsulab_app_links_remove.md)	 - Remove a link
* [hsulab app links update](hsulab_app_links_update.md)	 - Change a link; only the given flags change

