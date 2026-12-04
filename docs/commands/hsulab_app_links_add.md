## hsulab app links add

Add a link

```
hsulab app links add <app> --label <text> --url <url> [flags]
```

### Options

```
  -h, --help[=true|false]   help for add
      --label string        link text, up to 40 characters (required)
      --role strings        who sees it (repeatable; default: whoever sees the app)
      --url string          where it goes (required)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app links](hsulab_app_links.md)	 - Extra links shown under an application in 我的應用 (docs, admin page, …)

