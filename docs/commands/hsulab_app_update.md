## hsulab app update

Change an application; only the given flags are changed

```
hsulab app update <id|slug> [flags]
```

### Options

```
      --alternative-url string   alternative URL shown during maintenance
      --category string          類別: the app directory category
      --description string       short description
      --directory-role strings   replace the directory roles
  -h, --help[=true|false]        help for update
      --listed[=true|false]      顯示在應用目錄: show it in the app directory
      --maintenance string       maintenance notice; empty clears it
      --name string              display name
      --owner string             owner user ID, or none for administrators only (see also hsulab app owner set)
      --role strings             replace who may use it (sso: who may sign in)
      --sort-order int           位置: position in the app directory, 0-9999 (several at once: hsulab app order)
      --url string               application URL
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services

