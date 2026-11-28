## hsulab app update

Change an application; only the given flags are changed

```
hsulab app update <id|slug> [flags]
```

### Options

```
      --alternative-url string   alternative URL shown during maintenance
      --category string          directory category
      --description string       short description
      --directory-role strings   replace the directory roles
  -h, --help[=true|false]        help for update
      --listed[=true|false]      show in the directory
      --maintenance string       maintenance notice; empty clears it
      --name string              display name
      --owner string             owner user ID, or none for administrators only (administrators)
      --role strings             replace the access roles
      --sort-order int           directory sort order
      --url string               application URL
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications and their single sign-on settings

