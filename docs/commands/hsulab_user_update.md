## hsulab user update

Change an account's roles or NAS access

```
hsulab user update <id|username|email> [flags]
```

### Examples

```
  hsulab user update alice --add-role website:editor
  hsulab user update alice --remove-role admin
  hsulab user update alice --nas member
```

### Options

```
      --add-role strings      grant a role (repeatable)
  -h, --help[=true|false]     help for update
      --nas string            NAS access: none, member or admin
      --remove-role strings   revoke a role (repeatable)
      --role strings          replace all roles
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab user](hsulab_user.md)	 - Manage Portal accounts and their roles (administrators)

