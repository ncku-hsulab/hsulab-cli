## hsulab user delete

Delete an account, after showing everything it takes with it

### Synopsis

Delete an account. The Portal's preview is shown first: what is deleted with the account,
what the administrator role takes over and what stays. Then it asks you to type the username.

--yes skips the question once you have reviewed the preview; --dry-run shows the preview and
stops. Deleting needs a recent Passkey check, which an API token or a CLI sign-in cannot give,
so the Portal refuses the deletion here. Delete the member in the web Portal instead:
成員 → 總覽 → 刪除成員.

```
hsulab user delete <id|username|email> [flags]
```

### Examples

```
  hsulab user delete alice --dry-run   # preview only
  hsulab user delete alice             # preview, then type alice to confirm
  hsulab user delete alice --yes       # after reviewing the preview
```

### Options

```
      --dry-run[=true|false]   show what would be deleted and stop
  -h, --help[=true|false]      help for delete
  -y, --yes[=true|false]       do not ask for the username, after reviewing the preview
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab user](hsulab_user.md)	 - Manage Portal accounts and their roles (administrators)

