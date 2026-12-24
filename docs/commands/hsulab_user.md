## hsulab user

Manage Portal accounts and their roles (administrators)

### Examples

```
  hsulab user list --query alice
  hsulab user get alice
  hsulab user update alice --add-role website:editor
  hsulab user delete alice --dry-run
```

### Options

```
  -h, --help[=true|false]   help for user
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab user create](hsulab_user_create.md)	 - Create an account and send its activation invitation
* [hsulab user delete](hsulab_user_delete.md)	 - Delete an account, after showing everything it takes with it
* [hsulab user disable](hsulab_user_disable.md)	 - Disable an account and end its sessions
* [hsulab user enable](hsulab_user_enable.md)	 - Re-enable a disabled account
* [hsulab user get](hsulab_user_get.md)	 - Show one account
* [hsulab user invite](hsulab_user_invite.md)	 - Send the activation invitation again
* [hsulab user list](hsulab_user_list.md)	 - List accounts
* [hsulab user reset-mfa](hsulab_user_reset-mfa.md)	 - Reset an account's second factors and require re-enrolment
* [hsulab user security](hsulab_user_security.md)	 - Show an account's sign-in methods and active sessions
* [hsulab user update](hsulab_user_update.md)	 - Change an account's roles or NAS access

