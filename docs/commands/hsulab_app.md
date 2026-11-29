## hsulab app

Manage Portal applications and their single sign-on settings

### Synopsis

Manage the Portal's application catalog (應用目錄): bookmarks, OIDC and SAML applications
and forward-auth entries. Members manage applications they own; administrators manage all.

Apps created by `hsulab expose` or an app route belong to that route: change their address and
access with `hsulab route update`, and remove them with `hsulab expose stop` (from the computer
that exposes them), `hsulab route delete` or `hsulab app delete`.

### Examples

```
  hsulab app list --mine
  hsulab app get grafana
  hsulab app create --type oidc --slug grafana --name Grafana --category Monitoring \
    --url https://grafana.apps.hsulab.net --role member
  hsulab app delete grafana
```

### Options

```
  -h, --help[=true|false]   help for app
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line
* [hsulab app create](hsulab_app_create.md)	 - Create an application
* [hsulab app delete](hsulab_app_delete.md)	 - Delete an application, after showing what goes with it
* [hsulab app disable](hsulab_app_disable.md)	 - Disable an application
* [hsulab app enable](hsulab_app_enable.md)	 - Enable an application
* [hsulab app get](hsulab_app_get.md)	 - Show one application
* [hsulab app list](hsulab_app_list.md)	 - List applications
* [hsulab app sso](hsulab_app_sso.md)	 - Show and configure an application's OIDC or SAML settings
* [hsulab app update](hsulab_app_update.md)	 - Change an application; only the given flags are changed

