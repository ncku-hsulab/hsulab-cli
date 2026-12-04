## hsulab app

Manage Portal applications: bookmarks, single sign-on apps and self-hosted services

### Synopsis

Manage the Portal's applications (應用). There are three kinds:

  bookmark   書籤: a link in the directory, for anything with its own sign-in.
  sso        單一登入應用: a service that signs people in with HsuLab (OIDC or SAML).
  hosted     自架服務: a service you run, given an address by the gateway; reached
             directly (直接連線, an address the gateway connects to) or through
             HsuLab Connect (a machine's declared service).

Members manage the applications they own; administrators manage all. A self-hosted service
is served by a route: change its address and who may open it with `hsulab route …`
(`hsulab app route …` is the same command), which also accepts the app's slug.

### Examples

```
  hsulab app list --mine
  hsulab app create --kind bookmark --slug wiki --name Wiki --url https://wiki.example.org --category 文件 --role member
  hsulab app create --kind sso --protocol oidc --slug grafana --name Grafana --category 監控 \
    --url https://grafana.apps.hsulab.net --role member --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
  hsulab app create --kind hosted --via connect --slug lab-gpu --name "GPU Jupyter" --machine gpu-01 --service jupyter
  hsulab app owner set grafana ada
  hsulab app order grafana notebook wiki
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
* [hsulab app categories](hsulab_app_categories.md)	 - List the directory categories (for --category)
* [hsulab app create](hsulab_app_create.md)	 - Create a bookmark, a single sign-on app or a self-hosted service
* [hsulab app delete](hsulab_app_delete.md)	 - Delete an application, after showing what goes with it
* [hsulab app disable](hsulab_app_disable.md)	 - Disable an application
* [hsulab app enable](hsulab_app_enable.md)	 - Enable an application
* [hsulab app favorite](hsulab_app_favorite.md)	 - Pin an application to the top of your directory (我的應用), or unpin it with --off
* [hsulab app get](hsulab_app_get.md)	 - Show one application
* [hsulab app icon](hsulab_app_icon.md)	 - Set or remove an application's icon
* [hsulab app links](hsulab_app_links.md)	 - Extra links shown under an application in 我的應用 (docs, admin page, …)
* [hsulab app list](hsulab_app_list.md)	 - List applications you manage, or the ones in your directory (我的應用)
* [hsulab app order](hsulab_app_order.md)	 - Put applications in this order in the directory
* [hsulab app owner](hsulab_app_owner.md)	 - See who an application can be handed to, and hand it on (負責人)
* [hsulab app sso](hsulab_app_sso.md)	 - Show and configure an application's OIDC or SAML settings
* [hsulab app token](hsulab_app_token.md)	 - Access tokens: let a program open your routes' token-protected paths (shown once)
* [hsulab app update](hsulab_app_update.md)	 - Change an application; only the given flags are changed

