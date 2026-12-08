## hsulab app list

List applications you manage, or the ones in your directory (我的應用)

### Synopsis

List the applications you can manage (members: the ones they own; administrators: all), with
their kind: bookmark (書籤), sso/oidc or sso/saml (單一登入應用), hosted/direct (自架服務 ·
直接連線) or hosted/connect (自架服務 · HsuLab Connect), nas and gateway (前置驗證).

A self-hosted service and the single sign-on app linked to its route are one entry with one
owner: SIGN-IN (登入) names the linked app, which commands also accept by its own slug.
--mine lists the entries you own, yourself or through a role you hold, as the Portal counts
them (administrators manage others without owning them).

--directory lists what you see in 我的應用 instead, with your favorites.

```
hsulab app list [flags]
```

### Examples

```
  hsulab app list
  hsulab app list --kind hosted --mine
  hsulab app list --directory
```

### Options

```
      --directory[=true|false]   list your directory (我的應用) instead, with favorites
  -h, --help[=true|false]        help for list
      --kind string              only this kind: bookmark, sso, hosted, nas or gateway
      --mine[=true|false]        only the entries you own, yourself or through a role you hold
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services

