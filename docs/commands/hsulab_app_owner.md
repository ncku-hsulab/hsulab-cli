## hsulab app owner

See who an application can be handed to, and hand it on (負責人)

### Synopsis

Every application has an owner (負責人): one person, or one team role (everyone holding it
manages the app). Without one it is managed by administrators only. The owner or an
administrator hands it on to someone from `owner candidates`; an owner can pick only a team
role they hold, and only administrators can make it administrator-managed (--none). Team
roles are managed with `hsulab role`.

### Examples

```
  hsulab app owner candidates grafana
  hsulab app owner set grafana --person ada
  hsulab app owner set grafana --role team:0a1b2c3d
  hsulab app owner set grafana --none
```

### Options

```
  -h, --help[=true|false]   help for owner
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services
* [hsulab app owner candidates](hsulab_app_owner_candidates.md)	 - List the people and team roles the application can be handed to
* [hsulab app owner set](hsulab_app_owner_set.md)	 - Hand the application to a person or a team role (--none: administrators only)

