## hsulab app owner

See who an application can be handed to, and hand it on (負責人)

### Synopsis

Every application has one owner (負責人): a person, or a role. A role means everyone holding it
manages the app; the admin role (管理員) is the lab's. A new app is its creator's,
administrators' too, until it is handed on. A
self-hosted service and the single sign-on app linked to its route share one owner: handing
on either hands on both.

The owner or an administrator hands it on to someone from `owner candidates`. An owner
can pick an active member or a team role they hold; administrators can pick anyone, any team
role or the admin role. Team roles are managed with `hsulab role`.

### Examples

```
  hsulab app owner candidates grafana
  hsulab app owner set grafana --person ada
  hsulab app owner set grafana --role team:0a1b2c3d
  hsulab app owner set grafana --role admin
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
* [hsulab app owner set](hsulab_app_owner_set.md)	 - Hand the application to a person or a role (every holder of the role manages it)

