## hsulab app owner

See who an application can be handed to, and hand it on (負責人)

### Synopsis

Every application has an owner (負責人) who manages it, or is managed by administrators only.
The owner or an administrator can hand it to someone from `owner candidates`; only
administrators can make it administrator-managed (none).

### Examples

```
  hsulab app owner candidates grafana
  hsulab app owner set grafana ada
  hsulab app owner set grafana none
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
* [hsulab app owner candidates](hsulab_app_owner_candidates.md)	 - List the people the application can be handed to
* [hsulab app owner set](hsulab_app_owner_set.md)	 - Hand the application to someone (none: administrators only)

