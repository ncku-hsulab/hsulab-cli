## hsulab route delete

Delete a route; the gateway stops serving it at once

### Synopsis

Delete a route and its 應用目錄 entry. The removal takes effect immediately: the Portal
publishes only this removal to the gateway, without anyone's other pending changes.

A linked single sign-on application is kept (as its own entry) unless --delete-sso is given.
For a route this computer exposes with `hsulab expose`, prefer `hsulab expose stop`, which
also stops the local process or background agent.

```
hsulab route delete <id|hostname|label> [flags]
```

### Examples

```
  hsulab route delete notebook
  hsulab route delete heron-0c41f7aa.apps.hsulab.net --yes
  hsulab route delete grafana --delete-sso
```

### Options

```
      --delete-sso[=true|false]   also delete the linked single sign-on application
  -h, --help[=true|false]         help for delete
  -y, --yes[=true|false]          do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

