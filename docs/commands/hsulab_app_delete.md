## hsulab app delete

Delete an application, after showing what goes with it

### Synopsis

Delete an application from the catalog. The Portal's impact preview is shown first: what is
deleted with it (its route, OIDC/SAML settings and credentials, extra links, role grants,
people's preferences) and what stays (a linked sign-in app, or a route that signed in with
it). Then it asks; --yes skips the question once you have reviewed the impact.

An app that belongs to an app route takes the route with it, and the gateway stops serving
it immediately. For a route this computer exposes, `hsulab service stop` also stops the
local process or agent; `hsulab route delete` deletes a route by its hostname.
First-party apps (NAS, the Portal's own entry, deployment-configured clients) can be deleted
too: the preview lists what else stops working, and you confirm by typing the slug (or pass
--yes after reviewing it). A deployment-configured app comes back on the next redeploy unless
it is also removed from the deployment settings.

```
hsulab app delete <id|slug> [flags]
```

### Examples

```
  hsulab app delete grafana            # shows the impact, then asks
  hsulab app delete grafana --yes      # after reviewing the impact
```

### Options

```
  -h, --help[=true|false]   help for delete
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app](hsulab_app.md)	 - Manage Portal applications: bookmarks, single sign-on apps and self-hosted services

