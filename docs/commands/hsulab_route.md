## hsulab route

Manage Portal app routes (gateway hostnames)

### Synopsis

Manage app routes: hostnames under the lab's app suffix that the gateway forwards to an
upstream service. Members see and manage the routes they own; administrators see all.
Changes take effect after the gateway configuration is published.

### Options

```
  -h, --help[=true|false]   help for route
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line
* [hsulab route delete](hsulab_route_delete.md)	 - Delete a route
* [hsulab route get](hsulab_route_get.md)	 - Show one route
* [hsulab route list](hsulab_route_list.md)	 - List routes and the publication state
* [hsulab route network](hsulab_route_network.md)	 - List or manage networks approved for upstreams (adding and removing: administrators)
* [hsulab route probe](hsulab_route_probe.md)	 - Ask the gateway whether it can reach an upstream
* [hsulab route publish](hsulab_route_publish.md)	 - Publish pending route changes to the gateway
* [hsulab route sso](hsulab_route_sso.md)	 - Link a route to the single sign-on application its service uses
* [hsulab route update](hsulab_route_update.md)	 - Change a route; only the given flags are changed

