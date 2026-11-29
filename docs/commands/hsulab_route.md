## hsulab route

Manage Portal app routes (gateway hostnames)

### Synopsis

Manage app routes: hostnames under the lab's app suffix that the gateway forwards to an
upstream service. Members see and manage the routes they own; administrators see all.

Internal routes (*.int.hsulab.net) work only on the lab network or VPN; WAN routes
(*.apps.hsulab.net) are public. Creating and changing routes takes effect after
`hsulab route publish` (or --publish); deleting takes effect immediately.

To publish a service on this computer, `hsulab expose` is quicker: it creates, checks and
publishes the route, and `hsulab expose stop` removes it again.

### Examples

```
  hsulab route list
  hsulab route get notebook
  hsulab route update notebook --access roles --role member --publish
  hsulab route delete notebook
```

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
* [hsulab route delete](hsulab_route_delete.md)	 - Delete a route; the gateway stops serving it at once
* [hsulab route get](hsulab_route_get.md)	 - Show one route
* [hsulab route list](hsulab_route_list.md)	 - List routes and the publication state
* [hsulab route network](hsulab_route_network.md)	 - List or manage networks approved for upstreams (adding and removing: administrators)
* [hsulab route probe](hsulab_route_probe.md)	 - Ask the gateway whether it can reach an upstream
* [hsulab route publish](hsulab_route_publish.md)	 - Publish pending route changes to the gateway
* [hsulab route sso](hsulab_route_sso.md)	 - Link a route to the single sign-on application its service uses
* [hsulab route update](hsulab_route_update.md)	 - Change a route; only the given flags are changed

