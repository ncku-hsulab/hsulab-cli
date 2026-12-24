## hsulab route

Manage Portal app routes (gateway hostnames)

### Synopsis

Manage app routes: hostnames under the lab's app suffix that the gateway forwards to a
self-hosted service, directly (an address) or through HsuLab Connect (a machine's service).
Members see and manage the routes they own; administrators see all. A route can be named by
its ID, hostname, the slug of the app it serves, <label>.<prefix> or its hostname label; a
label that several routes share (kartsim.apps, kartsim.ada.apps) is refused as ambiguous,
with their hostnames. `hsulab app route` is the same command. Create one with
`hsulab app create --kind hosted` or `hsulab service`; either is your own service
(zone member) unless an administrator chooses --zone lab or infra.

Internal routes (*.int.hsulab.net) work only on the lab network or VPN; WAN routes
(*.apps.hsulab.net) are public. Your own services live under your personal prefix
(<name>.<prefix>.apps.hsulab.net; the prefix is your username by default); administrators
also run lab apps (<name>.apps.hsulab.net, --zone lab) and infrastructure (<name>.infra.hsulab.net, --zone infra). Creating, changing and
deleting a route takes effect when it is saved.

To publish a service on this computer, `hsulab service` is quicker: it creates, checks and
publishes the route, and `hsulab service stop` removes it again.

### Examples

```
  hsulab route list
  hsulab route get notebook
  hsulab route update notebook --access roles --role member
  hsulab route update notebook --externals
  hsulab route guests add notebook ada@example.edu --invite
  hsulab route history notebook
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

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab route check](hsulab_route_check.md)	 - Ask what the gateway decides for a person, path and method, and why
* [hsulab route delete](hsulab_route_delete.md)	 - Delete a route; the gateway stops serving it at once
* [hsulab route externals](hsulab_route_externals.md)	 - See or change which email addresses may sign in to a route as external people
* [hsulab route get](hsulab_route_get.md)	 - Show one route
* [hsulab route guests](hsulab_route_guests.md)	 - List, add or remove the external people admitted to a route
* [hsulab route history](hsulab_route_history.md)	 - List a route's saved revisions: who changed what, newest first
* [hsulab route list](hsulab_route_list.md)	 - List routes and the publication state
* [hsulab route network](hsulab_route_network.md)	 - List or manage networks approved for upstreams (adding and removing: administrators)
* [hsulab route probe](hsulab_route_probe.md)	 - Ask the gateway whether it can reach an upstream
* [hsulab route requests](hsulab_route_requests.md)	 - Approve or decline external people asking for access to a route
* [hsulab route revert](hsulab_route_revert.md)	 - Restore a route's settings from an earlier revision (saved as a new revision)
* [hsulab route sign-out-all](hsulab_route_sign-out-all.md)	 - End every member's and external person's session on the route (登出所有人)
* [hsulab route sso](hsulab_route_sso.md)	 - Link a route to the single sign-on application its service uses
* [hsulab route tokens](hsulab_route_tokens.md)	 - Service tokens: let a program call a route's token rules (shown once)
* [hsulab route update](hsulab_route_update.md)	 - Change a route; only the given flags are changed

