## hsulab route requests

Approve or decline external people asking for access to a route

### Examples

```
  hsulab route requests list notebook
  hsulab route requests approve notebook ada@example.edu --expires 30d
  hsulab route requests decline notebook ada@example.edu
```

### Options

```
  -h, --help[=true|false]   help for requests
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)
* [hsulab route requests approve](hsulab_route_requests_approve.md)	 - Add the person to the guest list and email them the app's address
* [hsulab route requests decline](hsulab_route_requests_decline.md)	 - Decline a request; the person is not told why
* [hsulab route requests list](hsulab_route_requests_list.md)	 - List pending requests

