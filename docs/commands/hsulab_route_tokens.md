## hsulab route tokens

Service tokens: let a program call a route's token rules (shown once)

### Synopsis

Service tokens belong to the route, not to a person: a program presents one where a path rule
is token or sso-or-token (`--rule /api=token`), in Authorization: Bearer or the route's
--token-header. The token is shown once. Creating and rotating need a recent sign-in
(`hsulab auth login --step-up`).

### Examples

```
  hsulab route tokens create notebook --name ci --scope gateway --expires 720h
  hsulab route tokens list notebook
  hsulab route tokens rotate notebook ci
  hsulab route tokens revoke notebook ci
```

### Options

```
  -h, --help[=true|false]   help for tokens
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)
* [hsulab route tokens create](hsulab_route_tokens_create.md)	 - Create a service token (shown once)
* [hsulab route tokens list](hsulab_route_tokens_list.md)	 - List the route's service tokens
* [hsulab route tokens revoke](hsulab_route_tokens_revoke.md)	 - Revoke a token immediately
* [hsulab route tokens rotate](hsulab_route_tokens_rotate.md)	 - Replace a token's secret (the old one keeps working briefly; shown once)

