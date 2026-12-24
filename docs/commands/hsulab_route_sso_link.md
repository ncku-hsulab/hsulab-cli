## hsulab route sso link

Link an existing OIDC or SAML application to the route

```
hsulab route sso link <route> <application-id> [flags]
```

### Examples

```
  hsulab route sso link notebook "$(hsulab app get notebook-sso --jq .id)"
```

### Options

```
  -h, --help[=true|false]   help for link
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route sso](hsulab_route_sso.md)	 - Link a route to the single sign-on application its service uses

