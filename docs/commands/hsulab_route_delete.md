## hsulab route delete

Delete a route

### Synopsis

Delete a route. A linked single sign-on application is kept unless --delete-sso is given.
The hostname stops working once the gateway configuration is published.

```
hsulab route delete <id|hostname|label> [flags]
```

### Options

```
      --delete-sso[=true|false]   also delete the linked single sign-on application
  -h, --help[=true|false]         help for delete
      --publish[=true|false]      publish the gateway configuration afterwards
  -y, --yes[=true|false]          do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

