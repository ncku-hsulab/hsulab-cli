## hsulab route externals

See or change which email addresses may sign in to a route as external people

### Synopsis

Allow and deny rules for external people: *@example.edu, *@*.example.edu or one address. A
deny rule wins over an allow rule; *@* and single-label domains are refused. People on the
guest list (`hsulab route guests`) may sign in whatever the rules say.
The sign-in page, stay length and access requests: `hsulab route externals settings`.

### Examples

```
  hsulab route externals show notebook
  hsulab route externals allow notebook '*@ncku.edu.tw'
  hsulab route externals deny notebook 'intern@ncku.edu.tw'
  hsulab route externals remove notebook 'intern@ncku.edu.tw'
```

### Options

```
  -h, --help[=true|false]   help for externals
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)
* [hsulab route externals allow](hsulab_route_externals_allow.md)	 - Let addresses that match sign in
* [hsulab route externals deny](hsulab_route_externals_deny.md)	 - Keep addresses that match out, even if an allow rule matches
* [hsulab route externals remove](hsulab_route_externals_remove.md)	 - Remove an allow or deny rule
* [hsulab route externals settings](hsulab_route_externals_settings.md)	 - Change the sign-in page for external people: requests, stay length, name, welcome text
* [hsulab route externals show](hsulab_route_externals_show.md)	 - Show whether external people may sign in, the rules and the guest counts

