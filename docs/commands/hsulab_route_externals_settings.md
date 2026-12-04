## hsulab route externals settings

Change the sign-in page for external people: requests, stay length, name, welcome text

### Synopsis

Change how external people sign in to the route; only the given flags change. A stay lasts at
most 30 days (--max-session); --default-session 0 asks each person.

```
hsulab route externals settings <route> [flags]
```

### Examples

```
  hsulab route externals settings notebook --request-access --contact lab@example.edu
  hsulab route externals settings notebook --max-session 168h --name required
  hsulab route externals settings notebook --welcome "" --grant-days 0
```

### Options

```
      --contact string                contact email on the sign-in page; empty removes it
      --default-session duration      stay offered by default (0: the person picks)
      --grant-days int                how long approved access lasts by default, in days; 0 means no end
  -h, --help[=true|false]             help for settings
      --max-session duration          longest stay after signing in, 1h to 720h
      --name string                   ask for a name: off, optional or required
      --request-access[=true|false]   let people not on the list ask for access
      --welcome string                text on the sign-in page; empty removes it
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route externals](hsulab_route_externals.md)	 - See or change which email addresses may sign in to a route as external people

