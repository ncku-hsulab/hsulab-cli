## hsulab route check

Ask what the gateway decides for a person, path and method, and why

### Synopsis

Run the gateway's own rule matcher without sending a request: whether the person (a member by
user ID, an external person by email, or someone not signed in) would be let in to --path with
--method, which rule matched and why. Nothing is changed.

For a service that this computer publishes, it also asks the service itself whether it accepts the
public hostname, and names the setting to change when it does not.

```
hsulab route check <route> (--user <id> | --email <address> | --anonymous) [flags]
```

### Examples

```
  hsulab route check notebook --anonymous --path /api/health
  hsulab route check notebook --email ada@example.edu
  hsulab route check notebook --user 5f0c…
```

### Options

```
      --anonymous[=true|false]   someone who is not signed in
      --email string             an external person's email address
  -h, --help[=true|false]        help for check
      --method string            request method (default "GET")
      --path string              request path (default "/")
      --user string              a member's user ID
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)

