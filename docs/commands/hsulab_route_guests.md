## hsulab route guests

List, add or remove the external people admitted to a route

### Synopsis

The guest list of a route that lets external people in (--access external or --externals):
everyone admitted by invitation, approval or by hand. Guests sign in with a code sent to their
email; an address that matches an allow rule (`hsulab route externals`) may sign in without being listed.

### Examples

```
  hsulab route guests list notebook
  hsulab route guests add notebook ada@example.edu --expires 30d --invite
  hsulab route guests revoke notebook ada@example.edu
```

### Options

```
  -h, --help[=true|false]   help for guests
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab route](hsulab_route.md)	 - Manage Portal app routes (gateway hostnames)
* [hsulab route guests add](hsulab_route_guests_add.md)	 - Add people to the guest list (--invite also emails them the app's address)
* [hsulab route guests list](hsulab_route_guests_list.md)	 - List a route's guests
* [hsulab route guests remove](hsulab_route_guests_remove.md)	 - Remove a guest from the list and sign them out
* [hsulab route guests restore](hsulab_route_guests_restore.md)	 - Give a revoked guest access again
* [hsulab route guests revoke](hsulab_route_guests_revoke.md)	 - End a guest's access and sign them out everywhere
* [hsulab route guests sign-out](hsulab_route_guests_sign-out.md)	 - Sign a guest out on every device; they can sign in again
* [hsulab route guests update](hsulab_route_guests_update.md)	 - Change when a guest's access ends

