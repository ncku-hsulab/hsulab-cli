## hsulab connect machine admins ssh

Let Portal administrators log in over Connect SSH as the given accounts

### Synopsis

Sets the local accounts every current Portal administrator may log in as. root is its own
switch (admins root). --off takes every administrator login away, root included. SSH and Portal
certificates are turned on in the same signed version when they are off.

```
hsulab connect machine admins ssh <machine> --accounts <a,b> | --off [flags]
```

### Examples

```
  hsulab connect machine admins ssh gpu1 --accounts alice,bob
  hsulab connect machine admins ssh gpu1 --off
```

### Options

```
      --accounts strings    local accounts administrators may log in as (comma-separated; not root)
  -h, --help[=true|false]   help for ssh
      --off[=true|false]    take every administrator login away, root included
  -y, --yes[=true|false]    do not ask before widening access
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine admins](hsulab_connect_machine_admins.md)	 - Show or change what Portal administrators may do on a machine

