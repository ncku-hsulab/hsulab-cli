## hsulab connect machine admins forward

Let Portal administrators reach the machine's published services

### Synopsis

With forward on, every current Portal administrator may reach the services the machine
publishes. It gives no SSH, and SSH gives no services.

```
hsulab connect machine admins forward <machine> on|off [flags]
```

### Examples

```
  hsulab connect machine admins forward gpu1 on
  hsulab connect machine admins forward gpu1 off
```

### Options

```
  -h, --help[=true|false]   help for forward
  -y, --yes[=true|false]    do not ask before widening access
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine admins](hsulab_connect_machine_admins.md)	 - Show or change what Portal administrators may do on a machine

