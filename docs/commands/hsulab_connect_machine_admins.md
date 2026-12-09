## hsulab connect machine admins

Let Portal administrators log in to a lab machine

### Synopsis

A lab machine belongs to the lab, not to the person who added it. This sets what every current
Portal administrator may do on it: log in over Connect SSH as the given local accounts (with an 1-hour
Portal certificate), and with --tunnel reach its published services. People who stop being
administrators lose it at once. It signs a new policy version with this computer's device key.

Without flags it shows the current setting.

```
hsulab connect machine admins <machine> [--ssh root] [--tunnel] | --off [flags]
```

### Examples

```
  hsulab connect machine admins pve --ssh root
  hsulab connect machine admins pve --off
```

### Options

```
  -h, --help[=true|false]     help for admins
      --off[=true|false]      take administrator access away
      --ssh strings           local accounts administrators may log in as (comma-separated), e.g. root
      --tunnel[=true|false]   also let administrators reach the machine's published services
  -y, --yes[=true|false]      do not ask before widening access
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

