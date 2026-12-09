## hsulab connect machine remove

Remove a machine and revoke everything it granted

### Synopsis

Shows what the removal affects (routes, grants, local accounts the daemon created) and asks
you to type the machine name. Local accounts and home directories are listed but never deleted
by this command; hsulabd removes them only through a signed instruction.

```
hsulab connect machine remove <machine> [flags]
```

### Options

```
  -h, --help[=true|false]   help for remove
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

