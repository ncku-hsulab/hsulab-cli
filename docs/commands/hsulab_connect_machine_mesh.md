## hsulab connect machine mesh

Review Connect 2 access without signing

```
hsulab connect machine mesh <machine> [flags]
```

### Options

```
      --clear-owner-ssh[=true|false]    Remove SSH logins for your other personal machines and keep network access
      --group stringArray               Set access for one machine group by UUID. Requires --group-port.
      --group-port stringArray          Replace the group's ports. Repeat TCP:8080 or UDP:8000-8010, or use all for all TCP/UDP ports and ping. SSH logins stay separate.
  -h, --help[=true|false]               help for mesh
      --no-owner-access[=true|false]    Remove grants for the owner's other machines from the proposed policy
      --owner-ssh-account stringArray   Replace SSH logins for your other personal machines (repeat or comma-separate)
      --remove-group stringArray        Remove all grants for this group UUID from this machine
      --sign[=true|false]               Review, confirm and sign this version
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

