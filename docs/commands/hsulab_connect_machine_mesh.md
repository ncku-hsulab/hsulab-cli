## hsulab connect machine mesh

Review Connect 2 access without signing

```
hsulab connect machine mesh <machine> [flags]
```

### Options

```
      --add-gateway-port stringArray    Add one HTTP service port to the gateway ports and keep the others. Repeat for more.
      --clear-gateway[=true|false]      Remove gateway access to this machine. External URLs will stop working.
      --clear-owner-ssh[=true|false]    Remove SSH logins for your other personal machines and keep network access
      --clear-terminal[=true|false]     Remove all web terminal access to this machine. Other SSH access stays unchanged.
      --gateway-port stringArray        Replace gateway ports. Repeat for each HTTP service port that allows external URLs. This creates no URL.
      --group stringArray               Grant a group UUID access on this machine. Without --group-port, new grants allow all TCP/UDP ports and ping. Existing grants stay unchanged. Sign each machine separately.
      --group-port stringArray          Replace the group's ports. Repeat TCP:8080 or UDP:8000-8010, or use all for all TCP/UDP ports and ping. SSH logins stay separate.
  -h, --help[=true|false]               help for mesh
      --no-idle-expiry[=true|false]     Keep the role's access until it is removed, instead of ending it after 30 days without use
      --no-owner-access[=true|false]    Remove grants for the owner's other machines from the proposed policy
      --owner-ssh-account stringArray   Replace SSH logins for your other personal machines (repeat or comma-separate)
      --remove-group stringArray        Remove all grants for this group UUID from this machine
      --remove-role string              Remove all grants for this role from this machine
      --role string                     Let everyone with this Portal role connect, by role name or UUID (for example Member). Needs --role-port.
      --role-port stringArray           Replace the role's ports. Repeat TCP:445 or UDP:8000-8010, or use all for all TCP/UDP ports and ping. SSH logins stay separate.
      --sign[=true|false]               Review, confirm and sign this version
      --terminal-account stringArray    Replace web terminal logins. Repeat for each SSH account already authorized on the machine. Connect verifies access on submission.
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

