## hsulab connect machine mesh

Review or change who may connect to a machine; nothing changes without --sign

### Synopsis

Prints the machine's next access policy: every grant, with your flags applied. This is a draft. Nothing
changes until the same command runs with --sign in a terminal, where a person reviews and confirms it.
There is no --yes: a signature always needs a person.

Flags that end in -port or -account replace the whole list; --add-gateway-port adds to it. Grants you
do not name stay as they are.

Who a grant is for:
  --role           everyone with a Portal role, by name or UUID
  --group          the machines in a machine group, by UUID
  --owner-ssh-account, --no-owner-access   your own other personal machines
  --gateway-port   the gateway, for public URLs of this machine's HTTP services
  --terminal-account   the web terminal

```
hsulab connect machine mesh <machine> [flags]
```

### Examples

```
  hsulab connect machine mesh gpu1
  hsulab connect machine mesh gpu1 --role Member --role-port TCP:445
  hsulab connect machine mesh gpu1 --role Member --role-port TCP:445 --sign
  hsulab connect machine mesh gpu1 --add-gateway-port 8080 --sign
  hsulab connect machine mesh gpu1 --owner-ssh-account alice --sign
  hsulab connect machine mesh gpu1 --remove-role Member --sign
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

