## hsulab connect machine admins

Show or change what Portal administrators may do on a machine

### Synopsis

What every current Portal administrator may do on a machine: log in over Connect SSH as the
accounts you allow, log in as root, and reach its published services. Each is off until you turn it
on, and each change signs a new policy version with this computer's device key. It has no expiry: it
lasts until you turn it off. Administrators log in with a fresh Passkey, and every login is in the
machine's activity log. The machine stays yours.

  hsulab connect machine admins gpu1                          show the four controls
  hsulab connect machine admins ssh gpu1 --accounts alice     administrators may log in as alice
  hsulab connect machine admins root gpu1 on                  also as root
  hsulab connect machine admins forward gpu1 on               and reach the published services
  hsulab connect machine admins ssh gpu1 --off                no administrator logins (root included)

```
hsulab connect machine admins <machine> [flags]
```

### Options

```
  -h, --help[=true|false]   help for admins
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd
* [hsulab connect machine admins forward](hsulab_connect_machine_admins_forward.md)	 - Let Portal administrators reach the machine's published services
* [hsulab connect machine admins root](hsulab_connect_machine_admins_root.md)	 - Let Portal administrators log in as root
* [hsulab connect machine admins ssh](hsulab_connect_machine_admins_ssh.md)	 - Let Portal administrators log in over Connect SSH as the given accounts

