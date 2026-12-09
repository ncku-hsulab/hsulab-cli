## hsulab connect machine admins root

Let Portal administrators log in as root

### Synopsis

With root on, every current Portal administrator may log in as root over Connect SSH and can
operate the whole machine. It needs the machine's sshd to allow root logins (PermitRootLogin), as
hsulabd reports it; hsulabd never changes that setting. Off ends administrators' root sessions and
keeps their other accounts.

```
hsulab connect machine admins root <machine> on|off [flags]
```

### Examples

```
  hsulab connect machine admins root gpu1 on
  hsulab connect machine admins root gpu1 off
```

### Options

```
  -h, --help[=true|false]   help for root
  -y, --yes[=true|false]    do not ask before widening access
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine admins](hsulab_connect_machine_admins.md)	 - Show or change what Portal administrators may do on a machine

