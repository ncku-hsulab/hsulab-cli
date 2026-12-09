## hsulab connect ssh

SSH setup and checks, as hsulab ssh

### Synopsis

The same as `hsulab ssh status` and `hsulab ssh setup`. With a machine, only that machine is checked:

  hsulab connect ssh status [machine]   what still stops a login (changes nothing)
  hsulab connect ssh setup [machine]    set up this computer and fix what it can

The rest of the SSH commands (uninstall, and the proxy ssh runs) stay under `hsulab ssh`.

### Options

```
  -h, --help[=true|false]   help for ssh
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Reach HsuLab machines through local forwards (HsuLab Connect)
* [hsulab connect ssh setup](hsulab_connect_ssh_setup.md)	 - Set up SSH on this computer and check every machine you can reach
* [hsulab connect ssh status](hsulab_connect_ssh_status.md)	 - Show the SSH setup on this computer and what each machine still needs

