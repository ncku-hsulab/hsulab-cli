## hsulab connect machine personal

Connect your personal machines using your authorized device

### Synopsis

Preview access from all your other personal machines, including future ones.
An account enables SSH and HsuLab certificates and maps your HsuLab identity to that
existing local login. On an unshared personal machine this also enables the web terminal.
Use --replace-account OLD with --account NEW to remove an obsolete owner login.
Ports are private Mesh access. Existing grants stay in place,
including an existing all-ports grant. Use --apply to sign changes without a prompt.
With --account --apply, repair the SSH client on this enrolled computer too.
The target must be your personal machine. A submitted policy may still be pending on the daemon.

```
hsulab connect machine personal <machine> [flags]
```

### Examples

```
  hsulab connect machine personal gpu1 --account alice --port TCP:8888
  hsulab connect machine personal gpu1 --account alice --port TCP:8888 --apply
```

### Options

```
      --account strings          add an existing local SSH login for the owner (repeatable)
      --apply[=true|false]       sign and submit the owner changes with this authorized device
  -h, --help[=true|false]        help for personal
      --port stringArray         add one private service port, e.g. TCP:8888 or UDP:5000 (repeatable)
      --replace-account string   replace this previous owner login with --account, preserving other logins
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

