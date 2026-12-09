## hsulab connect ssh status

Show the SSH setup on this computer and what each machine still needs

### Synopsis

Reports the managed block, the key and certificates on this computer and, for every machine you can
reach with SSH, what still stops a login. It changes nothing. With a machine, only that machine is
checked.

```
hsulab connect ssh status [machine] [flags]
```

### Examples

```
  hsulab connect ssh status
  hsulab connect ssh status gpu1
```

### Options

```
  -h, --help[=true|false]   help for status
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect ssh](hsulab_connect_ssh.md)	 - SSH to HsuLab machines through HsuLab Connect

