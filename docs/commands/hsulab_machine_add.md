## hsulab machine add

Enroll this computer or a remote machine with HsuLab Connect

```
hsulab machine add [flags]
```

### Options

```
  -h, --help[=true|false]    help for add
      --join-secret string   LAB only: the secret of a signed join token (its administrator signers approve the machine)
      --kind string          PERSONAL or LAB (default "PERSONAL")
      --name string          machine name, a DNS label such as gpu1
      --ssh string           enroll over SSH: user@host (run from your computer)
  -y, --yes[=true|false]     do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab machine](hsulab_machine.md)	 - Enroll and manage machines running hsulabd (HsuLab Connect)

