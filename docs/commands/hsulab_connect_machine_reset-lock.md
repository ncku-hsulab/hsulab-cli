## hsulab connect machine reset-lock

Re-pin this machine after you reset signing

### Synopsis

Run on the machine after you reset signing on HsuLab Connect. The machine's own key signs
the next policy version with your new chain as the only signer, and this computer's device key links the
machine into that chain. Both are sent to HsuLab Connect. The command shows the machine words and the
signer-chain words first, and asks for confirmation.

Run it as your normal user, without sudo: it needs your sign-in made within the last five minutes (hsulab auth
login). Only the machine-key signature runs as root; the command asks sudo for it, which asks for the password.
Started with sudo anyway, it runs as the person who ran sudo and keeps only that step as root.

```
hsulab connect machine reset-lock [flags]
```

### Options

```
  -h, --help[=true|false]   help for reset-lock
  -y, --yes[=true|false]    confirm without asking
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

