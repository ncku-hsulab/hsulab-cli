## hsulab machine reset-lock

Re-pin this machine to your new device chain after a chain reset (sudo)

### Synopsis

Run on the machine after your device chain was reset on HsuLab Connect. The machine's own key signs
the next policy version with your new chain as the only signer, and this computer's device key links the
machine into that chain. Both are sent to HsuLab Connect. The command shows the machine words and the
signer-chain words first, and asks for confirmation.

It runs as your normal user: it needs a sign-in made within the last five minutes (hsulab auth login). Only the
machine-key signature runs with sudo, which asks for the password.

```
hsulab machine reset-lock [flags]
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

* [hsulab machine](hsulab_machine.md)	 - Enroll and manage machines running hsulabd (HsuLab Connect)

