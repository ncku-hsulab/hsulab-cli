## hsulab machine add

Enroll this computer or a remote machine with HsuLab Connect

### Synopsis

Enroll this computer, or a remote machine over SSH, with HsuLab Connect.

With no flags it is guided: it signs you in if needed, asks which machine to add, proposes a name, and
sets up the device chain. Installing hsulabd on this computer asks for administrator rights through sudo
(on Windows, run it from an elevated PowerShell).

```
hsulab machine add [flags]
```

### Options

```
      --code[=true|false]    enroll this computer with a code: shows a user code and words to approve on another signed-in device (no sign-in here; needs sudo)
  -h, --help[=true|false]    help for add
      --join-secret string   LAB only: the secret of a signed join token (its administrator signers approve the machine)
      --kind string          PERSONAL or LAB (default "PERSONAL")
      --name string          machine name, a DNS label such as gpu1; derived when omitted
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

