## hsulab connect machine add

Enroll this computer or a remote machine with HsuLab Connect

### Synopsis

Enroll this computer, or a remote machine over SSH, with HsuLab Connect.

With no flags it is guided: it asks which machine to add and proposes a name. If this computer can't
manage your Connect machines yet, it first takes two steps: 1 · sign in to your account (登入帳號),
2 · authorize this computer (授權這台電腦). Signing in only proves who you are; machines accept only
changes signed by devices you approved, and the Portal can't approve on your behalf, so each
computer does this once. Installing hsulabd on this computer asks for administrator rights through sudo
(on Windows, run it from an elevated PowerShell).

Run it in a terminal: a person signs in, approves and types the sudo password.

```
hsulab connect machine add [flags]
```

### Examples

```
  hsulab connect machine add
  hsulab connect machine add --name gpu1 --ssh user@host
  hsulab connect machine add --code
```

### Options

```
      --code[=true|false]       enroll this computer with a code: shows a user code and words to approve on another signed-in device (no sign-in here; needs sudo)
  -h, --help[=true|false]       help for add
      --join-secret string      LAB only: the secret of a signed join token (its administrator signers approve the machine)
      --kind string             PERSONAL or LAB (default "PERSONAL")
      --name string             machine name, a DNS label such as gpu1; derived when omitted
      --no-ssh[=true|false]     join with --personal without granting inbound SSH
      --personal[=true|false]   set up this personal computer and its SSH client, allowing your other personal machines to SSH as this OS user on Linux/macOS
      --ssh string              enroll over SSH: user@host (run from your computer)
  -y, --yes[=true|false]        do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd

