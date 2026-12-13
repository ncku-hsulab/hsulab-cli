## hsulab connect ssh

SSH to HsuLab machines through HsuLab Connect

### Synopsis

Connects ssh and VS Code Remote-SSH to machines as <machine>.hsulab.internal.
Connect 2 requires a running hsulabd and an authorized login account on the target.
Host keys come from the machine's signed host-keys document, so
there is no trust-on-first-use prompt. Logins use a 1-hour HsuLab certificate that ssh gets and
renews by itself.

  hsulab connect ssh setup [machine]    set up this computer and check every machine you can reach (or only one)
  hsulab connect ssh status [machine]   what is set up here and what each machine (or one) still needs
  hsulab connect ssh uninstall          remove the managed block and the files it uses

On Windows, set remote.SSH.useLocalServer to false in VS Code for HsuLab hosts.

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

* [hsulab connect](hsulab_connect.md)	 - Manage and reach machines over HsuLab Connect 2
* [hsulab connect ssh proxy](hsulab_connect_ssh_proxy.md)	 - Connect stdin and stdout to a machine's sshd (ProxyCommand)
* [hsulab connect ssh setup](hsulab_connect_ssh_setup.md)	 - Set up SSH on this computer and check every machine you can reach
* [hsulab connect ssh status](hsulab_connect_ssh_status.md)	 - Show the SSH setup on this computer and what each machine still needs
* [hsulab connect ssh uninstall](hsulab_connect_ssh_uninstall.md)	 - Remove the managed block and the files it uses

