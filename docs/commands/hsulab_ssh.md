## hsulab ssh

SSH to HsuLab machines through HsuLab Connect

### Synopsis

Connects ssh and VS Code Remote-SSH to machines as <machine>.ssh.hsulab.internal. The
connection goes to the relay with this computer's device key, and the HsuLab certificate is bound
to that key; a computer without a device key goes through its hsulabd, and a login to the computer
you are on goes to its own sshd. Host keys come from the machine's signed host-keys document, so
there is no trust-on-first-use prompt. Logins use a 1-hour HsuLab certificate that ssh gets and
renews by itself.

  hsulab ssh setup [machine]    set up this computer and check every machine you can reach (or only one)
  hsulab ssh status [machine]   show what is set up here and what each machine (or one) still needs
  hsulab ssh uninstall   remove the managed block and the files it uses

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

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line
* [hsulab ssh proxy](hsulab_ssh_proxy.md)	 - Connect stdin and stdout to a machine's sshd (ProxyCommand)
* [hsulab ssh setup](hsulab_ssh_setup.md)	 - Set up SSH on this computer and check every machine you can reach
* [hsulab ssh status](hsulab_ssh_status.md)	 - Show the SSH setup on this computer and what each machine still needs
* [hsulab ssh uninstall](hsulab_ssh_uninstall.md)	 - Remove the managed block and the files it uses

