## hsulab ssh

SSH to HsuLab machines through HsuLab Connect

### Synopsis

Connects ssh and VS Code Remote-SSH to machines as <machine>.ssh.hsulab.internal. The
connection goes through hsulabd when it runs, or directly to the relay with this computer's device
key otherwise. Host keys come from the machine's signed host-keys document, so there is no
trust-on-first-use prompt.

  hsulab ssh setup       write the managed block to ~/.ssh/config (idempotent)
  hsulab ssh status      show what is set up here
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
* [hsulab ssh setup](hsulab_ssh_setup.md)	 - Write the managed block to ~/.ssh/config
* [hsulab ssh status](hsulab_ssh_status.md)	 - Show the SSH setup on this computer
* [hsulab ssh uninstall](hsulab_ssh_uninstall.md)	 - Remove the managed block and the files it uses

