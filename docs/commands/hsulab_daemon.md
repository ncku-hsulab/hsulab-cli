## hsulab daemon

Install and inspect the hsulabd machine service

### Synopsis

hsulabd is the machine daemon of HsuLab Connect. It runs as a system service (launchd on
macOS, systemd on Linux, a Windows service) and keeps one connection to the relay. Installing it
needs administrator rights: Unix asks for sudo, Windows needs an elevated PowerShell.

The daemon's key and policy live in /var/lib/hsulabd (macOS and Linux) or ProgramData\\hsulabd
(Windows) and are root-only. The local API accepts only the owner's account and administrators.

### Options

```
  -h, --help[=true|false]   help for daemon
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab daemon genesis](hsulab_daemon_genesis.md)	 - Pin the enrolling signers and accept the first machine policy
* [hsulab daemon handoff](hsulab_daemon_handoff.md)	 - Transfer local daemon access in place (administrator, interactive)
* [hsulab daemon identity](hsulab_daemon_identity.md)	 - Print the machine's public keys (used by machine add --ssh)
* [hsulab daemon install](hsulab_daemon_install.md)	 - Install hsulabd as a system service and start it
* [hsulab daemon log-level](hsulab_daemon_log-level.md)	 - Set how much hsulabd writes to its log, then restart it
* [hsulab daemon status](hsulab_daemon_status.md)	 - Show whether hsulabd is running and connected
* [hsulab daemon uninstall](hsulab_daemon_uninstall.md)	 - Stop and remove the hsulabd service

