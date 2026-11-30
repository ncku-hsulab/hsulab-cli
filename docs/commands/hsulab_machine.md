## hsulab machine

Enroll and manage machines running hsulabd (HsuLab Connect)

### Synopsis

A machine is a computer or server enrolled with HsuLab Connect. Its hsulabd daemon
holds the machine key; Connect stores only the public key and the signed policy.

Enroll over SSH from your computer (preferred): `hsulab machine add --ssh user@host`.
On the machine itself, without SSH: `sudo hsulab machine add` (device code and QR).
未指定 --name 時，機器名稱取自電腦名稱（--ssh 則取遠端主機名稱）；互動模式下可以確認或修改。

### Options

```
  -h, --help[=true|false]   help for machine
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line
* [hsulab machine accounts](hsulab_machine_accounts.md)	 - Local accounts hsulabd created on a shared machine
* [hsulab machine add](hsulab_machine_add.md)	 - Enroll this computer or a remote machine with HsuLab Connect
* [hsulab machine join-token](hsulab_machine_join-token.md)	 - Create a join token for bulk lab enrollment (signed by your device key)
* [hsulab machine list](hsulab_machine_list.md)	 - List machines you own or that are shared with you
* [hsulab machine remove](hsulab_machine_remove.md)	 - Remove a machine and revoke everything it granted
* [hsulab machine rename](hsulab_machine_rename.md)	 - Rename a machine (not available yet)
* [hsulab machine requests](hsulab_machine_requests.md)	 - Review, approve or deny access requests to your machines
* [hsulab machine reset-lock](hsulab_machine_reset-lock.md)	 - Re-pin this machine to your new device chain after a chain reset (sudo)
* [hsulab machine show](hsulab_machine_show.md)	 - Show a machine's hardware, services and grants

