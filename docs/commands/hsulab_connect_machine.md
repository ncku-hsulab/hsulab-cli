## hsulab connect machine

Enroll and manage machines running hsulabd

### Synopsis

A machine is a computer or server enrolled with HsuLab Connect. Its hsulabd daemon holds the machine
key; Connect stores only the public key and the signed policy.

  hsulab connect machine list                    machines you own or that are shared with you, SSH-only ones too
  hsulab connect machine show gpu1
  hsulab connect machine add                     enroll this computer (PERSONAL unless --kind LAB; asks for sudo)
  hsulab connect machine add --ssh user@host     enroll a remote machine over SSH
  hsulab connect machine requests list           access requests you can decide
  hsulab connect machine mesh gpu1               who may connect to gpu1; --sign changes it
  hsulab connect machine service list gpu1       what gpu1 publishes (change it with add, update, remove)
  hsulab connect machine admins gpu1             what Portal administrators may do on gpu1 (SSH, root, services)

<machine> is a name from the list, or its ID. Public URLs are separate: hsulab service, hsulab route.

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

* [hsulab connect](hsulab_connect.md)	 - Manage and reach machines over HsuLab Connect 2
* [hsulab connect machine accounts](hsulab_connect_machine_accounts.md)	 - Local accounts hsulabd created on a shared machine
* [hsulab connect machine add](hsulab_connect_machine_add.md)	 - Enroll this computer or a remote machine with HsuLab Connect
* [hsulab connect machine admins](hsulab_connect_machine_admins.md)	 - Show or change what Portal administrators may do on a machine
* [hsulab connect machine handover](hsulab_connect_machine_handover.md)	 - Hand a machine to another person or to the lab
* [hsulab connect machine join-token](hsulab_connect_machine_join-token.md)	 - Create a join token for bulk lab enrollment (signed by your device key)
* [hsulab connect machine list](hsulab_connect_machine_list.md)	 - List machines you own or that are shared with you
* [hsulab connect machine mesh](hsulab_connect_machine_mesh.md)	 - Review or change who may connect to a machine; nothing changes without --sign
* [hsulab connect machine personal](hsulab_connect_machine_personal.md)	 - Connect your personal machines using your authorized device
* [hsulab connect machine remove](hsulab_connect_machine_remove.md)	 - Remove a machine and revoke everything it granted
* [hsulab connect machine requests](hsulab_connect_machine_requests.md)	 - Review, approve or deny access requests to your machines
* [hsulab connect machine reset-lock](hsulab_connect_machine_reset-lock.md)	 - Re-pin this machine after you reset signing
* [hsulab connect machine service](hsulab_connect_machine_service.md)	 - List and change the services a machine publishes
* [hsulab connect machine show](hsulab_connect_machine_show.md)	 - Show a machine's hardware, services and grants

