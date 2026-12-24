## hsulab connect

Manage and reach machines over HsuLab Connect 2

### Synopsis

Use machine names and ports with a running hsulabd on both computers.

  hsulab connect machine list                    list machines
  hsulab connect machine mesh gpu1               review the proposed access policy
  hsulab connect machine mesh gpu1 --sign        confirm and sign the policy
  hsulab connect service list                    list the services you can use
  hsulab connect open gpu1                       open one of them
  hsulab connect smb setup nas                   connect a machine's shared folders
  hsulab connect dial gpu1.hsulab.internal 5432  connect stdin and stdout to a TCP service
  hsulab connect ssh setup gpu1                  configure SSH for a permitted account

Public URLs and their visitor access are managed separately.

### Options

```
  -h, --help[=true|false]   help for connect
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal and website from the command line
* [hsulab connect dial](hsulab_connect_dial.md)	 - Connect stdin and stdout to a TCP port on a Connect machine
* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd
* [hsulab connect open](hsulab_connect_open.md)	 - Open a service of a machine
* [hsulab connect service](hsulab_connect_service.md)	 - Services you can use
* [hsulab connect smb](hsulab_connect_smb.md)	 - Connect shared folders (SMB) of a machine to this computer
* [hsulab connect ssh](hsulab_connect_ssh.md)	 - SSH to HsuLab machines through HsuLab Connect

