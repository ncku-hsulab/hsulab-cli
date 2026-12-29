## hsulab connect

Manage and reach machines over HsuLab Connect 2

### Synopsis

Machines on the lab's private network, by name and port. Both computers need a running hsulabd.

  hsulab connect machine add --personal          trusted computer: login, Mesh and SSH
  hsulab connect machine add --code              enroll without leaving a new CLI login
  hsulab connect machine list                    list machines
  hsulab connect network                         inspect visible Mesh ACLs
  hsulab connect ssh status gpu1                 check local and destination login settings
  ssh alice@gpu1.hsulab.internal                 use the destination OS login
  hsulab connect machine personal gpu1 --account alice  preview owner SSH and Mesh together
  hsulab connect machine mesh gpu1               review who may connect to gpu1
  hsulab connect machine mesh gpu1 --sign        change it: a person confirms and signs
  hsulab connect service list                    list the services you can use
  hsulab connect open gpu1                       open one of them
  hsulab connect smb setup nas                   connect a machine's shared folders
  hsulab connect dial gpu1.hsulab.internal 5432  connect stdin and stdout to a TCP service
  hsulab connect ssh setup gpu1                  configure SSH for a permitted account

Three commands are about "services":
  hsulab connect service list            services you can use, with their addresses (read-only)
  hsulab connect machine service ...     what one machine publishes on the private network
  hsulab service 8080                    a public or lab-network URL for a port on this computer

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

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab connect dial](hsulab_connect_dial.md)	 - Connect stdin and stdout to a TCP port on a Connect machine
* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd
* [hsulab connect network](hsulab_connect_network.md)	 - Show visible Mesh sources, destinations and allowed ports
* [hsulab connect open](hsulab_connect_open.md)	 - Open a service of a machine
* [hsulab connect service](hsulab_connect_service.md)	 - List the services you can use
* [hsulab connect smb](hsulab_connect_smb.md)	 - Connect shared folders (SMB) of a machine to this computer
* [hsulab connect ssh](hsulab_connect_ssh.md)	 - SSH to HsuLab machines through HsuLab Connect

