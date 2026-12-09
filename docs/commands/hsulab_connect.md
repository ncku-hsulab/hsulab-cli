## hsulab connect

Reach HsuLab machines through local forwards (HsuLab Connect)

### Synopsis

HsuLab Connect in one place: machines, the services they publish, SSH, and a read-only doctor.

Machines:
  hsulab connect machine list                     machines you own or that are shared with you, SSH-only ones too
  hsulab connect machine show gpu1
  hsulab connect machine add                      enroll this computer (PERSONAL by default)
  hsulab connect machine requests                 review access requests
  hsulab connect machine service list gpu1        what gpu1 publishes; add, update and remove sign its policy

Services you can use, mounted on this computer as <service>.<machine>.hsulab.internal (hsulabd must run):
  hsulab connect service list [gpu1]              published services you can use
  hsulab connect service mount jupyter.gpu1       mount one here
  hsulab connect service unmount jupyter.gpu1     stop mounting it here
  hsulab connect status                           what is mounted here and whether it listens

SSH and diagnosis:
  hsulab connect ssh status [gpu1]                what still stops an SSH login
  hsulab connect ssh setup [gpu1]                 set up SSH on this computer
  hsulab connect doctor [gpu1]                    read-only: where the relay, the tunnel or sshd stops

More:
  hsulab connect port gpu1 5432                   owner: open any port of gpu1 here for a while
  hsulab connect sync                             manual refresh: ask hsulabd to re-read HsuLab Connect
  hsulab connect trust gpu1                       after you reinstalled gpu1: trust its new encryption key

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
* [hsulab connect doctor](hsulab_connect_doctor.md)	 - Find where a connection to the relay, a machine or its sshd stops (read-only)
* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd
* [hsulab connect port](hsulab_connect_port.md)	 - Owner: open any port of a machine for a while
* [hsulab connect service](hsulab_connect_service.md)	 - Published services you can use, and their mounts on this computer
* [hsulab connect ssh](hsulab_connect_ssh.md)	 - SSH to HsuLab machines through HsuLab Connect
* [hsulab connect status](hsulab_connect_status.md)	 - Show what is mounted on this computer
* [hsulab connect sync](hsulab_connect_sync.md)	 - Refresh the mounts from HsuLab Connect now
* [hsulab connect trust](hsulab_connect_trust.md)	 - Trust a machine's new encryption key after you reinstalled it

