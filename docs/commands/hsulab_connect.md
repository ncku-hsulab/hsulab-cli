## hsulab connect

Reach HsuLab machines through local forwards (HsuLab Connect)

### Synopsis

Machines and services you can reach are mounted on this computer under names such as
jupyter.gpu1.hsulab.internal. hsulabd must be running. Each service keeps its loopback address,
so the same port works for every service.

  hsulab connect list                 what you can reach (from HsuLab Connect)
  hsulab connect status               what is mounted here and whether it listens
  hsulab connect off jupyter.gpu1     stop mounting one service on this computer
  hsulab connect on  jupyter.gpu1     mount it again
  hsulab connect port gpu1 5432       owner: open any port of gpu1 here for a while
  hsulab connect sync                 manual refresh: ask hsulabd to re-read HsuLab Connect
  hsulab connect trust gpu1           after you reinstalled gpu1: trust its new encryption key
  hsulab connect doctor [gpu1]        read-only: where a connection to the relay, gpu1 or its sshd stops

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
* [hsulab connect list](hsulab_connect_list.md)	 - List machines and services you can reach
* [hsulab connect off](hsulab_connect_off.md)	 - Stop mounting one service on this computer
* [hsulab connect on](hsulab_connect_on.md)	 - Mount a service on this computer again
* [hsulab connect port](hsulab_connect_port.md)	 - Owner: open any port of a machine for a while
* [hsulab connect status](hsulab_connect_status.md)	 - Show what is mounted on this computer
* [hsulab connect sync](hsulab_connect_sync.md)	 - Refresh the mounts from HsuLab Connect now
* [hsulab connect trust](hsulab_connect_trust.md)	 - Trust a machine's new encryption key after you reinstalled it

