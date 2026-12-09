## hsulab connect ssh setup

Set up SSH on this computer and check every machine you can reach

### Synopsis

Writes the managed block to ~/.ssh/config (idempotent; the rest of the file keeps its meaning),
creates this computer's SSH key, signs you in when needed, and checks every machine you can reach:
online, SSH on, your access, its signed host keys, your 1-hour certificate and the account you log
in as. It fixes what it can and says what to do for the rest.

With a machine, only that machine is checked and fixed: no other machine is listed, asked for a
certificate or contacted.

```
hsulab connect ssh setup [machine] [flags]
```

### Examples

```
  hsulab connect ssh setup
  hsulab connect ssh setup gpu1
```

### Options

```
  -h, --help[=true|false]   help for setup
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect ssh](hsulab_connect_ssh.md)	 - SSH to HsuLab machines through HsuLab Connect

