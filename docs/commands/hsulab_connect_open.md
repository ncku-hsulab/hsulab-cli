## hsulab connect open

Open a service of a machine

### Synopsis

Opens a service the way its type is used: a web page in the browser, SSH in this terminal, shared folders in
the file manager, Remote Desktop and VNC in their own programs. For the rest it prints the address.

Name the service by name, type or port. Without one it opens the only service, or asks which.

```
hsulab connect open <machine> [service] [flags]
```

### Examples

```
  hsulab connect open gpu1
  hsulab connect open gpu1 jupyter
  hsulab connect open nas smb
  hsulab connect open gpu1 8080
```

### Options

```
  -h, --help[=true|false]   help for open
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Manage and reach machines over HsuLab Connect 2

