## hsulab connect smb uninstall

Disconnect a machine's folders and forget the password

### Synopsis

Disconnects the folders that setup connected, stops connecting them at login and deletes the password
setup stored. Files on the machine, and folders or passwords you added yourself, stay.

```
hsulab connect smb uninstall <machine> [flags]
```

### Examples

```
  hsulab connect smb uninstall nas
```

### Options

```
  -h, --help[=true|false]   help for uninstall
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect smb](hsulab_connect_smb.md)	 - Connect shared folders (SMB) of a machine to this computer

