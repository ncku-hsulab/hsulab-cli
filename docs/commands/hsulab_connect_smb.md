## hsulab connect smb

Connect shared folders (SMB) of a machine to this computer

### Synopsis

Connects the shared folders of any machine that shares SMB (TCP 445) with you.

  hsulab connect smb setup nas            sign in, choose folders and connect them
  hsulab connect smb status               what is connected, and what stops the rest
  hsulab connect smb uninstall nas        disconnect and forget the password

The password is kept where the system keeps such passwords: Keychain on macOS, the desktop's password
store or a root-only file on Linux, Credential Manager on Windows.

### Options

```
  -h, --help[=true|false]   help for smb
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect](hsulab_connect.md)	 - Manage and reach machines over HsuLab Connect 2
* [hsulab connect smb setup](hsulab_connect_smb_setup.md)	 - Sign in to a machine's shared folders and connect them
* [hsulab connect smb status](hsulab_connect_smb_status.md)	 - Show the connected folders and what stops the rest
* [hsulab connect smb uninstall](hsulab_connect_smb_uninstall.md)	 - Disconnect a machine's folders and forget the password

