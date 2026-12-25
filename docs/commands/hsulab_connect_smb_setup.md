## hsulab connect smb setup

Sign in to a machine's shared folders and connect them

### Synopsis

Checks that this computer can reach the machine, asks for the account and password there, lists the
folders you can open, connects the ones you choose, and connects them again at login. On macOS a folder
that was lost comes back within a minute.

Run it again at any time: it keeps what works, repairs the rest, and adds the folders you name.

```
hsulab connect smb setup <machine> [folder...] [flags]
```

### Examples

```
  hsulab connect smb setup nas
  hsulab connect smb setup nas projects
  hsulab connect smb setup nas home --username alice --password-stdin < password.txt
```

### Options

```
  -h, --help[=true|false]             help for setup
      --once[=true|false]             connect now, but not at login
      --password-stdin[=true|false]   read the password from standard input
      --username string               account on that machine, or DOMAIN\account
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect smb](hsulab_connect_smb.md)	 - Connect shared folders (SMB) of a machine to this computer

