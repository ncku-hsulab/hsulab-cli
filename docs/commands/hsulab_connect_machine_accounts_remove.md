## hsulab connect machine accounts remove

Remove a local account with a signed removal

### Synopsis

Removes a local account that hsulabd created, and its home directory unless --keep-home is
given. Undo is not possible: the account and its files are deleted on the machine.

```
hsulab connect machine accounts remove <machine> <account> [flags]
```

### Options

```
  -h, --help[=true|false]        help for remove
      --keep-home[=true|false]   delete the account but keep its home directory
  -y, --yes[=true|false]         confirm without asking
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine accounts](hsulab_connect_machine_accounts.md)	 - Local accounts hsulabd created on a shared machine

