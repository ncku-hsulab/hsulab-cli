## hsulab machine accounts

Local accounts hsulabd created on a shared machine

### Synopsis

Lists the accounts hsulabd created on a shared machine, and removes one with a signed
removal: the command shows the home directory size, asks to confirm, signs hsulab.account-removal/1
with this computer's device key and sends it to HsuLab Connect. hsulabd deletes only accounts its
ledger records.

### Options

```
  -h, --help[=true|false]   help for accounts
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab machine](hsulab_machine.md)	 - Enroll and manage machines running hsulabd (HsuLab Connect)
* [hsulab machine accounts list](hsulab_machine_accounts_list.md)	 - List the local accounts hsulabd created on a machine
* [hsulab machine accounts remove](hsulab_machine_accounts_remove.md)	 - Remove a local account with a signed removal

