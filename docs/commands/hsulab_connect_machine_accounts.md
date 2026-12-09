## hsulab connect machine accounts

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

* [hsulab connect machine](hsulab_connect_machine.md)	 - Enroll and manage machines running hsulabd
* [hsulab connect machine accounts list](hsulab_connect_machine_accounts_list.md)	 - List the local accounts hsulabd created on a machine
* [hsulab connect machine accounts remove](hsulab_connect_machine_accounts_remove.md)	 - Remove a local account with a signed removal

