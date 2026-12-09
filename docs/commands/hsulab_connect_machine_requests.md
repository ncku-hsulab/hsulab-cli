## hsulab connect machine requests

Review, approve or deny access requests to your machines

### Synopsis

Access requests are asked by people who want SSH, forwards or VIEW on a machine you own (or, for a lab
machine, that an administrator or a signer may decide). `approve` shows the request and the grant it
would add, asks to confirm, then signs the next policy version with this computer's device key and uploads it.
`deny` only records the answer.

### Options

```
  -h, --help[=true|false]   help for requests
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine](hsulab_connect_machine.md)	 - Machines: list, show, add, access requests and the services they publish
* [hsulab connect machine requests approve](hsulab_connect_machine_requests_approve.md)	 - Approve an access request: review the grant, then sign and upload the policy
* [hsulab connect machine requests deny](hsulab_connect_machine_requests_deny.md)	 - Deny an access request
* [hsulab connect machine requests list](hsulab_connect_machine_requests_list.md)	 - List access requests you can decide (or, with --outgoing, the ones you made)

