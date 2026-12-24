## hsulab connect machine requests approve

Approve an access request: review the grant, then sign and upload the policy

### Synopsis

Shows who asks, the machine, the permissions, the SSH accounts and the end of the grant, and the grant
words to compare with the requester's screen. After you confirm, the next policy version is signed with this
computer's device key (it must be a signer of the machine) and uploaded. Connect rejects anything that does not
add exactly the requested grant. A request for SSH is approved in Portal: the command prints its page.

```
hsulab connect machine requests approve <request-id> [flags]
```

### Options

```
  -h, --help[=true|false]   help for approve
  -y, --yes[=true|false]    approve without asking
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab connect machine requests](hsulab_connect_machine_requests.md)	 - Review, approve or deny access requests to your machines

