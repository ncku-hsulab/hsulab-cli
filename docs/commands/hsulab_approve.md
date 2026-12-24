## hsulab approve

Approve a signature your browser asked for

### Synopsis

Approve, with this computer's device key, a change that your browser could not sign itself (for example
a lab computer with no Passkey). Without an ID it lists the open requests, or opens the only one. The request's
six words are shown first: compare them with the screen that asked, then confirm. --deny refuses it.

```
hsulab approve [request-id] [flags]
```

### Examples

```
  hsulab approve
  hsulab approve 7d1f4c52
```

### Options

```
      --deny[=true|false]   refuse the request instead
  -h, --help[=true|false]   help for approve
      --yes[=true|false]    approve without asking (the words are still printed)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line

