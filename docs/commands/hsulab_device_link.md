## hsulab device link

Authorize this computer to manage your Connect machines

### Synopsis

Authorize this computer in two steps: 1 · sign in to your account (登入帳號) when needed,
2 · authorize this computer (授權這台電腦). It shows the words of this computer's key and a code,
opens the approval page in the Portal and waits until you approve with your Passkey or a
computer you already authorized.

Signing in only proves who you are; your Connect machines accept only changes signed by devices
you approved, and the Portal can't approve on your behalf. Each computer does this once.

```
hsulab device link [flags]
```

### Examples

```
  hsulab device link
  hsulab device link --no-browser
```

### Options

```
      --device-name string        name shown in your signed devices (default: this host name)
  -h, --help[=true|false]         help for link
      --no-browser[=true|false]   print the signing link instead of opening a browser
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab device](hsulab_device.md)	 - Authorize computers to manage your Connect machines

