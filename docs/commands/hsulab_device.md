## hsulab device

Authorize computers to manage your Connect machines

### Synopsis

Let this computer, or another one, manage your HsuLab Connect machines
(讓這台電腦也能管理你的 Connect 機器).

Signing in only proves who you are. Your Connect machines accept only changes signed by
devices you approved, and the Portal can't approve on your behalf, so each computer is
authorized once: 1 · sign in to your account (登入帳號), 2 · authorize this computer (授權這台電腦).

"device link" authorizes this computer: it shows the words of this computer's key and a code,
and opens the approval page in the Portal, where your Passkey (or a computer you already
authorized) approves it. "device approve" approves another computer from this one, after you
compare the words on both screens.

### Options

```
  -h, --help[=true|false]   help for device
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab device approve](hsulab_device_approve.md)	 - Approve a pending device from this computer
* [hsulab device link](hsulab_device_link.md)	 - Authorize this computer to manage your Connect machines
* [hsulab device reset](hsulab_device_reset.md)	 - Reset signing so only this computer signs

