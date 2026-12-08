## hsulab auth login

Sign in through the Portal

### Synopsis

Sign in through the Portal's single sign-on.

On a desktop the CLI opens the Portal in your browser and receives the result on a
local loopback address. On a server without a browser (SSH sessions are detected
automatically, or pass --device) it prints a link and a code: open the link on any
device, sign in, check the device details and approve. With --device on a desktop the
link also opens in the local browser, with the code filled in.

The sign-in appears in the Portal under your signed-in devices as "HsuLab CLI" and can
be revoked there. It has the same permissions as your account in the web interface.

Signing in is step 1 (登入帳號). To manage your HsuLab Connect machines, this computer also
needs step 2, authorize this computer (授權這台電腦): signing in only proves who you are, your
machines accept only changes signed by devices you approved, and the Portal can't approve on
your behalf. The browser continues to that approval right after sign-in; each computer does it
once.

```
hsulab auth login [flags]
```

### Examples

```
  hsulab auth login
  hsulab auth login --device
  hsulab auth login --scope connect
  hsulab auth login --portal http://localhost:5173
```

### Options

```
      --device[=true|false]       use a code entered on another device (no local browser)
      --device-name string        name shown in the Portal's device list (default: this host name)
  -h, --help[=true|false]         help for login
      --no-browser[=true|false]   print the sign-in link instead of opening a browser
      --portal string             Portal origin to sign in to, saved as the default (default https://portal.hsulab.net)
      --scope string              full (default), or connect: only HsuLab Connect, for shared servers
      --user string               with --device: also ask this account's signed-in apps to approve (default: the account last signed in here)
      --web[=true|false]          use the local browser even over SSH
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab auth](hsulab_auth.md)	 - Sign in to the Portal and manage the CLI's credentials

