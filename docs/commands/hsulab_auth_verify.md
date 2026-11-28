## hsulab auth verify

Confirm your identity again for actions that need a recent check

### Synopsis

Some Portal actions, such as changing an application's OIDC or SAML settings, creating
client secrets or changing NAS access, need an identity check from the last five minutes,
exactly as in the web interface. verify runs the sign-in again and asks the Portal to check
your identity (passkey or email code) before you approve; the CLI may then perform those
actions for five minutes. The previous sign-in is replaced and revoked.

A person has to approve in the browser; coding agents should ask their user to run this.

```
hsulab auth verify [flags]
```

### Examples

```
  hsulab auth verify
  hsulab auth verify --device
```

### Options

```
      --device[=true|false]       use a code entered on another device (no local browser)
  -h, --help[=true|false]         help for verify
      --no-browser[=true|false]   print the sign-in link instead of opening a browser
      --web[=true|false]          use the local browser even over SSH
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab auth](hsulab_auth.md)	 - Sign in to the Portal and manage the CLI's credentials

