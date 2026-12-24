## hsulab user create

Create an account and send its activation invitation

### Synopsis

Create a pending account. The Portal emails an activation invitation to the address;
the person verifies it and registers a passkey or other sign-in method.

```
hsulab user create [flags]
```

### Examples

```
  hsulab user create --username alice --email alice@example.edu --name "Alice Chen" --role member --role website:member
```

### Options

```
      --email string        email address for activation and sign-in codes (required)
  -h, --help[=true|false]   help for create
      --name string         display name (required)
      --nas string          NAS access: none, member or admin (default "none")
      --role strings        role to grant, e.g. member, website:editor (repeatable)
      --username string     unique username (required)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab user](hsulab_user.md)	 - Manage Portal accounts and their roles (administrators)

