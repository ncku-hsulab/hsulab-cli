## hsulab user reset-mfa

Reset an account's second factors and require re-enrolment

```
hsulab user reset-mfa <id|username|email> [flags]
```

### Options

```
  -h, --help[=true|false]   help for reset-mfa
      --reason string       reason recorded in the audit log (required)
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab user](hsulab_user.md)	 - Manage Portal accounts and their roles (administrators)

