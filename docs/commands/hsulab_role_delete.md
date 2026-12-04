## hsulab role delete

Delete a team role, after showing everything that uses it

### Synopsis

Shows what deleting the role changes (members, applications it owns, which then become
administrator-managed, applications and directory entries limited to it, mailboxes and links),
then asks. --yes skips the question.

```
hsulab role delete <role> [flags]
```

### Options

```
  -h, --help[=true|false]   help for delete
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab role](hsulab_role.md)	 - Manage team roles (administrators)

