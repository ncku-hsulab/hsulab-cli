## hsulab role

Manage team roles (administrators)

### Synopsis

Team roles group people, for example a research group. A team role can own an application
(`hsulab app owner set <app> --role <key>`): everyone holding it manages the app. Route sign-in
limits (--access roles --role <key>) accept team roles too.

System roles (admin, member, …) are listed but can't be renamed, deleted or given members here;
change a person's system roles with `hsulab user update`. A role is named by its key (such as
team:0a1b2c3d, fixed when it is created), its name or its ID.

### Examples

```
  hsulab role list
  hsulab role create 影像組
  hsulab role members add 影像組 ada bob
  hsulab role get 影像組
  hsulab role rename team:0a1b2c3d 影像處理組
  hsulab role delete 影像處理組
```

### Options

```
  -h, --help[=true|false]   help for role
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab role create](hsulab_role_create.md)	 - Create a team role (its key is generated)
* [hsulab role delete](hsulab_role_delete.md)	 - Delete a team role, after showing everything that uses it
* [hsulab role get](hsulab_role_get.md)	 - Show a role's members and the applications it owns
* [hsulab role list](hsulab_role_list.md)	 - List team roles (newest first), then system roles
* [hsulab role members](hsulab_role_members.md)	 - Add people to a team role or remove them
* [hsulab role rename](hsulab_role_rename.md)	 - Rename a team role (its key stays)

