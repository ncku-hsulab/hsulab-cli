## hsulab app owner set

Hand the application to a person or a role (every holder of the role manages it)

```
hsulab app owner set <app> (--person <username|id> | --role <key|name|id>) [flags]
```

### Options

```
  -h, --help[=true|false]   help for set
      --person string       hand it to this person (username or ID)
      --role string         hand it to a role, managed by everyone holding it: a team role (key such as team:0a1b2c3d, name or ID) or admin (管理員, administrators)
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app owner](hsulab_app_owner.md)	 - See who an application can be handed to, and hand it on (負責人)

