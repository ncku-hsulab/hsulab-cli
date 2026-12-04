## hsulab app owner set

Hand the application to a person or a team role (--none: administrators only)

```
hsulab app owner set <app> (--person <username|id> | --role <key|name|id> | --none) [flags]
```

### Options

```
  -h, --help[=true|false]   help for set
      --none[=true|false]   administrators only (administrators can choose this)
      --person string       hand it to this person (username or ID)
      --role string         hand it to everyone holding this team role (key such as team:0a1b2c3d, name or ID)
  -y, --yes[=true|false]    do not ask for confirmation
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab app owner](hsulab_app_owner.md)	 - See who an application can be handed to, and hand it on (負責人)

