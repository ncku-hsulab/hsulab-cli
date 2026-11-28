## hsulab site content delete

Delete an item after reviewing what goes with it

### Synopsis

Show what deleting the item removes (translations, slug history, links) and delete it
after confirmation. The website ties the deletion to the impact you were shown: if the item
changed in between, it refuses and you review again.

```
hsulab site content delete <kind> <id> [flags]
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

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

