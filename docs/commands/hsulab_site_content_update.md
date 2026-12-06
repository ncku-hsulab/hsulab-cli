## hsulab site content update

Replace an item's draft with a content file

### Synopsis

Update an item from a content file. Fields absent from the front matter keep their
current values. The update carries the version you edited; if someone changed the item
since, the website refuses it (exit 5) instead of overwriting their work. kind and id come
from the arguments or from the file's front matter (as written by get --export).

On a published item the update is saved as unpublished changes: visitors keep reading the
published version until publish-update (or update --publish) makes the changes public.

```
hsulab site content update [<kind> <id>] --file <post.md> [flags]
```

### Options

```
      --file string            content file, - for stdin (required)
  -h, --help[=true|false]      help for update
      --publish[=true|false]   publish after updating (a published item: publish the changes)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages

