## hsulab site profile validate

Check a profile file without uploading or saving

### Synopsis

Check a profile file's front-matter keys, its biographies (body and bioHtmlEn) against
the rich-text rules, its local image files, and that every image has alt text. Exits 6 when
there are problems. --remote also asks the website's sanitiser.

```
hsulab site profile validate <profile.md|-> [flags]
```

### Options

```
  -h, --help[=true|false]     help for validate
      --remote[=true|false]   also validate with the website (requires sign-in)
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site profile](hsulab_site_profile.md)	 - Your own public page: details, biography and photos

