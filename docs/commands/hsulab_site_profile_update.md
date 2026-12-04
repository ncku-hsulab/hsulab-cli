## hsulab site profile update

Save your public profile from a file; absent fields keep their values

### Synopsis

Save your public profile from a file. Local images in the biography are uploaded first
(after the whole file passes the local check) and their paths rewritten to the uploads.
--dry-run checks the file, locally and with the website, without uploading or saving.

```
hsulab site profile update [<profile.md>] [flags]
```

### Examples

```
  hsulab site profile get --export profile.md
  hsulab site profile update profile.md --dry-run
  hsulab site profile update profile.md
```

### Options

```
      --dry-run[=true|false]   check the file, also with the website, without uploading or saving
      --file string            profile file, - for stdin (or pass it as the argument)
  -h, --help[=true|false]      help for update
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site profile](hsulab_site_profile.md)	 - Your own public page: details, biography and photos

