## hsulab site profile photo set

Upload your avatar or portrait

```
hsulab site profile photo set <image> [flags]
```

### Examples

```
  hsulab site profile photo set me.jpg
  hsulab site profile photo set me.jpg --kind portrait --crop 0.2,0,0.5,1
```

### Options

```
      --crop string         area to keep as x,y,width,height fractions of the image (default: centered)
  -h, --help[=true|false]   help for set
      --kind string         avatar (square) or portrait (3:4) (default "avatar")
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site profile photo](hsulab_site_profile_photo.md)	 - Set or remove your avatar and portrait

