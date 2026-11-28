## hsulab site media upload

Upload an image and print its URL (and an <img>/Markdown snippet with --alt)

### Synopsis

Upload a JPEG, PNG, WebP, GIF, HEIC or AVIF image (at most 8 MB; SVG is not supported).
The website re-encodes it as WebP no larger than 2400 px and strips its metadata. The image
stays private to you until a saved body uses it; unused uploads are deleted after 24 hours.
It is visible to visitors only while a published item shows it.

```
hsulab site media upload <file> [flags]
```

### Examples

```
  hsulab site media upload figure.png --alt "Throughput of the new scheduler"
  hsulab site media upload photo.jpg --jq .url
```

### Options

```
      --alt string          alternative text: also print a ready <img> and Markdown snippet
  -h, --help[=true|false]   help for upload
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site media](hsulab_site_media.md)	 - Images for rich-text bodies

