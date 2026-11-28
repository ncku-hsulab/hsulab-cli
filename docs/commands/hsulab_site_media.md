## hsulab site media

Images for rich-text bodies

### Synopsis

Upload images for post, page and publication bodies. Bodies may only show images uploaded
to the website (src /media/content/<id>); external and data: URLs are refused.

Content files can simply reference local files, as ![描述](./figure.png) or
<img src="./figure.png" alt="…">: content and publication create/update upload them and
rewrite the src. Use media upload to get a URL for HTML you write yourself.

### Options

```
  -h, --help[=true|false]   help for media
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site](hsulab_site.md)	 - Write and manage website content
* [hsulab site media upload](hsulab_site_media_upload.md)	 - Upload an image and print its URL (and an <img>/Markdown snippet with --alt)

