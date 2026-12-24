## hsulab site

Write and manage website content

### Synopsis

Write and manage website content: blog posts, news, custom pages, publications and
your own public profile.

Content files are Markdown (or HTML) with YAML front matter that uses the website API's
field names. Run `hsulab site schema` for the allowed HTML and `hsulab site validate` to
check a file before uploading. Permissions are the website's: members write their own blog
posts, editors and administrators manage everything.

### Options

```
  -h, --help[=true|false]   help for site
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab](hsulab.md)	 - Work with HsuLab Portal, Connect machines and website from the command line
* [hsulab site content](hsulab_site_content.md)	 - Blog posts, news and custom pages
* [hsulab site media](hsulab_site_media.md)	 - Images for rich-text bodies
* [hsulab site profile](hsulab_site_profile.md)	 - Your own public page: details, biography and photos
* [hsulab site publication](hsulab_site_publication.md)	 - Papers, research updates and projects
* [hsulab site render](hsulab_site_render.md)	 - Convert a Markdown content file to the stored HTML and print it
* [hsulab site schema](hsulab_site_schema.md)	 - Print the rich-text schema: allowed HTML elements, attributes, styles and links
* [hsulab site taxonomy](hsulab_site_taxonomy.md)	 - Post categories, series and the IDs used in content files
* [hsulab site validate](hsulab_site_validate.md)	 - Check a content file against the rich-text rules

