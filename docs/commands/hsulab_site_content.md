## hsulab site content

Blog posts, news and custom pages

### Synopsis

Create and manage blog posts, news and custom pages.

A content file looks like this (front matter keys are the API's field names):

  ---
  kind: blog               # blog, news or page
  slug: gpu-cluster-upgrade
  title: Upgrading the GPU cluster
  locale: zh               # zh or en
  summary: Eight nodes and a new scheduler.
  tags: [infrastructure]
  authors:
    - memberId: 2f0c…     # or: externalName: Jane Doe
  ---
  The cluster now has **eight** nodes…

Pages use visibility, navigationLabel, menuPlacement and menuPosition instead of the
post fields. `hsulab site content get --export` writes an existing item in this format.

Images are local files referenced from the body, as ![描述](./figure.png) or
<img src="./figure.png" alt="…">: create and update upload them (each file once) and rewrite
the src to the uploaded /media/content/<id>. External and data: URLs are refused before
anything is uploaded. Publishing needs alt text on every image.

Editing a published item does not change what visitors read: update saves the changes as
unpublished changes (a draft revision), and list and get show them. publish-update makes them
public; discard drops them and keeps the published version.

### Options

```
  -h, --help[=true|false]   help for content
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site](hsulab_site.md)	 - Write and manage website content
* [hsulab site content create](hsulab_site_content_create.md)	 - Create a draft from a content file
* [hsulab site content delete](hsulab_site_content_delete.md)	 - Delete an item after reviewing what goes with it
* [hsulab site content discard](hsulab_site_content_discard.md)	 - Drop a published item's unpublished changes
* [hsulab site content get](hsulab_site_content_get.md)	 - Show one item, or export it as an editable content file
* [hsulab site content list](hsulab_site_content_list.md)	 - List content you can manage
* [hsulab site content preview](hsulab_site_content_preview.md)	 - Render a content file the way the website will publish it (saves nothing)
* [hsulab site content publish](hsulab_site_content_publish.md)	 - Publish a draft
* [hsulab site content publish-update](hsulab_site_content_publish-update.md)	 - Make a published item's unpublished changes public
* [hsulab site content translate](hsulab_site_content_translate.md)	 - Create the other-language draft of a post
* [hsulab site content unpublish](hsulab_site_content_unpublish.md)	 - Return a published item to draft
* [hsulab site content update](hsulab_site_content_update.md)	 - Replace an item's draft with a content file

