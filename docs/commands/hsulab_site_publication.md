## hsulab site publication

Papers, research updates and projects

### Synopsis

Create and manage publications. A publication file uses the API's field names in its
front matter; the Markdown/HTML body becomes the publication's description:

  ---
  title: Efficient sparse attention on edge GPUs
  type: CONFERENCE_PAPER   # JOURNAL_ARTICLE, CONFERENCE_PAPER, RESEARCH, RESEARCH_UPDATE, PROJECT
  venue: MLSys 2026
  year: 2026
  doi: 10.1145/1234567.8901234   # or null
  authors:
    - memberId: 2f0c…
    - externalName: Jane Doe
  codeUrl: https://github.com/ncku-hsulab/sparse-attn
  ---
  We present …

Paper types need a venue and at least one author. `hsulab site publication doi` looks up
metadata by DOI or title before you write the file.

Local images in the body (and in an HTML bodyEn field) are uploaded on create and update,
as for content; publishing needs alt text on every image.

### Options

```
  -h, --help[=true|false]   help for publication
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site](hsulab_site.md)	 - Write and manage website content
* [hsulab site publication confirm-doi](hsulab_site_publication_confirm-doi.md)	 - Mark a publication's DOI as checked against its metadata
* [hsulab site publication create](hsulab_site_publication_create.md)	 - Create a draft publication from a file
* [hsulab site publication delete](hsulab_site_publication_delete.md)	 - Delete a publication after reviewing what goes with it
* [hsulab site publication doi](hsulab_site_publication_doi.md)	 - Look up publication metadata by DOI, or find a DOI by --title
* [hsulab site publication get](hsulab_site_publication_get.md)	 - Show a publication, or export it as an editable file
* [hsulab site publication link-author](hsulab_site_publication_link-author.md)	 - Link the author at a position (1-based) to a lab member, or --unlink
* [hsulab site publication list](hsulab_site_publication_list.md)	 - List publications
* [hsulab site publication members](hsulab_site_publication_members.md)	 - List lab members that can be linked as authors (memberId values)
* [hsulab site publication publish](hsulab_site_publication_publish.md)	 - Publish a publication
* [hsulab site publication showcase](hsulab_site_publication_showcase.md)	 - Feature a publication on the home page (editors); --off removes it
* [hsulab site publication unpublish](hsulab_site_publication_unpublish.md)	 - Unpublish a publication
* [hsulab site publication update](hsulab_site_publication_update.md)	 - Update a publication from a file; absent fields keep their values

