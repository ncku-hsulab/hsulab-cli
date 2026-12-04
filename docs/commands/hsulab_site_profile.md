## hsulab site profile

Your own public page: details, biography and photos

### Synopsis

Edit your own public page on the website (「我的公開頁」): name and title, contact
details, the biography with images, and your photos. Commands act on the signed-in account
only.

A profile file uses the website API's field names in its front matter; the Markdown or HTML
body is your biography (bioHtml), and bioHtmlEn holds the English one as HTML:

  ---
  version: 7               # from get --export; update refuses (exit 5) if it changed meanwhile
  displayName: 王小明
  title: 博士班研究生
  displayNameEn: Hsiao-Ming Wang
  titleEn: PhD student
  publicEmail: hm@example.edu
  websiteUrl: https://hm.example.edu
  office: 工程館 501
  researchInterests: 醫學影像、表徵學習
  bioHtmlEn: |
    <p>I work on medical imaging.</p>
  ---
  我研究醫學影像……

  ![實驗室合照](./lab.jpg)

Fields left out of the file keep their values; write null to clear one. An empty body keeps
the biography; `bioHtml: null` clears it. Local images are uploaded as for content files.
The page is public as soon as it is saved, so every image needs alt text (exit 6 otherwise).

Works (publications and blog posts) follow the authors set on each item: change them with
`hsulab site publication` and `hsulab site content`. Whether the profile is listed in the
directory, and its address, are set by administrators.

### Options

```
  -h, --help[=true|false]   help for profile
```

### Options inherited from parent commands

```
      --jq string       filter JSON output with a jq expression
  -o, --output string   output format: table, json or yaml
```

### SEE ALSO

* [hsulab site](hsulab_site.md)	 - Write and manage website content
* [hsulab site profile get](hsulab_site_profile_get.md)	 - Show your public profile, or export it as profile.md
* [hsulab site profile photo](hsulab_site_profile_photo.md)	 - Set or remove your avatar and portrait
* [hsulab site profile update](hsulab_site_profile_update.md)	 - Save your public profile from a file; absent fields keep their values
* [hsulab site profile validate](hsulab_site_profile_validate.md)	 - Check a profile file without uploading or saving

