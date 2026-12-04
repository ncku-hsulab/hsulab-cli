# Website content

This guide is for people and coding agents writing website content with `hsulab site`.

## Content files

A content file is a body preceded by YAML front matter. Front-matter keys are the website API's
own field names (see `hsulab api --site /api/v1/openapi.json`); the CLI rejects unknown keys so a
typo never disappears silently.

```markdown
---
kind: blog                 # blog, news or page
slug: gpu-cluster-upgrade  # lowercase words joined by hyphens, at most 80 characters
title: Upgrading the GPU cluster
locale: zh                 # zh or en
summary: Eight nodes and a new scheduler.
tags: [infrastructure, gpu]
authors:
  - memberId: 2f0c3a1e-…    # a lab member (see `hsulab site taxonomy options`)
  - externalName: Jane Doe # someone outside the lab
categoryId: null
publicationIds: []
---
The cluster now has **eight** nodes and a new [scheduler](/research/scheduling).

- [x] Racked the new nodes
- [ ] Migrate the old queue
```

Keys only the CLI reads: `format` (`markdown`, `html` or `plain`; otherwise inferred from the file
extension), and `id`, `version`, `status`, which `get --export` writes so that `update` knows what
it is updating and from which version.

Pages use `visibility` (`PUBLIC` or `INTERNAL`), `navigationLabel`, `menuPlacement` (`NONE`,
`MAIN`, `GROUP`) and `menuPosition` instead of the post fields. Members can write only their own
blog posts and must remain among the authors; editors and administrators manage everything.

Publications use the same file format with publication fields (`title`, `type`, `venue`, `year`,
`doi`, `authors`, `codeUrl`, …); the body becomes the publication's description.

## Workflow

```sh
hsulab site validate post.md                       # local check against the rich-text rules
hsulab site validate post.md --remote              # ask the website's sanitizer as well
hsulab site content create --file post.md          # creates a draft
hsulab site content publish blog <id>
hsulab site content get blog <id> --export post.html
hsulab site content update --file post.html        # refused with exit 5 if it changed meanwhile
hsulab site content delete blog <id>               # shows what is removed with it, then asks
```

## Rich text

Bodies are stored as a strict HTML subset that the website editor (Tiptap) produces. The full,
machine-readable rule set is printed by `hsulab site schema` (or fetched with `--remote`); it lists
every allowed element and attribute, the allowed inline styles and the link rules. In short:

- Elements: `p br h1–h4 strong em u s del blockquote ul ol li pre code hr a img div span table
  thead tbody tr th td details summary`, and `input type="checkbox"` inside checklists. There are
  no iframes, scripts, forms or embedded styles.
- Images: `<img src="/media/content/<id>" alt="…" width height>` only, where the src is a URL an
  upload returned (see [Images](#images)). External and `data:` URLs are refused; alt text is at
  most 300 characters.
- No `class` and no event-handler attributes. Inline `style` may set only `color`,
  `background-color` and `text-align`.
- Links: `https:`, `http:`, `mailto:`, `tel:`, root-relative paths (`/research`, never `//host`)
  and fragments (`#results`).
- Checklists: `<ul data-type="taskList"><li data-type="taskItem" data-checked="true"><p>…</p></li></ul>`.
- Code blocks: `<pre><code data-language="python">…</code></pre>`. Numbered lists start at
  `data-start`, not `start`.
- Limits: 80,000 characters of HTML and 20,000 characters of readable text.

Through the API the website refuses content it would have to change (`422 content_rejected`, with
the removed parts in `details.removed`) instead of silently dropping it.

## Markdown

Markdown bodies are converted to that subset: CommonMark plus GitHub tables, strikethrough and
task lists. Task lists, code-block languages and list start numbers are rewritten to the editor's
markup; image titles are dropped and a paragraph holding only images becomes the images (they are
blocks in the editor). Raw HTML passes through and is validated like any other HTML. Fifth- or
sixth-level headings are not supported by the website and are reported by `validate`.

`hsulab site render post.md` prints the converted HTML (with local image paths as written).

## Images

Bodies show only images uploaded to the website. Keep the image files next to the content file
and reference them by path; the CLI uploads them:

```markdown
The new rack layout:

![GPU 叢集的機櫃配置](./rack.png)

<img src="figures/throughput.png" alt="Throughput before and after the upgrade">
```

- A src is a local file path relative to the content file's directory (the working directory
  for stdin) or absolute. In Markdown, write names with spaces as `![…](<./my figure.png>)`.
- `site content create|update` and `site publication create|update` check the whole body first,
  then upload each local file once (the same file referenced twice is uploaded once) and rewrite
  its src, width and height to the upload. A publication's front-matter `bodyEn` (HTML) is
  handled the same way. `site content preview` uploads too, so the preview shows the images.
- `/media/content/<id>` srcs are kept as they are, so a file written by `get --export` can be
  edited and updated without uploading again.
- `https://`, `http://`, `//host` and `data:` srcs are refused locally, before anything is
  uploaded: download the image, save it next to the file and reference it instead.
- Accepted: JPEG, PNG, WebP, GIF, HEIC and AVIF up to 8 MB (from `images.upload` in
  `hsulab site schema`). SVG is not accepted. The website re-encodes images as WebP no larger
  than 2400 px and strips their metadata.
- Alt text may be missing in a draft (the CLI warns), but publishing is refused with
  `alt_required` (exit 6) until every image has one; the error names the images.
- An image stays private to its uploader until a saved body uses it and is visible to visitors
  only while a published item shows it. Uploads no saved body uses are deleted after 24 hours;
  uploads are limited to 60 per hour and 100 unused per person (exit 8 when exceeded).

`hsulab site validate post.md` lists every image with what would happen to it (`upload`, kept
as already uploaded, or refused) without uploading, and checks local files for size and format.
`hsulab site media upload fig.png --alt "…"` uploads one image and prints its URL with ready
`<img>` and Markdown snippets, for HTML written by hand.

## Your public profile

`hsulab site profile` edits the signed-in member's own public page (「我的公開頁」): name and
title, contact details, the biography (with images) and the photos. It acts on your account only.

```markdown
---
version: 7              # written by get --export; update refuses with exit 5 if it changed meanwhile
displayName: 王小明
title: 博士班研究生
displayNameEn: Hsiao-Ming Wang
titleEn: PhD student
publicEmail: hm@example.edu
secondaryEmail: null
websiteUrl: https://hm.example.edu
office: 工程館 501
officeEn: Engineering Bldg. 501
researchInterests: 醫學影像、表徵學習
researchInterestsEn: medical imaging, representation learning
bioHtmlEn: |             # the English biography, HTML; local images are uploaded too
  <p>I work on …</p>
---
我研究醫學影像……

![實驗室合照](./lab.jpg)
```

- Front-matter keys are the API's field names (`OwnProfileUpdate`); unknown keys are refused. The
  body is the biography (`bioHtml`), in Markdown or HTML like any content body.
- Fields left out keep their values; `null` clears one. An empty body keeps the biography; to clear
  it, write `bioHtml: null` and leave the body empty.
- `get --export` writes `format: html` and the stored HTML so the file round-trips unchanged;
  delete that line to write the body in Markdown.
- Images follow [Images](#images), with one difference: the page is public as soon as it is saved,
  so every image needs alt text before saving (`alt_required`, exit 6), not only before publishing.
  Biography images are visible to visitors while your profile is listed in the directory.
- Photos, works, directory listing and the page address are not in the file. Works follow the
  authors of each publication and blog post; listing and address are set by administrators.

```sh
hsulab site profile get                               # summary; -o json for every field
hsulab site profile get --export profile.md
hsulab site profile validate profile.md --remote      # rules, local files, alt text, website check
hsulab site profile update profile.md --dry-run       # the same, without uploading or saving
hsulab site profile update profile.md
hsulab site profile photo set me.jpg                  # avatar: square, 512 px
hsulab site profile photo set me.jpg --kind portrait --crop 0.25,0,0.5,1
hsulab site profile photo remove --kind portrait
```

`--crop x,y,width,height` keeps that area, as fractions of the image after EXIF rotation; without
it the website keeps the largest centered area at the photo's aspect ratio (avatar 1:1, portrait
3:4). Photos are JPEG, PNG, WebP, GIF or HEIC up to 8 MB, re-encoded as WebP without metadata.
