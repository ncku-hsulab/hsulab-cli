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

- Elements: `p br h1–h4 strong em u s del blockquote ul ol li pre code hr a div span table thead
  tbody tr th td details summary`, and `input type="checkbox"` inside checklists. There are no
  images, iframes, scripts, forms or embedded styles.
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
markup. Raw HTML passes through and is validated like any other HTML. Images and fifth- or
sixth-level headings are not supported by the website and are reported by `validate`.

`hsulab site render post.md` prints the converted HTML.
