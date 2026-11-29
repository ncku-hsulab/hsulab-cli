---
name: hsulab
description: Use the `hsulab` CLI to work on the HsuLab lab website and Portal. Use it when the user asks to write, edit, publish or delete website content (blog posts, news, custom pages, publications/papers), to expose a local service or manage Portal app routes, gateway probes and upstream networks, to manage Portal applications and their OIDC/SAML single sign-on, or to administer Portal user accounts and roles.
---

# hsulab CLI

`hsulab` talks to the same APIs as the HsuLab Portal and website and has exactly the
permissions of the signed-in person in the web interface. The servers decide what is allowed;
a `forbidden` error means the user's account may not do it, not that you should find another way.

The command reference is generated from the binary: run `hsulab <command> --help`, or read
<https://github.com/ncku-hsulab/hsulab-cli/tree/main/docs/commands>. More depth:
[CONTENT.md](https://github.com/ncku-hsulab/hsulab-cli/blob/main/docs/CONTENT.md) (content files,
rich text) and [AUTHENTICATION.md](https://github.com/ncku-hsulab/hsulab-cli/blob/main/docs/AUTHENTICATION.md).

## Rules

1. **Ask before changes others will see or that are hard to undo.** Before any of the following,
   show the user exactly what will change (item, fields, who is affected) and wait for an explicit
   OK in chat:
   - publishing or unpublishing (`site content publish|unpublish`, `site publication
     publish|unpublish|showcase`, `--publish` on create/update), deleting anything;
   - access changes: `--access public`, roles, `--allow`, path `--rule`s, `route publish`,
     `route update --publish`, `user update` roles or `--nas`, `user disable|enable|reset-mfa`,
     `user create` (sends an invitation email);
   - SSO changes: `app sso set-oidc|set-saml|secret|rotate|revoke`, `route sso link|unlink`;
   - anything on the public internet: `hsulab expose` without `--ingress internal` (the default
     is public, `*.apps.hsulab.net`), and `route update --ingress wan`;
   - deleting apps or routes (`app delete`, `route delete`, `expose stop`): they stop working at once.
2. **Confirmation flags.** Destructive commands confirm on a terminal and refuse without one
   unless `--yes` is given. Pass `--yes` only after the user approved that specific action.
   `publish`, `unpublish` and `--publish` do not prompt at all, so ask first yourself.
3. **Show impact first.** `site content delete` and `site publication delete` print what goes
   with the item before asking; run without `--yes` first (it stops with exit 2 when there is no
   terminal and shows the question), or read the item with `get`, and relay that to the user.
4. **Never handle secrets.** Do not ask for, type or store passwords, sign-in codes, passkeys or
   tokens. Do not run `hsulab auth token` or print its output. `hsulab app sso secret` prints a new
   client secret once: let the user run it in their own terminal.
5. **Work in drafts.** Create content as a draft, validate it, and let the user review it before it
   is published.
6. **Prefer dedicated commands**; use `hsulab api` only for endpoints without one, and never to get
   around a refusal.

## Setup

```sh
hsulab version              # missing? see Install below
hsulab auth status          # exit 3 when not signed in or the sign-in ended
```

If `auth status` exits 3 (`not_logged_in`, `session_ended`), ask the user to run
`hsulab auth login` themselves (`hsulab auth login --device` on a machine without a browser).
A person approves the sign-in in the Portal; you cannot do it for them.

Some Portal actions (OIDC/SAML settings, client secrets, NAS access) need an identity check from
the last five minutes and fail with `recent_login_required` (exit 4). Ask the user to run
`hsulab auth verify`, then retry within five minutes.

Install, if missing:

```sh
curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh   # macOS/Linux
irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex        # Windows PowerShell
```

`hsulab update --check` reports a newer release; installing it (`hsulab update`) is the user's call.

## Output and errors

- Use `-o json` (the default when stdout is not a terminal) and `--jq '<expr>'` to extract fields,
  e.g. `hsulab route list --jq '.routes[].hostname'`. `-o yaml` and `-o table` also exist.
- Results go to stdout; progress lines and errors go to stderr.
- With JSON output an error is one line on stderr:
  `{"error":{"code":"…","message":"…","hint":"…","details":…,"exitCode":N}}`. `code` is stable
  (often the server's own code, such as `content_rejected` or `recent_login_required`); follow
  `hint` when present.

| Exit | Meaning | What to do |
| --- | --- | --- |
| 0 | success | |
| 1 | error (network, server) | report it; retry once if it looks transient |
| 2 | usage, or a confirmation was needed without a terminal | fix flags; ask the user before adding `--yes` |
| 3 | not signed in / sign-in ended | ask the user to run `hsulab auth login` |
| 4 | forbidden, or `recent_login_required` | tell the user; for the latter ask for `hsulab auth verify` |
| 5 | conflict: changed by someone else meanwhile | re-read (`get --export`), reapply the edit, retry |
| 6 | invalid input (local check or server) | fix the input using `details` |
| 7 | not found | check the ID, kind or slug |
| 8 | rate limited | wait, then retry |
| 130 | canceled | the user declined; stop |

## Website content

Content files are Markdown (or HTML) with YAML front matter whose keys are the website API's
field names; unknown keys are rejected. Look up IDs for front matter first:

```sh
hsulab site taxonomy options     # categories, series, tags, members, publications
hsulab site publication members  # memberId values for authors
```

### Write a blog post (or news / page)

1. Write `post.md`:

   ```markdown
   ---
   kind: blog                # blog, news or page
   slug: gpu-cluster-upgrade # lowercase words joined by hyphens, at most 80 characters
   title: Upgrading the GPU cluster
   locale: zh                # zh or en
   summary: Eight nodes and a new scheduler.
   tags: [infrastructure]
   authors:
     - memberId: <id from taxonomy options>   # or: externalName: Jane Doe
   ---
   Body in Markdown…
   ```

   Pages use `visibility` (`PUBLIC`/`INTERNAL`), `navigationLabel`, `menuPlacement`
   (`NONE`/`MAIN`/`GROUP`) and `menuPosition` instead of the post fields. Members may write only
   their own blog posts and must stay among the authors.
2. Check it: `hsulab site validate post.md --remote` (exit 6 lists every problem; `--remote` asks
   the website's sanitizer, the final authority). `hsulab site content preview --file post.md`
   renders it as the website will.
3. Create a draft: `hsulab site content create --file post.md` and note `.id`.
4. Show the user the draft (title, slug, summary, ID) and ask whether to publish. Only after an OK:
   `hsulab site content publish blog <id>`.

The other-language version: `hsulab site content translate blog <id>` creates a draft to fill in.

### Edit existing content

```sh
hsulab site content list --kind blog --query gpu       # find the ID (--mine, --status DRAFT|PUBLISHED)
hsulab site content get blog <id> --export post.html   # front matter includes id and version
# edit post.html
hsulab site validate post.html --remote
hsulab site content update --file post.html            # updates the draft
```

Exit 5 means someone changed the item since your export: export again, reapply your change, and
retry. Never overwrite blindly. Publishing the updated draft (`--publish` or `publish`) needs the
user's OK. `unpublish` returns an item to draft; `delete` shows what is removed with it.

### Rich-text rules

Bodies are stored as a strict HTML subset. `hsulab site schema` prints the complete machine-readable
rules (`--remote` for the website's copy). In short:

- No iframes, scripts, forms, `class`, event handlers or embedded styles; inline `style`
  only `color`, `background-color`, `text-align`. Headings `h1`–`h4` only. Images only as
  uploads (see below).
- Links: `https:`, `http:`, `mailto:`, `tel:`, root-relative paths (`/research`) and `#fragments`.
- Markdown: CommonMark plus GitHub tables, strikethrough and task lists; `hsulab site render
  post.md` prints the converted HTML.
- Limits: 80,000 characters of HTML, 20,000 of readable text.

A `content_rejected` error (exit 6) lists the removed parts in `details.removed`: fix the source,
do not strip content silently.

### Images

1. Save each image next to the content file (JPEG, PNG, WebP, GIF, HEIC or AVIF, at most 8 MB;
   no SVG) and reference it with alt text describing what it shows:
   `![GPU 叢集的機櫃配置](./rack.png)` (or `<img src="./rack.png" alt="…">`). Use
   `![…](<./my figure.png>)` for names with spaces.
2. `hsulab site validate post.md` lists every image and what will happen: `upload` (local file,
   checked but not uploaded), `already uploaded` (`/media/content/<id>`) or refused.
3. `site content create|update` and `site publication create|update` upload local images first
   (each file once) and rewrite the src to `/media/content/<id>`; exported files keep those URLs,
   so `get --export` and `update` round-trip without uploading again.
4. External images (`https://…`, `data:`) are refused before anything is uploaded. Never hotlink
   or embed them; ask the user for the file, or download it only if they confirm it may be used.
5. Alt text is optional in a draft (you get a warning) but publishing is refused with
   `alt_required` (exit 6), naming the images without it. Write real descriptions; never invent
   what an image shows: ask the user.
6. `hsulab site media upload fig.png --alt "…"` uploads a single image and prints its URL with
   ready `<img>`/Markdown snippets. An image is visible to visitors only while a published item
   shows it; uploads no saved body uses are deleted after 24 hours.

### Publications

```sh
hsulab site publication doi 10.1145/1234567.8901234     # metadata for a DOI
hsulab site publication doi --title "Efficient sparse attention on edge GPUs"   # find a DOI
hsulab site publication members                          # memberId values
```

1. Write `paper.md` with `title`, `type` (`JOURNAL_ARTICLE`, `CONFERENCE_PAPER`, `RESEARCH`,
   `RESEARCH_UPDATE`, `PROJECT`), `venue`, `year`, `doi` (or `null`), `authors`
   (`memberId` or `externalName`), optional `codeUrl`; the body is the description. Paper types
   need a venue and at least one author. Use only metadata from the DOI lookup or the user; never
   invent authors, venues or results.
2. `hsulab site validate paper.md --remote`, then `hsulab site publication create --file paper.md`.
3. `hsulab site publication confirm-doi <id>` once the DOI matches the metadata.
4. `hsulab site publication link-author <id> <position> <member-id>` links an author (1-based
   position) to a lab member; `--unlink` removes the link.
5. With the user's OK: `hsulab site publication publish <id>`. Featuring on the home page
   (`showcase <id>`, `--off`) is for editors and also needs an OK.

Editing works like content: `site publication get <id> --export paper.html`, then
`site publication update --file paper.html`.

## Portal: routes and gateway

```sh
hsulab route network list                     # networks approved for upstreams
hsulab expose 8080                            # temporary public route (*.apps.hsulab.net), sign-in required
hsulab expose 8080 --ingress internal         # lab network / VPN only (*.int.hsulab.net)
hsulab expose --test                          # built-in "who am I" page: shows the identity headers
hsulab expose 3000 --subdomain notebook --access roles --role member
hsulab expose 8888 --service --subdomain jupyter   # permanent route + background agent
hsulab expose list                            # this computer's exposures
hsulab expose stop jupyter                    # delete the route, stop/uninstall the agent (asks)
```

`expose` first checks that this machine has an address in an approved network, whether the port
accepts connections on that address (not only `127.0.0.1`: bind the service to `0.0.0.0` or that
address), and asks the gateway to connect. It creates the route and publishes the gateway
configuration unless `--no-publish`. Defaults: public internet (`--ingress wan`) with sign-in
required (`--access sso`). Ask before exposing anything, and suggest `--ingress internal` when the
user only needs it on the lab network; also ask before `--access public`, path `--rule`s or
`--listed`. Do not use `--skip-probe` to hide a failing check; report it. Bare `hsulab expose`
(no port) prints examples and exits 2.

- **Temporary (default)** stays in the foreground until Ctrl-C, which deletes the route. Run it in
  the background of your session (and stop it with Ctrl-C or `hsulab expose stop <name>`), not
  as a command you wait for: it never returns on its own while things work. It prints the URL
  first (a table on a terminal, JSON with `-o json` or when piped), then progress on stderr; if nothing listens yet it waits ("Waiting
  for …") instead of failing. If the process dies, the Portal deletes the route about two
  minutes later. Exit 7 `route_deleted` means someone deleted the route on the web: tell the
  user, do not re-run it unasked.
- **`--service`** keeps the route permanently and installs a per-user background agent on this
  computer (launchd, systemd user unit or Task Scheduler). Ask before using it: it changes the
  computer's startup items and leaves a lasting route. It returns right away.

Debug reachability with `hsulab route probe <ip:port>` (`--protocol https`, `--path`,
`--websocket`, `--insecure`).

```sh
hsulab route list                             # routes and pending changes
hsulab route get <id|hostname|label>
hsulab route update notebook --access roles --role member   # saved; takes effect on publish
hsulab route publish                          # shows the pending changes, then asks
hsulab route delete notebook                  # removed from the gateway at once; --delete-sso also removes the linked app
hsulab app delete grafana                     # shows what goes with it, then asks; a route-backed app takes its route along; first-party apps (NAS, Portal, deployment-configured) show warnings and need the slug typed
```

Deleting a route (or a route-backed app) takes effect immediately; `route publish` is only for
creating and changing routes. For a route this computer exposes, use `hsulab expose stop`.

## Shell completion

`hsulab completion install` (detected shell, or `--shell zsh|bash|fish|powershell`) edits the
user's rc file (one marked block); only run it when the user asks. `hsulab completion status`
shows what is installed; `hsulab completion uninstall` removes it.

## Portal: applications and SSO

```sh
hsulab app list --mine
hsulab app get <id|slug>
hsulab app create --type oidc --slug grafana --name Grafana --category Monitoring \
  --url https://grafana.apps.hsulab.net --role member
hsulab app sso set-oidc grafana --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
hsulab app sso set-saml nas --metadata @sp-metadata.xml --name-id username
hsulab app sso get grafana                    # issuer, discovery URL, client ID or SAML metadata
```

`set-oidc`, `set-saml`, `secret`, `rotate` and `revoke` change how a service signs people in and may
break existing integrations: ask first, and expect `recent_login_required`. `app update` changes
only the given flags; `--role` and `--directory-role` replace the whole list.

## Portal: users (administrators)

```sh
hsulab user list --query alice
hsulab user get alice
hsulab user security alice                    # sign-in methods and sessions
hsulab user create --username alice --email alice@example.edu --name "Alice Chen" --role member
hsulab user update alice --add-role website:editor
```

`user create` and `user invite` send email. `--role` on `update` replaces all roles; prefer
`--add-role` / `--remove-role`. `disable`, `enable` and `reset-mfa --reason …` end sessions or
force re-enrolment: describe the effect and get an OK first.

## Anything else

`hsulab api <path>` sends an authenticated request (`--site` for the website API, `-X`, `-f`/`-F`
fields, `-q` query, `--input file`). The OpenAPI descriptions are at `/api/openapi.json` (Portal)
and `/api/v1/openapi.json` (website, with `--site`). The same rules about asking first apply.
