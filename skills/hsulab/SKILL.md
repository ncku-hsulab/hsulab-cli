---
name: hsulab
description: Use the `hsulab` CLI to work on the HsuLab lab website and Portal. Use it when the user asks to write, edit, publish or delete website content (blog posts, news, custom pages, publications/papers), to update their own public profile page (bio, contact details, photos), to expose a local service or manage Portal app routes, gateway probes and upstream networks, to manage Portal applications and their OIDC/SAML single sign-on, or to administer Portal user accounts and roles.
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
   - publishing or unpublishing (`site content publish|publish-update|unpublish|discard`, `site
     publication publish|unpublish|showcase`, `--publish` on create/update), deleting anything;
   - saving the user's public profile (`site profile update`, `site profile photo set|remove`):
     it is public at once, there is no draft;
   - letting external people in: `--externals`, `--access external`, `route externals allow`,
     `route guests add` (`--invite` emails them), `route requests approve`;
   - access changes: `--access public`, roles, `--allow`, path `--rule`s, `user update` roles or
     `--nas`, `user disable|enable|reset-mfa`, `user delete`, `user create` (sends an invitation email);
   - SSO changes: `app sso set-oidc|set-saml|secret|rotate|revoke`, `route sso link|unlink`,
     `app create --kind sso` with `--redirect-uri` or `--metadata`;
   - handing an app on (`app owner set`), `route revert`, `route sign-out-all`, and creating,
     rotating or revoking tokens (`app token …`, `route tokens …`);
   - anything on the public internet: `hsulab service` without `--ingress internal` (the default
     is public, `*.apps.hsulab.net`), and `route update --ingress wan`;
   - deleting apps or routes (`app delete`, `route delete`, `service stop`): they stop working at once.
2. **Confirmation flags.** Destructive commands confirm on a terminal and refuse without one
   unless `--yes` is given. Pass `--yes` only after the user approved that specific action.
   `publish`, `unpublish` and `--publish` do not prompt at all, so ask first yourself.
3. **Show impact first.** `site content delete` and `site publication delete` print what goes
   with the item before asking; run without `--yes` first (it stops with exit 2 when there is no
   terminal and shows the question), or read the item with `get`, and relay that to the user.
4. **Never handle secrets.** Do not ask for, type or store passwords, sign-in codes, passkeys or
   tokens. Do not run `hsulab auth token` or print its output. `hsulab app sso secret`,
   `app token create|rotate` and `route tokens create|rotate` print a secret once: let the user
   run them in their own terminal.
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
`hsulab auth login --scope connect` makes a Connect-only sign-in for a shared server; `auth status` then shows
"僅限 Connect" as the access. Use it only when the user asks for it.
A person approves the sign-in in the Portal; you cannot do it for them.
A browser sign-in can also add this computer's key to the person's signed devices. The person
chooses that on the sign-in page; `--device` never offers it, so tell them to approve it on the web later.

Some Portal actions (OIDC/SAML settings, client secrets, NAS access) need an identity check from
the last five minutes and fail with `recent_login_required` (exit 4). Ask the user to run
`hsulab auth verify`, then retry within five minutes.

Scripts and CI use an API 權杖 instead of a sign-in: with `HSULAB_TOKEN=hsp_…` set, the CLI sends it to the
Portal API (`auth status` shows `credential: api_token`). It works only for Portal API commands within the
token's scopes; the website API (`site …`), HsuLab Connect (`machine`, `connect`, `ssh`), Passkey signing and
`auth verify` need the signed-in session and fail with `session_required` (exit 3). `insufficient_scope`
(exit 4) names the missing scope. Never print or log a token.

```sh
hsulab token scopes                           # what a token may be allowed to do
hsulab token create --name ci-deploy --scope apps:read --scope apps:write --expires 90d   # secret shown once
hsulab token list                             # --all: everyone's (administrators)
hsulab token rotate ci-deploy                 # new secret; the old works 24 more hours (--overlap 0–24)
hsulab token revoke-previous ci-deploy        # asks; ends the old secret now, once scripts use the new one
hsulab token revoke ci-deploy                 # asks; stops working at once
```

A token lasts at most a year (the Portal reminds its owner 7 days before), never has administrator rights,
and automation accounts can't have one. Creating or rotating needs `hsulab auth verify` within five minutes;
managing tokens needs the session, not a token. Ask the user before creating one, and tell them to store the
secret in their CI's secret store: it is shown only once. Route access tokens for a hosted service are
`hsulab route tokens …`, not API 權杖.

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
  `hint` when present. `message` and `hint` follow the user's locale (English or 繁體中文); branch
  on `code` and the exit status, never on message text. Set `HSULAB_LANG=en` for English text.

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

Editing a published item does not change the live page: `update` saves the edit as unpublished
changes, and visitors keep reading the published version. `list` marks such items
(`PUBLISHED + unpublished changes`, JSON `revision: true`); `get` shows `revision` (who, when) and
`published` (what visitors read). `hsulab site content publish-update <kind> <id>` makes the changes
public; `discard <kind> <id>` drops them. Both take the current version, or `--version` for the one
you showed the user. Tell the user that a saved edit is not live until publish-update.

Exit 5 means someone changed the item since your export: export again, reapply your change, and
retry. Never overwrite blindly. Publishing (`--publish`, `publish` for a draft, `publish-update` for
changes to a published item) and `discard` need the user's OK. `unpublish` returns an item to draft;
`delete` shows what is removed with it.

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

### The user's own public profile

`site profile` edits only the signed-in member's page (「我的公開頁」); there is no way, and no
need, to name a member.

```sh
hsulab site profile get                              # name, page URL, photos, works
hsulab site profile get --export profile.md          # front matter + HTML biography, with version
hsulab site profile update profile.md --dry-run      # checks locally and with the website; saves nothing
hsulab site profile update profile.md                # uploads local images, then saves
hsulab site profile photo set me.jpg                 # avatar (square); --kind portrait for 3:4
hsulab site profile photo remove --kind portrait     # asks first; --yes after the user's OK
```

1. Export, edit only what the user asked for, and keep `version`. Fields left out of the file
   keep their values; `null` clears one. The body is the biography (`bioHtml`, Markdown or HTML);
   `bioHtmlEn` is the English one as HTML. An empty body leaves the biography unchanged.
2. Every image needs alt text before saving (exit 6 otherwise): the page is public when saved.
3. Show the user the changed fields and get an OK, then `update`. Exit 5 means the profile changed
   meanwhile: export again and reapply the edit.
4. Works (publications, blog posts) follow authorship; change them with `site publication` and
   `site content`. Directory listing and the page address are set by administrators.

## Portal: routes and gateway

```sh
hsulab route network list                     # networks approved for upstreams
hsulab service 8080 --temporary               # temporary public route (*.apps.hsulab.net), sign-in required; `hsulab service 8080` is the same
hsulab service 8080 --temporary --ingress internal   # lab network / VPN only (*.int.hsulab.net)
hsulab service --test                         # built-in "who am I" page: shows the identity headers
hsulab service 3000 --temporary --subdomain notebook --access roles --role member
hsulab service 8888 --subdomain jupyter       # kept route + background agent (ask first)
hsulab service 8000 --temporary --via direct  # on a Connect machine: skip Connect, gateway connects directly
hsulab service list                           # what this computer publishes
hsulab service stop jupyter                   # delete the route, stop/uninstall the agent (asks)
```

How the gateway reaches the service (`--via`, default `auto`): on a computer enrolled with HsuLab
Connect (`hsulab connect machine add`, hsulabd running) and without `--host`, `service` goes **through
Connect**. It signs the port as a public service in the machine's policy (an `expose-<port>`
service, or an existing service on that port with public routes turned on) with this computer's
device key, waits for hsulabd to load it, and targets the route at that service. This works behind
NAT and for a service bound to `127.0.0.1`, needs no approved network and skips the gateway probe.
When the exposure stops (Ctrl-C, `service stop`, or the agent removing itself) the service is taken
back unless another route still uses it. Connect forwards plain HTTP: an `https` upstream goes
directly. Use `--via direct` to force the old path; `--via connect` fails with `not_enrolled` (exit 6)
on a computer that is not an enrolled machine. `--yes` is accepted and does nothing: `service`
never asks.

Direct: `service` first checks that this machine has an address in an approved network, whether the port
accepts connections on that address (not only `127.0.0.1`: bind the service to `0.0.0.0` or that
address), and asks the gateway to connect. It creates the route and publishes the gateway
configuration unless `--no-publish`. Defaults: public internet (`--ingress wan`) with sign-in
required (`--access sso`). Ask before exposing anything, and suggest `--ingress internal` when the
user only needs it on the lab network; also ask before `--access public`, path `--rule`s or
`--listed`. Do not use `--skip-probe` to hide a failing check; report it. Bare `hsulab service`
(no port) prints examples and exits 2. `--subdomain` takes a name (`notebook`); a full hostname is
accepted only under the Portal's route domain, anything else exits 2 with `invalid_hostname` before
a request is sent, and the hint names the domain.

- **Temporary (`--temporary`, or `hsulab service`)** stays in the foreground until Ctrl-C, which deletes the route. Run it in
  the background of your session (and stop it with Ctrl-C or `hsulab service stop <name>`), not
  as a command you wait for: it never returns on its own while things work. It prints the URL
  first (a table on a terminal, JSON with `-o json` or when piped), then progress on stderr; if nothing listens yet it waits ("Waiting
  for …") instead of failing. If the process dies, the Portal deletes the route about two
  minutes later. Exit 7 `route_deleted` means someone deleted the route on the web: tell the
  user, do not re-run it unasked.
- **Kept (the default, without `--temporary`)** keeps the route and installs a per-user background
  agent on this computer (launchd, systemd user unit or Task Scheduler). Ask before using it: it
  changes the computer's startup items and leaves a lasting route. It returns right away.

Debug reachability with `hsulab route probe <host:port>` (an IP or a cluster Service name) (`--protocol https`, `--path`,
`--websocket`, `--insecure`).

```sh
hsulab app create --kind hosted …             # --zone member (default for everyone, admins too: <name>.<prefix>.apps under your personal prefix, owned by you) | lab | infra (admins; admin role owns them; infra is always wan)
hsulab route list                             # routes, zone (歸屬: member (<prefix>), lab, infra) and where they forward to; --zone lab|infra|member filters
hsulab route get <id|hostname|app|label.prefix|label>   # a label several routes share (kartsim.apps, kartsim.ada.apps) is refused as `ambiguous`: use the hostname
hsulab route update notebook --access roles --role member   # takes effect when saved
hsulab route delete notebook                  # removed from the gateway at once; --delete-sso also removes the linked app
hsulab app delete grafana                     # shows what goes with it, then asks; a route-backed app takes its route along; first-party apps (NAS, Portal, deployment-configured) show warnings and need the slug typed
```

External people (people without a HsuLab account) sign in to a route by an email code when it
lets them in: `--externals` next to members, or `--access external` for them only. Who may sign
in is the guest list plus allow rules; the route's owner (or an administrator) manages both.

```sh
hsulab route update notebook --externals               # members and external people
hsulab route externals show notebook                   # on/off, allow/deny rules, counts
hsulab route externals allow notebook '*@ncku.edu.tw'  # deny rules win over allow rules
hsulab route guests list notebook --status active
hsulab route guests add notebook ada@example.edu --expires 30d --invite
hsulab route guests revoke notebook ada@example.edu    # ends access, signs them out everywhere
hsulab route requests list notebook
hsulab route requests approve notebook cy@example.edu --expires 2w
```

Path rules can target one group: `--rule /admin=sso@members`, `--rule /share=sso@externals`.

Creating, changing and deleting a route (or a route-backed app) takes effect when saved. For a
route this computer exposes, use `hsulab service stop`.

## Shell completion

`hsulab completion install` (detected shell, or `--shell zsh|bash|fish|powershell`) edits the
user's rc file (one marked block); only run it when the user asks. `hsulab completion status`
shows what is installed; `hsulab completion uninstall` removes it.

## Portal: applications and SSO

Apps come in three kinds: `bookmark` (書籤, a link), `sso` (單一登入應用, OIDC or SAML) and
`hosted` (自架服務: a route, reached `--via direct` at an address or `--via connect` through a
HsuLab Connect machine's service). `app list` shows the kind (`hosted/connect`, `sso/oidc`, …).

```sh
hsulab app list --mine                        # --kind bookmark|sso|hosted|nas|gateway; --directory: 我的應用
hsulab app get <id|slug>
hsulab app categories                         # values for --category
hsulab app create --kind bookmark --slug wiki --name Wiki --url https://wiki.example.org --category 文件 --role member
hsulab app create --kind sso --protocol oidc --slug grafana --name Grafana --category 監控 \
  --url https://grafana.apps.hsulab.net --role member \
  --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
hsulab app create --kind hosted --via direct --slug notebook --name Notebook --upstream 10.70.20.15:8888
hsulab app create --kind hosted --via direct --slug grafana-ui --name Grafana --upstream grafana.monitoring.svc:80   # a Service in the cluster
hsulab app create --kind hosted --via connect --slug lab-gpu --name "GPU Jupyter" \
  --machine gpu-01 --service jupyter --access roles --role member
hsulab app sso set-oidc grafana --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth --enable
hsulab app sso set-saml nas --metadata @sp-metadata.xml --name-id username --enable
hsulab app enable wiki                        # bookmarks and others, once they are ready
hsulab app sso get grafana                    # issuer, discovery URL, client ID or SAML metadata
hsulab app update grafana --listed --category 監控 --directory-role member
hsulab app order grafana notebook wiki        # each after the previous in its section (one change per app; reports what moved)
hsulab app owner candidates grafana           # people and team roles it can be handed to
hsulab app owner set grafana --person ada     # asks; --role <key|name> hands it to a role (every holder manages it; admin = 管理員)
hsulab app icon set grafana logo.png          # PNG, JPEG or WebP
hsulab app icon search server                 # 圖示庫 names (Hugeicons free icons, list ships with the CLI)
hsulab app icon set-preset grafana --icon ServerStackIcon --color 1D5FD1   # glyph on a tile; color with or without #
hsulab app links icon set-preset grafana 文件 --icon BookOpen01Icon --no-background [--glyph-color C62A36]   # or --color; `links icon upload`/`remove` too
hsulab app links add grafana --label 文件 --url https://grafana.com/docs [--role admin]
hsulab app links order grafana 管理 文件
hsulab app favorite grafana                   # pin in your 我的應用 (--off to unpin)
hsulab app token create --name backup --route notebook --expires 720h   # personal access token, shown once
hsulab app token list                         # --admin: every token, scopes, rate limits, rotate
```

New applications may start disabled; an SSO app always does, and while disabled every sign-in
lands on the Portal's generic "invalid or expired request" page. `app create` prints the status
and `next` (both also in JSON): an SSO app without settings is finished with
`set-oidc`/`set-saml … --enable`, anything else with `app enable`. `--enable` does nothing when the
app is already enabled; if enabling fails the settings are still saved and the hint is
`hsulab app enable <slug>`.

`set-oidc`, `set-saml`, `secret`, `rotate` and `revoke` change how a service signs people in and may
break existing integrations: ask first, and expect `recent_login_required` (the hint says to run
`hsulab auth login --step-up`; tokens need it too). `app update` changes only the given flags;
`--role` and `--directory-role` replace the whole list. A hosted app's address, access and path
rules are changed with `hsulab route …` (it accepts the app slug; `hsulab app route …` is the
same). There is no per-app role mapping: an SSO app gets the person's roles in `hsulab_roles`.

The owner (負責人) is always one person or one role: everyone holding the role manages the app;
lab apps belong to the admin role (管理員). There is no "no owner". An owner can hand it only to
an active member or a team role they hold (`role_not_held` otherwise). A self-hosted service and
the single sign-on app linked to its route are one entry with one owner: `app list` shows the
linked app in SIGN-IN, either slug works in commands, and handing on one hands on both.
`app list --mine` is what you own, yourself or through a role. A 直接連線 `--upstream` (and `route probe`) takes an IP
address or an in-cluster Service `<svc>.<ns>.svc[.cluster.local]`. A Service that doesn't exist yet
is saved but not served: the CLI says 「找不到叢集內服務」 and the route starts working about 30
seconds after the Service appears. `blocked_target` means the name resolves somewhere refused
(ExternalName, outside the cluster's Service range, or kube-system).

Team roles (administrators):

```sh
hsulab role list                              # team roles (key team:xxxxxxxx), then system roles
hsulab role create 影像組
hsulab role members add 影像組 ada bob         # username, email or ID
hsulab role members remove 影像組 bob          # asks; names the apps they stop managing
hsulab role get 影像組                         # members and the apps it owns
hsulab role rename team:0a1b2c3d 影像處理組
hsulab role delete 影像處理組                  # shows everything that uses it, then asks
```

System roles can't be renamed, deleted or given members with `hsulab role`; change a person's system
roles with `hsulab user update`. Deleting a role is irreversible: show the preview and ask first.

Route history and diagnosis:

```sh
hsulab route history notebook                 # who changed what, newest first
hsulab route revert notebook --to 12          # saved as a new revision; asks
hsulab route check notebook --anonymous --path /api   # what the gateway decides, and why
hsulab route check notebook --email ada@example.edu
hsulab route sign-out-all notebook            # ends every session on it; asks
hsulab route tokens create notebook --name ci --scope gateway   # service token for token rules, shown once
hsulab route externals settings notebook --request-access --max-session 168h --contact lab@example.edu
hsulab route network remove 10.70.20.0/24     # lists the routes that stop working, then asks
```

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
`user delete` removes the account, its Passkeys and sessions, and hands its apps and mailboxes
to the administrators; the NAS account goes too. It shows the Portal's preview first; run
`user delete <name> --dry-run` and get an OK before the real run. A CLI or API token can't
complete it (the Portal asks for a recent Passkey check): tell the person to delete the member in
the web Portal (成員 → 總覽 → 刪除成員).

## Machines (HsuLab Connect)

`hsulab connect` is the only entry for Connect:

| Command | What it does |
|---|---|
| `hsulab connect machine list\|show\|add\|requests\|…` | Machines you own or that are shared with you |
| `hsulab connect machine service list\|add\|update\|remove` | What a machine publishes (signs its policy) |
| `hsulab connect machine admins <machine> [ssh\|root\|forward]` | What Portal administrators may do; each change is one owner-signed version |
| `hsulab connect service list [machine]` | Published services you can use |
| `hsulab connect service mount\|unmount <service>.<machine>` | Your mounts on this computer only |
| `hsulab connect service forward <service>.<machine> --as-admin` | An administrator reaches a published service, foreground |
| `hsulab connect ssh status\|setup [machine]` | SSH on this computer |
| `hsulab connect doctor [machine]` | Where a connection stops (read-only) |

Never mix the two service groups: `connect service mount` changes only the person's mounts, while
`connect machine service` changes the machine's signed policy and needs the owner's approved device.
`connect machine list` lists machines reached only with SSH too; `connect service list` shows published
services only, so `[]` there does not mean "no machines" (on a terminal the
command says so on stderr; the JSON stays `[]`).

A machine runs `hsulabd`, the daemon that keeps the machine's key and connects it to HsuLab
Connect. Machines are enrolled by a person, not by you.

Never put `sudo` in front of `hsulab`. hsulab is usually in `~/.local/bin`, which is not in sudo's
`secure_path`, so `sudo hsulab …` fails with "command not found". The commands that need root
(`machine add`, `machine reset-lock`, `daemon install|uninstall`) ask sudo themselves for that one step,
with the binary's full path.

- `hsulab connect machine list` and `hsulab connect machine show <machine>` read the machines you can see.
- `hsulab connect machine add` with no flags is guided. It signs the person in through the browser if needed,
  asks "which machine" (this computer, or another one over SSH), proposes a name from the computer or
  remote host name, and makes sure this computer is in the person's device chain (the browser may ask the
  person to approve this computer with a passkey). It then installs hsulabd and enrolls with the
  computer's device key. Installing on this computer asks for sudo; the person types the password at
  sudo's own prompt. Never supply passwords. On Windows the terminal must already be elevated.
- `hsulab connect machine add --code` (method A) enrolls this computer without signing in here. It installs
  hsulabd if needed, prints an enroll URL, a user code and six machine words, and waits. A person
  signed in on another device approves the words on the Portal page. Use it on a headless server with
  no browser. The command asks for sudo when it is not root.
- `hsulab connect machine add --ssh user@host` does the same for a remote machine over SSH: the name defaults to
  the remote host name, and the SSH prompts are the person's to answer. `--name` overrides the name. A
  taken name is retried with the next free `-N`.
- A machine name is a DNS label: lowercase letters, digits and hyphens, 1 to 40 characters, not starting or
  ending with a hyphen. An invalid `--name` is refused before anything changes.
- `hsulab connect machine remove <machine>` shows the routes, grants and local accounts it affects and
  asks for the machine name. Show the preview to the person before you confirm. It does not remove the
  local accounts: to delete them, run `hsulab connect machine accounts remove` first and wait for its result.
  The dashboard can also queue the account removal for when the machine next comes online.
- `hsulab connect machine accounts list <machine>` lists the local accounts hsulabd created on a shared
  machine, with home directory sizes. `hsulab connect machine accounts remove <machine> <account>
  [--keep-home]` removes one: it shows the preview, asks the person to confirm, signs a removal with
  this computer's device key and sends it to HsuLab Connect. Connect answers with a `removalId`
  and the removal is queued until the machine reports a result (24 hours at most). The machine
  runs each `removalId` once and keeps its result. Deleting is irreversible. Ask first and
  show the size; use `--keep-home` when the person wants the files kept.
- `hsulab connect machine service list [machine]` lists a machine's services (protocol, port, whether a
  public app route may use it, and the routes that do). `add --name web --port 8000 [--protocol
  http|tcp|udp] [--public-route]`, `update --name web [--port] [--protocol] [--public-route=false]`
  and `remove --name web` sign the machine's next policy version with this computer's device key
  and upload it, like the dashboard. They work on the machine itself and on any computer the owner
  authorized; leave out `[machine]` on an enrolled machine to mean this one. Only the owner's
  approved devices can sign (Connect refuses others). Turning `--public-route` off stops the routes
  that use the service and removing it deletes them: both ask first (`--yes` skips). `hsulab app
  create --kind hosted --via connect --service <name>` needs the service to be public first.
- `hsulab connect machine requests list` shows the access requests you can decide; `--outgoing` shows the
  ones you made. `hsulab connect machine requests approve <request-id>` shows who asks, the machine, the
  permissions, the SSH accounts, the end of the grant, the requester's device words, its host and
  source address when the request has them, and the grant words, then asks the person to confirm. The
  device's public key comes from the request; the key ID and words must match it, or approval stops.
  After the confirmation it signs the next policy version with this computer's device key and uploads
  it. Approval binds the grant to that device. `hsulab connect machine requests list` shows the end of an
  approved grant. Never approve a request the person has not read the details of; `--yes` is only for
  when they already confirmed. If the approval stops with `requester_device_key_unavailable`, the
  server did not send the device key: ask the requester to request again, do not approve by hand.
  `hsulab connect machine requests deny <request-id>` answers no and also asks first.
- `hsulab connect machine reset-lock` runs on the machine as the normal user, after the person reset their
  device chain on HsuLab Connect. It needs a sign-in made in the last five minutes (`hsulab auth
  login`); if the command says `recent_verification_required`, ask the person to sign in again first.
  It shows the machine words and the new signer-chain words, and the signers that change. Compare them
  with the dashboard, then confirm. Only the machine-key signature runs as root: the command asks
  `sudo` for it, which asks the person for their password (run directly when already root). This computer's device key then links the machine into the new chain,
  and both documents are sent to HsuLab Connect. Grants and services are kept.
- `hsulab device link` authorizes this computer to manage the person's Connect machines, in two steps:
  「1 · 登入帳號」 (sign in, only when needed), then 「2 · 授權這台電腦」. It prints the computer's key
  words and a code, opens the approval page in the Portal, and waits for the person's Passkey (or an
  already authorized computer). Sign-in alone is not enough: machines accept only changes signed by
  approved devices and the Portal can't approve on the person's behalf; each computer does it once.
  Ask the person to compare the words with the page; do not sign anything for them.
- `hsulab device approve` approves a pending device from a computer that is already signed in: another
  computer, or a passkey the person is adding in the Portal (Security › Signing devices), which is how a
  chain started by the CLI gains a passkey. It prints the words of the pending device. Ask the person to
  compare them with the screen before they approve; `--yes` skips the prompt and is for when they have
  already compared.
- `hsulab approve` lists the signatures the person's browser asked for on a device that could not sign
  (for example a lab computer with no Passkey), and with an ID signs one with this computer's device key.
  It prints the request's six words; ask the person to compare them with the screen that asked before they
  confirm. `--deny` refuses. Never approve a request the person did not start.
- `hsulab device reset` starts a new device chain with this computer after the person lost the devices in
  the old one. It revokes every device of the old chain, ends grants that depend on them, and each machine
  then needs `hsulab connect machine reset-lock` (no `sudo`). It is destructive: run it only when the person asks, and let
  them confirm. It signs in again in the browser when the sign-in is older than 5 minutes.
- `hsulab connect machine handover <machine> --to <username>|lab [--previous-owner keep|remove]` changes who controls a
  machine. `--to lab` signs and applies at once with this computer's device key, after the person confirms.
  A person target only gets a proposal: that person must run `hsulab connect machine handover accept <id>` on their own
  computer (it shows six words; the person compares them), and then a current signer runs
  `hsulab connect machine handover complete <id>`. `hsulab connect machine handover list` shows offers waiting for the
  person and open changes on machines they can see; `decline <id>` and `cancel <id>` end a change without
  touching the machine. Only the person decides whether they accept, decline or sign: never accept, decline or
  complete for them, and ask before any step that changes the owner.
- `hsulab connect machine join-token --count N --expires 1h` creates a token for bulk lab enrollment. It
  is shown once; hand it to the person, do not store it.
- `hsulab daemon status` shows whether the daemon runs, is connected and where its log is. `hsulab daemon install` and
  `hsulab daemon uninstall` change the system service and need administrator rights; run them
  only when the person asks, and let them confirm. `hsulab daemon log-level <debug|info|warn|error|default>` changes
  the daemon's log level and restarts it (needs administrator rights; the default is warn, so use info or debug only
  briefly and when support asks).

`machine rename` is not available yet.

## Local forwards (`hsulab connect`)

`hsulabd` gives each machine you can reach one loopback address on this computer, named
`<machine>.hsulab.internal` (for example `gpu1.hsulab.internal`), and mounts its declared services on that
address at the service's own port (`gpu1.hsulab.internal:8888`). It needs the daemon running and a signed-in CLI. hsulabd uses the
machine's own key, which reaches declared services only (yours and those shared with you).

- `hsulab connect service list` (or `hsulab connect service list [machine]`) shows the published services you
  can reach; a machine you reach only with SSH is not in it (see `hsulab connect machine list`).
- `hsulab connect status` shows what is mounted, whether it listens, and any problem.
- `hsulab connect sync` asks the daemon to request the current access view from HsuLab Connect
  (AccessViewRequest). It needs a connected daemon and reports `relay_not_connected` otherwise.
- `hsulab connect service mount <service> [machine]` and `hsulab connect service unmount <service> [machine]` set the
  person's mount preference in HsuLab Connect, on every device, and also apply it on this computer.
  If Connect has no preference setting yet, only this computer changes and the command says so. Ask
  the person before you change a mount.
- `hsulab connect port <machine> <port>` keeps one port of a machine the person owns open on this computer,
  at `<machine>.hsulab.internal:<port>`, through this computer's device key and its own tunnel. It persists
  until `hsulab connect port rm <machine> <port>`; a per-user agent keeps it open and `hsulab connect status`
  shows its state (`listening`, `waiting` or `refused`) and reason. A declared service port is not added
  here: mount the service instead. Ask the person first. Without a device key it fails with
  `device_not_ready`; the fix is `hsulab auth login`.
- `hsulab connect trust <machine>` confirms a machine's changed encryption key. hsulabd stops
  connecting to a machine whose key changed (`connect status` shows the alert) until the person
  confirms it. Run it only when the person says they reinstalled or reset that machine. Ask first.

A forward reaches only what the machine's signed policy publishes. A "target_key_unknown" problem
in `status` means the machine's key is not available to this computer yet; report it, do not work
around it. "requester_unavailable" means this computer has no device chain proof for forwards yet.
An owner port that is `refused` with reason `machine_refused` means the machine's signed policy does not allow
any port for its owner (`ownerAnyPort` is off). Only the person can change that in Portal, by signing a new
machine policy; report it and do not work around it. `local_port_in_use` means another program holds the port,
and `local_port_permission` means the system refuses that port; the person picks another port for either.

## SSH to machines (`hsulab connect ssh`)

`ssh <machine>.ssh.hsulab.internal`, VS Code Remote-SSH and SFTP reach a machine's own sshd
through HsuLab Connect. The owner's existing keys and passwords keep working; Portal-certificate
login is optional per machine and is switched on by the owner.

- `hsulab connect ssh setup` writes one managed block to `~/.ssh/config`, creates the SSH key, signs in when
  needed (browser), and checks every machine the person can reach: online, SSH on, access, signed host
  keys (pinned), the 1-hour certificate (fetched), and the account ssh logs in as. It fixes what it can
  and prints one line per remaining problem with the Portal page or command to fix it. It is idempotent;
  the block goes at the top and ends with `Match all`, so the rest of the file keeps its meaning (it
  also repairs the 0.1.19 block that did not). Changing a person's SSH config is a system change: ask
  first.
- `hsulab connect ssh setup <machine>` and `hsulab connect ssh status <machine>` do the same for that one machine only:
  no other machine is listed, asked for a certificate or contacted. Without a machine they keep checking
  every machine. The JSON is the same report with one entry in `machines`.
- `hsulab connect ssh status` runs the same checks without changing anything. With `-o json`, each machine has
  `ready`, `login`, `route` (`local`, `hsulabd`, `direct`) and `checks` with stable `code`s, for example
  `no_principals` (no account for the person: their Portal username is not a usable account name, or a
  grant narrows it away; the owner maps one under 帳號對應 on the machine's SSH page), `sshd_not_running`
  (the machine reports sshd off), `host_keys_not_reported`, `account_missing` (the account does not exist
  on that machine), `account_system`, `account_not_allowed`, `ssh_disabled`, `machine_offline`. Report
  the `message` to the person; do not change their machine settings yourself.
- Without an 帳號對應 entry, a person with SSH access logs in as the local account with the same name as
  their Portal username. An entry replaces that default. System accounts (root, Linux uid < 1000, macOS
  `_` accounts) are never used by default, and the default never creates an account.
- `hsulab connect ssh uninstall` removes the block, the managed known_hosts and the certificates. The private
  key stays; say so when you report it.
- `hsulab connect ssh proxy <host> <port> [account]` is the ProxyCommand that `setup` configures (ssh passes
  the login name as `account`). You do not run it by hand. It checks the machine first and, when ssh cannot
  get through, prints one line starting with `hsulab:` that says what to do; ssh's "Connection closed"
  follows it. It ends at once when the tunnel ends, for example after the owner cuts access; it then
  exits non-zero without a message, which is normal. A login to the computer you are on goes to its own
  sshd with the same host-key check. It works without the daemon: the CLI's
  device key opens the tunnel directly, and the host keys are checked against the machine key. When
  the login names an account that the owner mapped to the person, shared-server mode is on, and the
  machine does not have it yet, a terminal login asks y/N before anything is created. Without a
  terminal (VS Code) the command creates a pending confirmation, prints the dashboard link where the
  same person approves it, and waits up to 2 minutes for the outcome. An account that already exists
  is not created again; the login continues. A refusal reports Connect's code, for example `shared_server_disabled`
  or `account_not_mapped`. Never answer the y/N prompt for the person.

### Connection diagnosis (`hsulab connect doctor`)

`hsulab connect doctor [machine]` shows where a connection stops. It is read-only: it signs nothing,
changes no policy, mount, SSH config or SSH certificate, and uses the cached Portal access token
for machine checks. TLS and host-key verification remain enabled. Run it when `ssh` reports `relay_unreachable`, `sshd_no_answer` or a timeout, and
report what it found; do not change the machine, its policy or the account to work around a network
problem.

- It tests each transport on its own (`quic` on UDP 443, `tcp` on TCP 443, `ws` for
  `wss://relay.hsulab.net/v1/ws`, `ws-tunnel` for `wss://connect.hsulab.net/v1/tunnel`), with the same
  dial SSH uses, through `dns`, `socket` or `proxy_connect`, `tls`, `ws_upgrade` (both WebSocket
  transports), `inner_tls` (ws-tunnel), and `relay_hello`. The WebSocket probes share the connection
  budget used by those transports. `ws-tunnel` is the transport for networks whose egress proxy inspects TLS (cloud
  sandboxes, company gateways): the proxy may decrypt the outer HTTPS, and the relay's own TLS with the
  device certificate runs inside it, checked against a CA built into hsulab, never the system roots.
  When `ws` shows `http_503` and `ws-tunnel` reaches `relay_hello`, ssh works through the tunnel. With a machine it then opens the tunnel through the
  normal transport race (or hsulabd, or this computer's own sshd, as ssh would) — `target_tunnel` — and
  waits for sshd's first line — `ssh_login`. It does not authenticate; `ssh_login` ok means sshd answered
  and the read-only checks found nothing that stops the login.
- `-o json` gives `transports` with each transport’s `proxy` (host and optional port or empty for direct)
  and `http_status` when an upgrade response was received. The outer TLS stage can include `issuer_cn`.
  It also gives `stages`, each with the stable fields `stage`, `transport`, `code`, `elapsed_ms`,
  `hint` (and `detail` with the error text, never credentials). `code` is `ok`, `skipped` (the stage did
  not run; `hint` says why) or a failure such as `dns_failed`, `dns_not_found`, `network_unreachable`,
  `connection_refused`, `timeout`, `tls_untrusted` (a TLS-inspecting proxy), `client_cert_rejected`,
  `http_503` (a proxy or gateway answered instead of the relay, which asks for the client certificate
  before any HTTP), `proxy_failed`, `inner_tls_untrusted` (inside the tunnel the relay failed the pinned check: update
  hsulab, never add a root to work around it), `tunnel_refused`, `sshd_no_answer`, or a preflight code. `result`
  is `ok` or the code that stops the connection; the exit code is 0 only for `ok`.
- A working Portal sign-in or a fetched certificate does not mean SSH works; only `ssh_login` says the
  machine's sshd answered.

When Portal-certificate login is off, or Connect rate-limits the certificate request, `ssh` uses the
normal keys; set `HSULAB_DEBUG=1` to see why. Each machine has its own certificate under
`~/.config/hsulab/ssh/certs/`, renewed by ssh itself.

Host keys come from the machine's signed host-keys document, so there is no trust prompt. A host
key problem is a signal to report, not to work around by editing known_hosts.

On Windows, set `remote.SSH.useLocalServer` to `false` for VS Code Remote-SSH to HsuLab hosts.
Portal-certificate login is not offered on Windows; key and password login still works there.

## Anything else

`hsulab api <path>` sends an authenticated request (`--site` for the website API, `-X`, `-f`/`-F`
fields, `-q` query, `--input file`). The OpenAPI descriptions are at `/api/openapi.json` (Portal)
and `/api/v1/openapi.json` (website, with `--site`). The same rules about asking first apply.
