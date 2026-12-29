---
name: hsulab
description: Use the `hsulab` CLI for the HsuLab Portal, HsuLab Connect machines and the lab website. Use it to publish, deploy or expose a site or local port (public URL, tunnel, share a port), to add HsuLab single sign-on to an app (identity header, OIDC, SAML), to manage app routes, guests and applications, to list or share lab machines and their services, SSH to a lab machine, mount a shared NAS or SMB folder, manage API tokens, accounts and roles, and to write, edit, publish or delete website content (blog posts, news, pages, publications, the user's own public profile).
---

# hsulab CLI

`hsulab` uses the same APIs as the HsuLab Portal and website, with exactly the permissions of the
signed-in person. A `forbidden` error means their account may not do it; do not look for a way around.

`hsulab <command> --help` has the flags and examples of every command. Reference:
<https://github.com/ncku-hsulab/hsulab-cli/tree/main/docs/commands>.

## Which command

| The user wants to | Command |
| --- | --- |
| publish or deploy a site from this computer, until Ctrl-C | `hsulab service <port> --temporary` (same as `hsulab expose <port>`) |
| give it a URL that stays | `hsulab service <port> --subdomain <name>` |
| see or stop what this computer publishes | `hsulab service list`, `hsulab service stop <name>` |
| change a URL's access, address or path rules | `hsulab route update <route>` |
| let someone without an account in | `hsulab route guests add <route> <email>` |
| find out why a URL refuses someone | `hsulab route check <route> --email <address>` |
| add an app, bookmark or SSO client to the Portal | `hsulab app create --kind hosted\|bookmark\|sso` |
| see lab machines | `hsulab connect machine list`, `hsulab connect machine show <machine>` |
| see or change who may connect to a machine | `hsulab connect machine mesh <machine>` (`--sign` applies it) |
| see what machines publish privately | `hsulab connect service list [machine]` |
| change what a machine publishes privately | `hsulab connect machine service add\|update\|remove` |
| log in to a machine | `hsulab connect ssh setup <machine>`, then `ssh <account>@<machine>.hsulab.internal` |
| use a shared service, or mount a NAS folder | `hsulab connect service list`, `hsulab connect smb setup <machine>` |
| reach a machine's TCP port | `hsulab connect dial <machine> <port>` |
| write a post, news or page | `hsulab site content create --file post.md` |
| add a paper | `hsulab site publication create --file paper.md` |
| edit the user's public page | `hsulab site profile update profile.md` |
| manage people, or team roles | `hsulab user …`, `hsulab role …` |
| make a credential for a script or CI | `hsulab token create` |

Names that look alike:

- `hsulab service` makes a **URL** (a route). `hsulab connect machine service` changes the ports a machine
  publishes on the **private network**. `hsulab connect service list` only reads those.
- A **route** is a hostname on the gateway. An **app** is an entry in the Portal; a self-hosted app has a route,
  and `hsulab route …` accepts the app's slug. There is no `route create`: use `service` or `app create`.
- Three kinds of token: `hsulab token` (scripts call the Portal API), `hsulab route tokens` (a program calls one
  route), `hsulab app token` (a program calls routes as the user).
- Machines are under `hsulab connect machine`.

## Rules

1. **Ask before changes others will see or that are hard to undo.** Show exactly what will change (item,
   fields, who is affected) and wait for an explicit OK in chat before:
   - publishing or unpublishing (`site content publish|publish-update|unpublish|discard`, `site publication
     publish|unpublish|showcase`, `--publish`), and deleting anything;
   - saving the public profile (`site profile update`, `site profile photo set|remove`): it is live at once;
   - anything on the public internet: `hsulab service` without `--ingress internal`, `route update --ingress wan`;
   - access: `--access public|external`, `--externals`, `--role`, `--allow`, `--rule`, `route externals`, `route
     guests add` (`--invite` sends email), `route requests approve`, `route sign-out-all`, `route revert`;
   - machines: anything under `connect machine` except `list`, `show`, `service list`, `requests list` and `mesh`
     without `--sign`, and the delegated personal access workflow below;
   - accounts, roles, tokens, SSO settings (`app sso`, `route sso`) and handing an app on (`app owner set`).
     `user create` and `user invite` send email.
2. **`--yes` is the user's answer, not yours.** Without a terminal, commands that confirm stop with exit 2 and
   change nothing. Most deletions show their impact first, so run them without `--yes`, relay the impact, and add
   `--yes` only after the user approved that action. `publish`, `unpublish`, `discard`, `route update` and `app
   update` never ask: ask yourself first.
3. **Never handle secrets.** Do not ask for, type or store passwords, codes, Passkeys or tokens. Do not run
   `hsulab auth token`. `app sso secret`, `token create|rotate`, `app token create|rotate` and `route tokens
   create|rotate` print a secret once: let the user run them in their own terminal.
4. **People authorize devices.** Leave Passkey approvals, six-word comparisons and sudo passwords to the person.
   Never put `sudo` in front of `hsulab`: commands that need root ask for it themselves.
5. **Work in drafts** and let the user review before publishing.
6. **Prefer dedicated commands** to `hsulab api`, and never use it to get around a refusal.

## Sign-in

```sh
hsulab version
hsulab auth status      # exit 3 when not signed in
```

These wait minutes for a person in a browser. Ask the user to run them in their own terminal:

| Command | When |
| --- | --- |
| `hsulab auth login` (`--device` without a browser) | exit 3: `not_logged_in`, `session_ended` |
| `hsulab auth verify` | `recent_login_required` (exit 4); then retry within five minutes |
| `hsulab device link` | `device_not_authorized` (exit 4): this computer may not sign machine changes yet |

Install, if `hsulab` is missing:

```sh
curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh   # macOS/Linux
irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex        # Windows PowerShell
```

Updating (`hsulab update`) and shell completion (`hsulab completion install`) are the user's call. `hsulab agent guide`
prints this guide for the installed version: read it when a command here does not exist.

## Output and errors

- Output is JSON when stdout is not a terminal; `-o json|yaml|table` chooses. `--jq '<expr>'` filters it and
  prints strings without quotes: `hsulab route list --jq '.routes[].hostname'`. There is no `--json` flag.
- Results go to stdout; progress, notes and errors go to stderr. Read stderr even when the exit status is 0: a
  draft that was not applied and a list cut at its first page (`--all` gets the rest) are reported there.
- An error is one JSON line: `{"error":{"code":"…","message":"…","hint":"…","details":…,"exitCode":N}}`. Follow
  `hint`. Branch on `code` and the exit status, not on `message`, which follows the user's language
  (`HSULAB_LANG=en` for English).

| Exit | Meaning | What to do |
| --- | --- | --- |
| 0 | success | |
| 1 | network or server error | follow `hint`; retry once if it looks transient |
| 2 | wrong command line (`unknown_command`, `unknown_flag`, `missing_argument`, `unexpected_argument`, `usage`), or a confirmation without a terminal | nothing ran: follow `hint`; ask before adding `--yes` |
| 3 | not signed in | ask the user to run `hsulab auth login` |
| 4 | forbidden, or a person must verify or authorize first | see `code` above; otherwise tell the user |
| 5 | changed by someone else meanwhile | read again, reapply the edit, retry |
| 6 | invalid input | fix it using `details` |
| 7 | not found | list the items and check the name |
| 8 | rate limited | wait, then retry |
| 130 | canceled | the user declined; stop |

## Publish a web app

Agree on three things with the user first; the defaults are public and kept.

| Decide | Choices |
| --- | --- |
| How long | `--temporary`: until Ctrl-C. Without it the route stays and a background agent is added to this computer |
| Where | public internet (`--ingress wan`), or lab network and VPN only (`--ingress internal`) |
| Connection | Connect by default. Only use `--via direct` or `--host` for an intentionally direct upstream. |
| Who | any HsuLab account (default), `--member-id <uuid>` for each person including the owner, `--access roles --role <role>`, `--externals` for guests, `--access public` for anyone |

```sh
hsulab service 3000 --temporary --ingress internal
hsulab service 3000 --subdomain notebook --access roles --role member
hsulab service 8888 --member-id <owner-uuid> --member-id <collaborator-uuid>
```

- `--temporary` keeps running: start it in the background of your session. The result comes first, then progress
  on stderr. Exit 7 `route_deleted` means someone deleted it on the web: tell the user, do not run it again unasked.
- `--subdomain notebook` gives `notebook.<prefix>.apps.hsulab.net` (the username by default). `--name` is only the
  display name.
- `mesh_signature_required` (exit 6): the user runs `hsulab connect machine mesh <machine> --sign`, then retry.
  `not_a_signer` (exit 4): only the named owner or an administrator can allow it.

Then work through this list with the values in the JSON result (`url`, `app`, `warnings`):

1. **Warnings.** `warnings[]` has `code`, `message`, `fix` and `docs`. `host_not_allowed` means the framework refuses
   the public hostname and the URL shows an error: make the `fix` in the project, restart it, and run `hsulab route
   check <route> --anonymous`. `checks.hostCheck` is `ok` when the service accepts the hostname, and `not_run` when
   nothing was listening yet: start the service and run the same check.
2. **Listen address.** On a Connect machine (`"via": "connect"`) `127.0.0.1` works. Otherwise the service must listen
   on `0.0.0.0` or the machine's lab address.
3. **Public URL.** Set the app's base URL, OAuth callback URLs and CSRF trusted origin to `app.publicUrl`. TLS ends at
   the gateway and the app receives plain HTTP with `X-Forwarded-Proto: https`: make it trust that header, and
   mark its cookies `Secure`.
4. **WebSocket and live reload** pass through the gateway. If the project sets its own live-reload host or port, point
   it at the public host, port 443, `wss`.
5. **Who the visitor is.** Do not build a login; see the next section.
6. **Test.** `curl -i -H "Host: <app.host>" http://127.0.0.1:3000/` is what the gateway sends. `hsulab service --test`
   publishes a page that shows the identity a service receives. Do not hide a failing check with `--skip-probe`.

Stop it with `hsulab service stop <name>` (asks), or Ctrl-C when temporary. `hsulab service list` shows what runs.

## Configure single sign-on

| The app | Use |
| --- | --- |
| is published with `hsulab service` or as a hosted app, and only needs to know the visitor | the gateway's identity header |
| has its own accounts or sessions and supports OIDC or SAML, or runs outside the gateway | an SSO app: `hsulab app create --kind sso` |

**Gateway identity.** The gateway signs the visitor in and sends `X-HsuLab-Identity`, a JWT valid for 60 seconds. On
every request the app must:

1. verify the signature with the keys at `app.jwksUrl`, accepting only `ES256` (cache the keys; fetch again for an
   unknown `kid`);
2. check `iss` = `app.issuer` and `aud` = `app.audience`, both from its configuration, never from the request;
3. use `sub` as the user ID. `kind` is `member` or `external`; `roles` are Portal roles; service tokens have no `sub`.

`X-Auth-Request-*` headers are unsigned: ignore them unless the token was verified. Without a valid token the visitor
is anonymous. `app.identityAvailable` is false with `--access public`: nobody has to sign in, so most requests have
no identity. Use a JWT library; examples for Node.js, Python and Go are on
<https://docs.hsulab.net> under 在服務裡讀取身分 (the user must sign in there).

**OIDC app.** Create it with `--redirect-uri` set to the app's callback, then `hsulab app sso get <app>` prints the issuer,
discovery URL and client ID. The user runs `hsulab app sso secret <app>` and stores the secret themselves.
With `hsulab app create` or `hsulab app sso set-oidc`, add `--fresh-strong-auth` alongside `--redirect-uri` to require
fresh strong authentication at each sign-in. Omitting the flag preserves this setting. Use `--fresh-strong-auth=false` to turn it off.

## Routes

```sh
hsulab route list                             # --zone member|lab|infra
hsulab route get notebook                     # ID, hostname, app slug or label
hsulab route update notebook --access roles --role member
hsulab route update notebook --member-id <owner-uuid> --member-id <other-user-uuid>
hsulab route update notebook --rule /api=token --rule /admin=sso@members
hsulab route check notebook --anonymous --path /api   # what the gateway decides, and why
hsulab route history notebook                 # who changed what; "more": true means --limit cut it
hsulab route revert notebook --to 12          # asks
hsulab route delete notebook                  # asks; for a route of this computer use `service stop`
```

Changes take effect when saved. A label that several routes share is refused as `ambiguous`: use the hostname.
`--role` and `--rule` replace the whole list.

People without a HsuLab account sign in with an email code when the route lets them in (`--externals` next to
members, `--access external` for them only) and they are on the guest list or match an allow rule. Deny rules win.

```sh
hsulab route update notebook --externals
hsulab route externals show notebook
hsulab route externals allow notebook '*@ncku.edu.tw'
hsulab route guests list notebook
hsulab route guests add notebook ada@example.edu --expires 30d --invite
hsulab route guests revoke notebook ada@example.edu     # ends access everywhere
hsulab route requests list notebook                     # then approve or decline
hsulab route externals settings notebook --request-access --contact lab@example.edu
```

## Applications and SSO

```sh
hsulab app list --mine                        # --kind bookmark|sso|hosted|nas|gateway
hsulab app get wiki
hsulab app categories                         # values for --category
hsulab app create --kind bookmark --slug wiki --name Wiki --url https://wiki.example.org --category 文件 --role member
hsulab app create --kind sso --protocol oidc --slug grafana --name Grafana --category 監控 \
  --url https://grafana.apps.hsulab.net --role member \
  --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
hsulab app create --kind hosted --via direct --slug notebook --name Notebook --upstream 10.70.20.15:8888
hsulab app create --kind hosted --via connect --slug lab-gpu --name "GPU Jupyter" --machine gpu-01 --service jupyter
hsulab app sso get grafana                    # issuer, discovery URL, client ID or SAML metadata
hsulab app sso set-oidc grafana --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth --enable
hsulab app sso set-saml nas --metadata @sp-metadata.xml --name-id username --enable
hsulab app update grafana --listed --category 監控 --directory-role member
hsulab app owner set grafana --person ada     # or --role <key|name>; see `app owner candidates grafana`
hsulab app delete grafana                     # shows what goes with it, then asks
```

- A new SSO app is always disabled, and other apps may be. `app create` prints `enabled` and `next`: finish with
  `set-oidc` or `set-saml` and `--enable`, or with `hsulab app enable <slug>`.
- `--upstream` takes an IP address or a cluster Service (`grafana.monitoring.svc:80`). A Service that does not
  exist yet is saved and works about 30 seconds after it appears. `blocked_target` means the address is refused.
- `--via connect` needs the machine's service to be public first: `hsulab connect machine service update
  <machine> --name <service> --public-route`.
- `app update` changes only the given flags; `--role` and `--directory-role` replace the whole list.
- A new app belongs to its creator (`--zone member`). Administrators can choose `--zone lab` or `infra`.
- An owner is one person or one role; everyone with the role manages the app. A hosted app and the SSO app linked
  to its route share one owner.
- Icons, extra links and order: `hsulab app icon --help`, `hsulab app links --help`, `hsulab app order --help`.

## Machines (HsuLab Connect)

Read these freely:

```sh
hsulab connect machine list                   # [] in `connect service list` does not mean there are no machines
hsulab connect machine show gpu1
hsulab connect machine mesh gpu1              # who may connect: prints a draft, changes nothing
hsulab connect machine service list gpu1
hsulab connect machine requests list          # access requests to decide; --outgoing: the user's own
hsulab connect ssh status gpu1                # what still stops an SSH login
hsulab daemon status                          # hsulabd on this computer
```

`<machine>` is a name from the list, or an ID. Reaching a machine needs hsulabd running on both computers and a
grant in the target's access policy.

### First use on a new personal computer

First distinguish a machine that will receive connections from a trusted computer that will manage the account.
For enrollment alone use `hsulab connect machine add --code`. This leaves no CLI login or personal signing
authority on the target. A later "not signed in" there is expected. Run owner configuration on the already
authorized source computer. For a trusted personal computer, the owner runs `hsulab connect machine add --personal` once in a terminal under their regular OS account.
They sign in, verify the words and approve the device. This installs the daemon and SSH client configuration,
joins Mesh, and enables inbound HsuLab certificate SSH for that local login on Linux/macOS when OpenSSH is
running. Windows supports outbound SSH. Other personal machines of this account can reach TCP 22 on the
new Unix destination. Additional service ports require an explicit request. Do not repeat enrollment on
a registered machine. For an existing device use the delegated workflow below.

### Delegated personal access

When the owner has asked you to manage their personal machines, you may apply the requested login mappings
and private service ports from a device they already authorized. No extra prompt is required for each signature.
Use this only for the same owner's PERSONAL destinations. The source includes **all** their personal machines,
including future ones. Check `hsulab connect machine show gpu1` and the Mesh draft before changing a target.
Online means the destination can reach Connect. If a requested account mapping is missing, preview and apply it
on the authorized source first. An SSH failure before that step cannot establish a network outage.
Use the destination's actual machine name and local login, even when its Portal username is different.

In a new session start with `hsulab connect machine list`, `hsulab connect network` and
`hsulab connect ssh status gpu1`. Use `ssh alice@gpu1.hsulab.internal` with the actual destination
login. A Mesh rule for port 22 alone does not authorize an account. For a private lab service use
`hsulab connect machine service --help`. For a gateway URL with WAF and sign-in controls start with
`hsulab service --help` and check the audience before making changes.

The CLI is per user. The daemon is system-wide. A remote login mapping does not change local daemon
access. Only for an explicit OS operator change, a human administrator runs
`hsulab daemon handoff alice` locally in a terminal. Check the old and new accounts before confirming.
This restarts the service and transfers local Mesh access, preserving machine identity and Portal
ownership. Old Portal credentials are neither copied nor revoked. Sign in as the new user and run
`hsulab connect ssh setup` there. Do not purge the daemon to repair a login.

Personal enrollment enables inbound SSH by default on Linux and macOS. Use
`hsulab connect machine add --personal --no-ssh` for outbound only. If the current OS user is
not an ordinary login, choose a local account or skip inbound SSH. Never guess from the Portal name.
If port 22 is not listening, the terminal asks before starting the installed Linux OpenSSH service
for this boot or enabling macOS Remote Login until turned off. This can expose SSH beyond Connect.
Only the user should answer that prompt. Neither noninteractive enrollment nor `--yes` grants consent.
No firewall edits or package installs are performed. A skipped or failed start needs no re-enrollment.
For an authorized owner's SSH mapping prefer `personal` over a Mesh-only edit. Use
`--replace-account` only for a specified obsolete login. It preserves other logins. On a sole-owner
machine the web terminal follows the login. Shared access needs separate review.

```sh
hsulab connect machine personal gpu1 --account alice --port TCP:8888
hsulab connect machine personal gpu1 --account alice --port TCP:8888 --apply
hsulab connect machine personal gpu2 --account bob --apply
hsulab connect machine personal gpu3 --replace-account oldlogin --account alice --apply
hsulab connect machine personal workstation --port UDP:5000 --apply
```

Repeat per destination with its actual existing login and requested ports. A login enables SSH and HsuLab
certificates, sets the owner's account mapping and allows SSH on the owner Mesh grant. A port alone leaves
SSH unchanged. Preserve the intended same-name login explicitly when adding its first mapping.
Existing signed privileges stay, even when `ownerPorts` is already `all`. Only an unconfigured owner grant starts
with the requested ports. To advertise an existing private service, use `hsulab connect machine service add gpu1 --name notebook --port 8888`
within the owner's requested scope. Do not add a public route.

A result of `submitted` still needs verification. If Mesh submission fails after SSH was saved, inspect the two
policies and retry just the requested configuration. An unchanged policy needs no new signature.
With an account and `--apply`, the enrolled source computer also repairs its local SSH configuration.
A new destination matching the existing wildcard requires no repeat setup. For an older source with a missing
block or key, run `hsulab connect ssh setup gpu1` once under the installation owner as part of the requested task.
An incoming SSH request's `reviewUrl` opens the Portal review for web terminal access. Do not promise native
SSH to a different owner. LAB join tokens pin the issuing administrator’s chain. Only the person may create,
handle and redeem those single-display secrets.
Stop for an ownership change, a revoked signer, a restricted device grant or a pending reduction.
Do not switch to administrator access, remove restrictions or answer human review prompts.

### Change who may connect

`mesh` with flags prints the changed policy as a draft and exits 0. **Nothing is applied until a person runs the same
command with `--sign` in a terminal**; there is no `--yes`. The JSON says `"draft": true` and has the `signCommand` to give them. Work this way:

```sh
hsulab connect machine mesh gpu1 --role Member --role-port TCP:445          # you: check the draft
hsulab connect machine mesh gpu1 --role Member --role-port TCP:445 --sign   # the user: review and sign
hsulab connect machine mesh gpu1                                            # you: confirm that the grant is there
```

- `--role` takes the role's name or UUID and needs `--role-port`. Access ends after 30 days without use unless
  `--no-idle-expiry` is given. `--remove-role` ends it.
- `--group <uuid>` is for the machines in a machine group. A new grant without `--group-port` allows every port.
- The owner's other personal machines reach all ports by default. `--owner-ssh-account alice` adds SSH logins
  for them; `--no-owner-access` removes the grant.
- `--gateway-port` replaces the ports the gateway may reach, `--add-gateway-port` adds one. Neither creates a
  URL; `hsulab service` does both steps.
- `--terminal-account` replaces the accounts of the web terminal.
- An open port gives no SSH login, and SSH gives no ports.

### Other changes

Ask first. They are signed with this computer's key.

| Command | What it does |
| --- | --- |
| `hsulab connect machine service add gpu1 --name web --port 8000 --public-route` | publish a port; `--public-route` lets an app route use it |
| `hsulab connect machine service remove gpu1 --name web` | also deletes the routes that use it |
| `hsulab connect machine requests approve <request-id>` | grant a request; one for SSH stops with `request_needs_share` and the Portal page to use |
| `hsulab connect machine admins ssh gpu1 --accounts alice` | let Portal administrators log in; also `root`, `forward` |
| `hsulab connect machine accounts remove gpu1 alice --keep-home` | delete a local account; without `--keep-home` its files too |
| `hsulab connect machine handover gpu1 --to ada` | offer the machine to someone (`--to lab` applies at once) |
| `hsulab connect machine remove gpu1` | end all access to it; local accounts stay |

Only the person runs these, in a terminal: `hsulab connect machine add` (enroll this computer; `--ssh user@host` for
another, `--code` without a browser), `hsulab connect machine reset-lock`, `hsulab connect machine handover accept`,
`hsulab device link|approve|reset`, `hsulab approve`, `hsulab daemon install|uninstall`.

The user renames a machine in the Portal (HsuLab Connect, the machine's settings) and confirms its connections there
with a Passkey; it is unreachable until then. Never remove and add a machine to rename it: that ends its grants and URLs.

### Share a machine or service

1. `hsulab connect machine service add nas --name files --port 445 --protocol tcp` registers the service (ask first).
2. The user signs who may reach the port: `hsulab connect machine mesh nas --role Member --role-port TCP:445 --sign`.
3. The people it is for need a computer enrolled with `hsulab connect machine add`. A web app for people without one
   gets a URL instead: see "Publish a web app".

### Use a shared service

Use the full Connect name, e.g. `gpu1.hsulab.internal`, for a machine, with the port listed for the service.
On a lookup failure check `hsulab daemon status` on the source and `hsulab connect service list` for the current
Mesh address and access. SSH can work through its proxy even when system DNS is unavailable. Do not add static
hosts entries, change the default DNS server or broaden a grant to fix name resolution.

```sh
hsulab connect service list             # services the user can use, their addresses and how to open them
hsulab connect service list nas         # one machine
hsulab connect open nas                 # opens it by type; asks when there are several
hsulab connect smb setup nas            # the user runs it: asks for the SMB account and password, then mounts
hsulab connect smb setup nas projects   # one folder
hsulab connect smb status               # what is mounted, and what stops it
hsulab connect smb uninstall nas        # unmounts and deletes the stored password
```

`smb setup` reconnects at sign-in; `--once` mounts one time. Never ask for the SMB password: the user types it, or a
script of theirs pipes it with `--password-stdin`. Without a terminal these commands fail at once with a code and the
next step. All take `-o json`.

### SSH

For any number of computers, record each machine name, owner, kind and intended local login separately. On each source, check `hsulab daemon status` and `hsulab connect ssh status gpu1` for each destination. A successful account login alone does not enroll a computer. Keep an existing enrollment. For a new computer, have its owner complete the terminal prompts for device authorization and installation once.

Use the local account specified for that destination. Never guess it from an email address. The owner grant covers the same owner’s other personal machines, including future ones. The Mesh SSH account list, the machine’s account mapping and the client SSH configuration are separate. An administrator grant would affect other administrators too. Do not use it to repair a personal login.

If the client reports `daemon_owner_unknown`, `mesh_owner_required` or `local_daemon_unreachable`, check the source OS user and
`hsulab daemon status`. An active system service may reject a different local account. Keep the daemon
owner and its keys unchanged. An older Windows daemon may also need its update.

The ready flag only covers preflight checks. For a requested connection, verify the remote identity with `ssh -o BatchMode=yes alice@gpu1.hsulab.internal id -un`. Check the reverse direction separately when requested. Report unavailable routes, missing grants and pending changes per machine.

`hsulab connect ssh setup gpu1` writes one managed block to `~/.ssh/config` and checks the machine; then
`ssh alice@gpu1.hsulab.internal` works with a certificate that renews itself. `hsulab connect ssh status gpu1` says what is
missing. `hsulab connect ssh uninstall` removes the block.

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
hsulab site content list --kind blog --query gpu       # find the ID (--mine, --status DRAFT|PUBLISHED, --all)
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

## Users and roles (administrators)

```sh
hsulab user list --query alice                # first page; --all for everyone
hsulab user get alice
hsulab user security alice                    # sign-in methods and sessions
hsulab user create --username alice --email alice@example.edu --name "Alice Chen" --role member
hsulab user update alice --add-role website:editor
hsulab user delete alice --dry-run            # what goes with the account
hsulab role list                              # team roles (key team:xxxxxxxx), then system roles
hsulab role create 影像組
hsulab role members add 影像組 ada bob
hsulab role delete 影像組                      # shows everything that uses it, then asks
```

- `user update --role` replaces all roles; prefer `--add-role` and `--remove-role`.
- `user disable` ends the person's sessions and `user reset-mfa --reason …` forces re-enrolment.
- The CLI can only preview `user delete`. The person deletes the member in the Portal: 成員 → 總覽 → 刪除成員.
- `hsulab role` changes team roles only. System roles are changed with `hsulab user update`.

## Tokens for scripts and CI

With `HSULAB_TOKEN=hsp_…` set, commands use that API token instead of the sign-in. It works for the Portal API only,
within its scopes. `site`, `connect` and `auth verify` fail with `session_required` (exit 3);
`insufficient_scope` (exit 4) names the missing scope.

```sh
hsulab token scopes
hsulab token list
hsulab token create --name ci-deploy --scope apps:read --expires 90d   # the user runs it: the secret is shown once
hsulab token rotate ci-deploy                 # the old secret works 24 more hours (--overlap 0–24)
hsulab token revoke ci-deploy                 # asks; stops working at once
```

A token lasts at most a year and never has administrator rights. Creating and rotating need `hsulab auth verify`.

## Anything else

`hsulab api <path>` sends an authenticated request (`--site` for the website API, `-X`, `-f`/`-F` fields, `-q`
query, `--input` file). The OpenAPI descriptions are at `/api/openapi.json` (Portal) and `/api/v1/openapi.json`
(website, with `--site`). The rules about asking first apply.
