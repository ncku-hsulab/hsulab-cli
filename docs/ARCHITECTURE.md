# Architecture

## Principles

- **The server decides.** The Portal and the website own business rules, validation and
  authorization. The CLI turns flags and files into the same requests the web interface sends
  and presents the answers. When a capability is missing, the server API is extended; the CLI
  never re-implements a rule to work around it.
- **Contracts are generated.** Request and response types come from the servers' OpenAPI
  documents (`internal/api/portal`, `internal/api/site`). Where a command builds a request from
  user files, field names are checked against the generated request types rather than a copy.
- **Machine-first output.** Every command prints one value. Tables are a view of that value for
  terminals; JSON and YAML always contain all of it. Errors have stable codes and exit statuses.
- **Features are independent.** A command package depends on shared infrastructure, never on
  another feature.

## Layout

```
cmd/hsulab/            process entry point
internal/app/          wires production dependencies, runs the tree, renders errors
internal/cmd/root/     assembles the command tree and global flags
internal/cmd/<feature> one package per feature: commands plus the feature's API calls
    authcmd/           auth login | logout | status | token
    agentcmd/          agent guide | prompt | skill install: help for coding agents
    apicmd/            api: authenticated raw requests
    route/             expose (temporary, --service, list, stop), route …: app routes and probes
    completioncmd/     completion install | status | uninstall, and the per-shell scripts
    application/       app …: catalog entries and OIDC/SAML settings
    user/              user …: account administration
    site/              site …: content, publications, media, taxonomy, schema, validate
    updatecmd/ versioncmd/ configcmd/
    connectcmd/        connect …: service list, open, dial and the groups below it
    smbcmd/            connect smb …: shared folders through each system's own SMB client
internal/connectview/  what a person can use on Connect: service types, shares, why a port does not answer
internal/cmdutil/      Factory (dependency injection), confirmations, input helpers
internal/clierr/       error model: codes and exit statuses
internal/api/          HTTP transport: bearer auth, one retry after refresh, error mapping
internal/api/portal/   generated Portal types (trimmed contract + oapi-codegen)
internal/api/site/     generated website types
internal/auth/         OAuth flows, token refresh, credential storage
internal/richtext/     website rich-text schema, validator, Markdown conversion
internal/netcheck/     local network position for expose
internal/whoami/       the `expose --test` page: identity headers, X-HsuLab-Identity JWS check
internal/update/       release lookup, Sigstore verification, binary replacement
internal/output/       JSON/YAML/table printing and jq
internal/config/       settings file
internal/fsutil/       atomic writes and renames that wait out Windows file locks
internal/i18n/         message language (locale, HSULAB_LANG), per-package catalogs, Windows UTF-8 console
internal/cmdtest/      test harness: commands against fake servers
internal/apicoverage/  which command calls each API operation, and why the others have none
skills/                Agent Skills shipped with the CLI (embedded by agentcmd)
tools/                 sync-contracts.sh + trimspec + jsonfmt (contract vendoring), genicons
                       (圖示庫 icon names from the Portal's Hugeicons package), contractdiff
                       (drift report), gendocs (command reference and manifest.json)
```

## Request flow

```mermaid
flowchart LR
  Flags[flags / content file] --> Cmd[feature command]
  Cmd -->|Factory.Portal / Factory.Site| Client[api.Client]
  Client -->|Manager.Token| Auth[auth.Manager]
  Auth -->|refresh, under file lock| Token[Portal token endpoint]
  Client -->|Bearer| API[Portal /api/v1 or website /api/v1]
  API --> Client --> Cmd --> Printer[output.Printer]
```

1. A command parses flags into an options struct and validates what can be checked locally
   (formats, mutually exclusive flags, rich-text rules).
2. It asks the Factory for an API client. The client obtains an access token for that API from
   the auth manager, which refreshes it under a cross-process lock when needed.
3. Server errors become `clierr.Error` values: the server's error code is kept, the HTTP status
   selects the exit status, and the server's details are passed through.
4. The command prints the result through the printer selected by `--output` and `--jq`.

## Exposures and leases

`hsulab expose` creates the route with a Portal lease. The Portal owns the lifecycle; the CLI
only keeps the lease alive and reacts to what the server answers.

```mermaid
sequenceDiagram
  participant CLI as hsulab expose
  participant P as Portal
  CLI->>P: POST /admin/app-routes {lease: temporary|service, leaseDevice}
  CLI->>P: POST /admin/app-routes/publish
  loop every 30 s (temporary) / 60 s (service agent)
    CLI->>P: POST /admin/app-routes/{id}/heartbeat
    P-->>CLI: 200 lease, or 410 route_deleted / 404
  end
  Note over CLI,P: Ctrl-C: POST …/{id}/delete (the Portal publishes the removal)
  Note over P: temporary lease not renewed for 120 s: the Portal deletes the route
```

- **Temporary** (default): runs in the foreground (`route/expose_lease.go`). Port checks report
  the service coming up or going away; failed heartbeats are retried. SIGINT/SIGTERM delete the
  route. 410/404 end the command with `route_deleted` (exit 7) and nothing is re-created.
- **Service** (`--service`): `route/expose_agent.go` writes a per-user agent definition (launchd
  plist, systemd user unit, Task Scheduler XML with a logon trigger, least privilege) that runs
  the hidden `hsulab expose agent --route <id> …`. The agent heartbeats, backs off on network and
  sign-in failures, and uninstalls itself only after the Portal answers 410/404 for the route.
  Every path and the command runner live in `agentHost`, so tests install into a temporary home
  without loading anything into the real service manager.
- **Test** (`--test`): `route/expose_testserver.go` serves `internal/whoami` on a free port of
  the chosen upstream address and exposes it as a temporary route. The page verifies
  `X-HsuLab-Identity` (ES256/EdDSA compact JWS; `iss` = Portal origin, `aud` = route host)
  against `{portal}/.well-known/hsulab-gateway-keys.json`, cached and refetched for unknown
  key IDs; an absent header is shown as 「尚未提供簽章」.
- Deleting a route (`route delete`, `app delete` of a route-backed app, `expose stop`, Ctrl-C)
  takes effect at once: the Portal publishes only that removal and answers with the gateway
  version (or `removalPending` while it retries).
- New routes from `expose` default to `--ingress wan`; when the Portal has no WAN entrypoint the
  default (not an explicit flag) falls back to internal with a note.
- This computer's exposures are recorded in `<config dir>/expose/<route id>.json` for
  `expose list` and `expose stop`. Records of temporary exposures whose process is gone are
  dropped; their routes expire on the Portal.

## Shared folders

`hsulab connect smb` works for any machine with TCP 445. One flow (`smbcmd/flow.go`) checks the machine, signs in
with a small SMB client to list folders and prove the password, and only then changes this computer through a
`mounter`:

| System | Password | Mount | At login |
|---|---|---|---|
| macOS | login Keychain (internet password, as Finder) | NetFS, under `/Volumes` | LaunchAgent runs `connect smb mount` |
| Linux desktop | Secret Service (the item gvfs uses) | `gio mount` | XDG autostart runs `connect smb mount` |
| Linux server | `/etc/hsulab/smb/*`, root only | `cifs` in `/mnt/<machine>` | marked `/etc/fstab` block, mounted on first use |
| Windows | Credential Manager | network drive | a sign-in entry connects it after checking the machine |

A password travels only through a pipe or an in-process call, never in arguments or the environment.
`connect-smb.json` in the config directory records what setup made, without the password, so uninstall undoes exactly
that. On a Linux server one hidden command (`connect smb system`) runs as root through sudo, reads its request from
stdin and checks every field again. The Portal can fill in the account name
(`GET /api/v1/me/machine-accounts/{machineId}`); any failure there means nothing to fill in.

`smbcmd/e2e_samba_test.go` runs the flow with the real mounter against a disposable Samba server.

## Shell completion

`completioncmd` writes cobra's completion scripts to hsulab's data directory (fish: its own
completions directory) and owns exactly one marked block per rc file, which it replaces or
removes without touching anything else. `hsulab update` runs `completion refresh` (hidden) with
the new binary, which rewrites only the scripts that are installed. The install scripts call
`hsulab completion install --auto`, which skips unknown shells; all logic stays in Go.

## Adding a command

1. Find the endpoint in the server's OpenAPI document. If it does not exist, add it to the
   server first, with the same authorization as the web interface.
2. Refresh contracts with `mise run sync-contracts`; add the path prefix to the `trimspec` list
   in `tools/sync-contracts.sh` if the Portal endpoint is new to the CLI.
3. Add the command to the feature's package (or a new `internal/cmd/<feature>` package wired in
   `internal/cmd/root`). Keep the feature's API calls in the same package.
4. Destructive commands confirm with `cmdutil.Confirm` and accept `--yes`; use the server's
   impact preview and version or impact keys where it offers them.
5. Put the command's human messages (errors, hints, status lines, prompts) in the package's
   `messages.go` catalog in English and 繁體中文; codes, flags and JSON stay English.
6. Map each operation the command calls in `internal/apicoverage` (`Site` or `Portal`), and
   remove any exception it replaces.
7. Test the behavior with `internal/cmdtest` against a fake server: the requests sent, the output
   and the exit status. Run `mise run ci`, which also regenerates `docs/commands`
   (including `manifest.json`, released as `hsulab-manifest.json`).

## Contract drift

The check runs inside the HsuLab cluster, not on GitHub Actions: Cloudflare answers
GitHub-hosted runners with 403. The `hsulab-contract-drift` CronJob (hsulab-infra,
`clusters/lab/infrastructure/contract-drift`) clones `main` of this repository every day, runs
`tools/sync-contracts.sh` (the script `mise run sync-contracts` also uses) against the production
website and Portal services, and fails when `internal/api` or `internal/richtext` changes. Its log
lists the added, removed and changed operations (`tools/contractdiff`). A failed run raises the
`HsuLabContractDrift` alert, which Portal sends to administrators. It needs no token and never
pushes. The Connect contract has no public URL and is synced only from a sibling checkout.

To fix drift, sync from production and open a PR (see [Releasing](RELEASING.md#api-contracts)).

## Conflicting revocations (L-5)

If two verified key-revocation documents name the same device key and chain length but different heads, the
conflict is recorded and the key is refused from that chain length on every head. The position is stored with
`ConflictHead` (an empty head that matches no canonical chain), so links the key signed up to that length are refused
on all forks. This is the restrictive choice: a fork cannot be used to keep a revoked key alive. The conflict is kept
in the directory watermark until a later, consistent revocation is verified, and it is logged once per key.
