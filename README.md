# hsulab

`hsulab` is the command line for HsuLab: the Portal, the lab website and HsuLab Connect. It publishes local services
through the lab gateway, manages applications, routes, single sign-on and accounts, enrolls machines and reaches them
with forwards and SSH, and writes website content. The same binary is `hsulabd`, the machine daemon of HsuLab
Connect.

The CLI calls the same APIs as the web interface and is subject to the same server-side permissions; it has no
administrative shortcuts of its own. Every command can produce JSON, failures carry stable error codes and exit
statuses, and nothing prompts when there is no terminal, so people and coding agents can use it alike.

## Install

macOS and Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex
```

The scripts install the latest release to `~/.local/bin` (or `%LOCALAPPDATA%\Programs\hsulab`)
after checking the archive against the release checksums, and also verify the Sigstore signature
when `cosign` is available. Set `HSULAB_VERSION` to pin a release and `HSULAB_INSTALL_DIR` to
choose the directory. With Go installed, `go install github.com/ncku-hsulab/hsulab-cli/cmd/hsulab@latest`
works as well.

Run `hsulab` as yourself, never as `sudo hsulab`: sudo searches only its own `secure_path`, which does
not include `~/.local/bin`, so it answers "command not found". Commands that need root, such as
`hsulab connect machine add` and `hsulab connect machine reset-lock`, ask sudo themselves for that one step.

Update in place with `hsulab update`. Updates are verified (see [Releases](docs/RELEASING.md)).
The CLI never updates itself; interactive terminals show a notice at most once a day. The machine
daemon `hsulabd` does update itself (see [HsuLab Connect](#hsulab-connect)). On a machine where `hsulabd` is
installed there is one hsulab binary, the daemon's, which `hsulab` on PATH links to; see [hsulabd](docs/DAEMON.md) for
logs, the log level and the layout.

The install scripts also set up tab completion for your shell (`hsulab completion install`) and
print what they changed. Set `HSULAB_NO_COMPLETION=1` to skip it. Completion can be managed any
time:

```sh
hsulab completion install                 # detected shell; --shell zsh|bash|fish|powershell
hsulab completion status                  # what is installed where
hsulab completion uninstall --all         # removes the rc block and the scripts
```

Scripts go to `${XDG_DATA_HOME:-~/.local/share}/hsulab/completions/<shell>/` (fish:
`~/.config/fish/completions/hsulab.fish`). The only edit to your shell configuration is one block
between `# >>> hsulab completion >>>` and `# <<< hsulab completion <<<` in `~/.zshrc`, `~/.bashrc`
(`~/.bash_profile` on macOS when it exists) or the PowerShell profile. `hsulab update` refreshes
the installed scripts.

## Sign in

```sh
hsulab auth login                  # opens the Portal in your browser
hsulab auth login --device         # prints a link and a code to approve from another device
hsulab auth login --scope connect  # only HsuLab Connect, for shared servers
hsulab auth status
```

Over SSH, or on a Linux machine without a display, `login` uses the device flow automatically. Either way you
approve the sign-in on the Portal, which lists it under your signed-in devices as "HsuLab CLI (*host name*)", where
it can be revoked. Tokens are kept in the OS keychain, or in a `0600` file where there is none. See
[Authentication](docs/AUTHENTICATION.md).

## Publish a local service

```sh
hsulab service 8080 --temporary                      # https://heron-0c41f7aa.<username>.apps.hsulab.net, until Ctrl-C
hsulab expose 8080                                   # the same: expose is service --temporary
hsulab service 8080 --temporary --ingress internal   # lab network / VPN only: *.int.hsulab.net
hsulab service 3000 --subdomain notebook --access roles --role member
hsulab service 8888 --member-id <owner-uuid> --member-id <collaborator-uuid>
hsulab service --test                                # a built-in page showing who the gateway says you are
hsulab service 8888 --subdomain jupyter              # kept by a background agent
hsulab service list                                  # what this computer publishes
hsulab service stop jupyter                          # delete the route and remove the agent
```

Routes from `service` are public (`*.apps.hsulab.net`) by default and require a HsuLab sign-in
(`--access sso`); `--ingress internal` keeps one on the lab network and VPN. Bare `hsulab service`
prints examples. `hsulab service --test` serves a page (and `/api/whoami` JSON) with the identity
the gateway passes on: the `x-auth-request-*` headers and whether the signed `X-HsuLab-Identity`
header verifies against the Portal's published keys.

Use Connect by default. For an approved direct upstream choose `--via direct` or give an explicit
`--host`. To keep the old automatic fallback request `--via auto`. A named audience must include the owner.
The gateway checks HTTP requests with the lab WAF. Private Mesh connections use their own rules.

By default the route is **kept** and a background agent for your user keeps its "last seen"
time current: a launchd agent in `~/Library/LaunchAgents` on macOS, a systemd user unit in
`~/.config/systemd/user` on Linux, and a Task Scheduler task that runs at sign-in on Windows.
None needs administrator rights. The agent uses your stored CLI sign-in; if that sign-in expires
or is revoked it logs the problem and keeps retrying, and it removes itself when the route is
deleted on the web. Kept routes stay while the computer is off. Systemd user units run while you
are signed in unless lingering is enabled (`loginctl enable-linger`). Logs:
`~/Library/Logs/hsulab/`, `journalctl --user -u hsulab-expose-<name>`, or
`%LOCALAPPDATA%\hsulab\logs\`. The files are capped at about 8 MB (see [hsulabd](docs/DAEMON.md#logs)).

With `--temporary` (or as `hsulab expose`) the route is **temporary**, like a tunnel: the command
stays in the foreground, prints the URL and reports when the service comes up or stops answering
(if nothing listens yet it waits instead of failing). Ctrl-C deletes the route. The command sends
a heartbeat every 30 seconds, and the Portal deletes the route about two minutes after the last
one, so a crashed process or a computer that went away leaves nothing behind. A route deleted on
the web ends the command with exit status 7; it is never created again.

## Applications, routes and accounts

```sh
hsulab route list
hsulab route update notebook --access sso
hsulab route update notebook --externals             # also let external people sign in by email
hsulab route guests add notebook ada@example.edu --invite
hsulab route requests approve notebook cy@example.edu
hsulab route delete notebook                         # removed from the gateway immediately
hsulab app delete grafana                            # shows what goes with it, then asks
hsulab app create --kind sso --protocol oidc --slug grafana --name Grafana --category Monitoring \
  --url https://grafana.apps.hsulab.net --role member \
  --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
hsulab app create --kind hosted --via connect --slug lab-gpu --name "GPU Jupyter" \
  --machine gpu-01 --service jupyter            # a machine's service through HsuLab Connect
hsulab app owner set grafana --person ada            # hand it on (--role <key|name> for a role)
hsulab route history notebook                        # who changed what; route revert --to N undoes it
hsulab user create --username alice --email alice@example.edu --name "Alice Chen" --role member
hsulab user delete alice --dry-run                   # what deleting an account takes with it
```

## HsuLab Connect

Connect reaches machines that have no public address. `hsulabd` runs on each machine as a system service (launchd,
systemd or a Windows service), keeps one connection to the relay and makes the final access decision: it applies
only policies signed by the owner's device chain, which is rooted in the owner's Passkeys.

Connect 2 uses the machine name and destination port. A configured service and a public URL have separate permissions.

The relay is reached over QUIC, TLS on TCP 443 or a WebSocket, whichever connects first. Behind an egress proxy that
inspects TLS (cloud sandboxes, some company gateways) those fail, and a fourth transport, the WebSocket tunnel to
`connect.hsulab.net`, carries the relay's own TLS inside a WebSocket the proxy may decrypt. The relay's certificate
inside is checked only against a CA built into hsulab, so the proxy sees the destination, timing and volume, never
the content. `HTTPS_PROXY` is honoured; the proxy's CA must be in the system store.

```sh
hsulab connect machine add                          # guided: this computer, another over SSH, or by code
hsulab connect machine add --ssh user@host --name gpu1
hsulab connect machine add --code                   # on the machine: a code and six words to approve elsewhere
hsulab connect machine list
hsulab connect machine show gpu1
hsulab connect machine requests list                # access requests to approve or deny
hsulab connect machine handover gpu1 --to lab       # hand a machine to the lab (or --to <username>)
```

The first time a computer manages machines it is **authorized** once (`hsulab device link`): you approve its device
key with a Passkey or a computer you already authorized. The Portal cannot approve on your behalf. `hsulab approve`
signs a change that a browser without a Passkey asked for, after you compare its six words.

### One-line personal setup

For **a new computer you control**, run the following as the regular OS user who will use Connect.
On Linux or macOS (Bash or Zsh):

```sh
(set -o pipefail && curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh) && "$HOME/.local/bin/hsulab" connect machine add --personal
```

On Windows, use an elevated PowerShell under the same Windows user:

```powershell
irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex; if ($?) { & "$env:LOCALAPPDATA\Programs\hsulab\hsulab.exe" connect machine add --personal }
```

If already installed, run `hsulab connect machine add --personal` alone. Add `--name gpu1` to choose a name.
Sign in if prompted, match the device words and approve the new device once. System installation may
require sudo. The device signs enrollment and access locally. No separate manual Mesh signature is needed.
Each additional computer follows the same process. Previously configured destinations already include
future personal devices of the same owner.

This option installs the SSH client configuration. On Linux and macOS it enables HsuLab certificate login
as **the current local user** over TCP 22 from the owner's other personal computers. The OS must run OpenSSH
(macOS Remote Login). Windows is an outbound SSH client. No additional service ports are granted by this option.
If enrollment succeeded but a later step failed, repair access as below and run `hsulab connect ssh setup`.
Do not enroll the machine a second time. If the daemon is unreachable, check its original OS user and service status. The CLI preserves existing installations when it cannot verify their enrollment.

### Connecting personal computers

With the system daemon, use `<machine>.hsulab.internal` in applications on Windows, macOS and Linux with systemd-resolved.
For example, open `\\nas.hsulab.internal\home` in File Explorer or `smb://nas.hsulab.internal/home` in Finder.
Only authorized, attached peers resolve. Windows adds a scoped DNS rule while Mesh is active. See
[Windows DNS and cleanup](internal/daemon/mesh/README.md#names-on-windows). If names fail, check
`hsulab daemon status` on the source and use the Mesh IP from `hsulab connect service list`.

On each computer you control, run `hsulab connect machine add` once. Follow the terminal prompts to sign in,
authorize that device and install hsulabd. Skip enrollment on computers already listed by `hsulab daemon status`.
The default owner grant covers **all** personal machines on that account, including ones added later. It can
permit TCP, UDP and ping even when SSH is off. A shared host needs a separate access plan.

Before connecting, check each destination with `hsulab connect machine show gpu1` and
`hsulab connect machine mesh gpu1`. The HsuLab account needs a mapping to a local login on the target,
SSH and Portal certificates must be enabled there, and the Mesh grant must permit the login.
An authorized device can apply these changes for the signed-in owner's personal computers without another
interactive confirmation. Use one command per destination. Specify an existing, non-system login.
A private port grants reachability to a running service. It creates no public URL.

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

Without `--apply` this previews the result. The device signs only the changed policies. Repeating
the command keeps existing logins and ports, including pre-existing all-port grants. An explicit mapping
takes precedence over an implicit same-name login. Include that login with another `--account` to retain it.
When you apply an account mapping from an enrolled computer, the CLI repairs its local SSH configuration and key if needed. The same block covers future machines. Check `hsulab connect ssh status gpu1` and test the connection after submission. Run clients under the OS
account that installed hsulabd. On Windows, check both the user CLI and the service version.

For manual review, the following Mesh command replaces the entire owner SSH login list.
It assumes the machine already maps the owner to `alice`.

```sh
hsulab connect machine mesh gpu1 --owner-ssh-account alice
hsulab connect machine mesh gpu1 --owner-ssh-account alice --sign
hsulab connect service list               # what you can use, and how to open it
hsulab connect open gpu1 jupyter
hsulab connect smb setup nas              # shared folders, also after the next login
hsulab connect dial gpu1.hsulab.internal 5432
hsulab connect ssh setup gpu1
ssh alice@gpu1.hsulab.internal
```

- Both computers require hsulabd and signed mesh policies. Connections use WireGuard over a direct path or the encrypted relay.
- Signed-in members can see the network map. While the map is open, machines report each connected peer's identifier, last successful send path, and encrypted byte totals and rates every two seconds. Totals restart when the link reconnects. These live samples include WireGuard handshakes and exclude relay framing, discovery probes, and packet contents. No peer history is saved.
- SSH also requires the account to be authorized for a Connect certificate and a supported target running privileged hsulabd with OpenSSH. Rerun SSH setup after upgrading to replace the old hostname pattern.
- `hsulabd` updates itself only to a release whose Sigstore signature verifies, once no session has been open for
  10 minutes and at the latest 24 hours after it sees the release. It runs no remote commands.

See the [Connect command reference](docs/commands/hsulab_connect.md) and, for the design, the
[security whitepaper](https://github.com/ncku-hsulab/hsulab-connect/blob/main/docs/SECURITY-WHITEPAPER.en.md).

## Website content

```sh
hsulab site validate post.md
hsulab site content create --file post.md --publish
hsulab site content get blog <id> --export post.html   # edit, then:
hsulab site content update --file post.html
```

Local image files the Markdown refers to (for example a `figure.png` next to `post.md`) are
uploaded when the content is created or updated, and the reference is rewritten to the uploaded
image; external image URLs are refused, and publishing needs alt text for every image. `hsulab site media upload` uploads a
single image. See [Website content](docs/CONTENT.md#images).

Keep your own public page up to date:

```sh
hsulab site profile get --export profile.md   # edit, then:
hsulab site profile update profile.md
hsulab site profile photo set me.jpg --kind portrait
```

See [Your public profile](docs/CONTENT.md#your-public-profile).

## Other API calls

```sh
hsulab api /api/v1/me
hsulab api --site /api/v1/publications -q type=CONFERENCE_PAPER --jq '.items[].title'
```

The endpoints are described in the [Portal API reference](https://portal.hsulab.net/api/docs)
and the [website API reference](https://hsulab.net/api/v1/docs); their OpenAPI documents are
`/api/openapi.json` on the Portal and `/api/v1/openapi.json` on the website.

## AI agents

Coding agents such as Claude Code and Codex can use `hsulab` with your own permissions. Paste
this into an agent session and add your task (`hsulab agent prompt` prints the same text):

```
You can work on the HsuLab lab website and Portal through the `hsulab` CLI.

1. Run `hsulab version`. If it is missing, install it:
   macOS/Linux: curl -fsSL https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.sh | sh
   Windows (PowerShell): irm https://raw.githubusercontent.com/ncku-hsulab/hsulab-cli/main/install.ps1 | iex
2. Run `hsulab agent guide` and follow it. The same guide is at https://github.com/ncku-hsulab/hsulab-cli/blob/main/skills/hsulab/SKILL.md
3. Run `hsulab auth status`. If I am not signed in, ask me to run `hsulab auth login` myself. Never ask for or handle my passwords, codes or tokens.
4. Before you publish, delete, or change access or SSO settings, show me exactly what will change and wait for my OK.

My task:
```

- `hsulab agent guide` prints the agent guide built into the binary, so it always matches the
  installed version. The source is [skills/hsulab/SKILL.md](skills/hsulab/SKILL.md), an
  [Agent Skill](https://agentskills.io).
- `hsulab agent skill install` writes the skill to `~/.claude/skills/hsulab/` so Claude Code loads
  it automatically; `--target codex` writes to `~/.agents/skills/hsulab/` (Codex), and `--dir`
  to any skills directory, such as a repository's `.claude/skills`. An existing different copy is
  kept unless `--force` is given; run it again after `hsulab update`.

Agents never sign in for you: `hsulab auth login` and `hsulab auth verify` need a person to
approve in the Portal.

## Output and scripting

| | |
| --- | --- |
| `-o json`, `-o yaml`, `-o table` | Output format. JSON is the default when stdout is not a terminal. |
| `--jq <expr>` | Filter JSON output with a jq expression. |
| `--yes` | Confirm destructive actions; required when there is no terminal. |
| Errors | Printed to stderr as one line and a hint; as `{"error": {"code", "message", "hint", "details", "exitCode"}}` for programs. `HSULAB_DEBUG=1` also prints the details on a terminal. |

Exit statuses: `0` success, `1` error, `2` usage, `3` not signed in, `4` forbidden, `5` conflict
(re-read and retry), `6` invalid input, `7` not found, `8` rate limited, `130` canceled.

Environment: `HSULAB_PORTAL` selects a Portal, `HSULAB_CONFIG_DIR` the settings directory,
`HSULAB_CREDENTIAL_STORE=file` forces the file credential store, `HSULAB_NO_UPDATE_NOTIFIER=1`
silences update notices.

Language: messages follow the system locale — `HSULAB_LANG`, then `LC_ALL`, `LC_MESSAGES`, `LANG`,
then the Windows display language. Any `zh*` locale shows 繁體中文, everything else English
(`HSULAB_LANG=en` or `HSULAB_LANG=zh-Hant` to choose). Commands, flags, error codes and JSON/YAML
output are the same in both. Messages from the Portal and the website are shown as the server
wrote them. On Windows the console is switched to UTF-8 while hsulab runs.

## Security

- Credentials stay in the OS keychain (or a `0600` file where there is none); the CLI never prints them.
- Releases and updates are verified against this repository's Sigstore signature (see [Releasing](docs/RELEASING.md)).
- Accepted risks of the CLI and `hsulabd` are listed in [Authentication](docs/AUTHENTICATION.md#accepted-risks).
- The [HsuLab security whitepaper](https://github.com/ncku-hsulab/hsulab-connect/blob/main/docs/SECURITY-WHITEPAPER.en.md)
  ([繁體中文](https://github.com/ncku-hsulab/hsulab-connect/blob/main/docs/SECURITY-WHITEPAPER.md)) describes the
  whole system.
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Documentation

- [Command reference](docs/commands/hsulab.md), generated from the CLI itself, and
  [manifest.json](docs/commands/manifest.json): every command, its flags and the API operations it
  calls (attached to each release as `hsulab-manifest.json`)
- [Architecture](docs/ARCHITECTURE.md): how the code is organized and how to add a command
- [Authentication](docs/AUTHENTICATION.md): sign-in flows, tokens and credential storage
- [Website content](docs/CONTENT.md): the content file format and the rich-text rules
- [Releasing](docs/RELEASING.md): CI, signed releases and self-update
- [Agent guide](skills/hsulab/SKILL.md): how coding agents use the CLI (`hsulab agent guide`)
- API references: [Portal](https://portal.hsulab.net/api/docs) and
  [website](https://hsulab.net/api/v1/docs), rendered from the servers' OpenAPI documents

## Development

Tool versions are pinned in `mise.toml` (Go, golangci-lint, GoReleaser).

```sh
mise install
mise run ci               # everything CI runs: lint, cross-OS vet, generated files, tests
mise run sync-contracts   # refresh API contracts from sibling portal/ and website/ checkouts
```

Every website and Portal operation in the vendored contracts is either called by a command or
listed with a reason in `internal/apicoverage`; its test fails otherwise. A daily check in the
HsuLab cluster compares the vendored copies with production and alerts the administrators when
they differ (see [Contract drift](docs/ARCHITECTURE.md#contract-drift)).
