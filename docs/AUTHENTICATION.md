# Authentication

The CLI is an OAuth 2.0 public client of the Portal's OpenID Provider (`hsulab-cli`, a native
application registered in the Portal itself). It holds no client secret.

## Sign-in flows

`hsulab auth login` first reads `GET /api/v1/cli/config` from the Portal (issuer, client ID and
the two API resources) and the issuer's discovery document.

**Browser** (default on desktops): Authorization Code with PKCE (S256) and a loopback redirect
(`http://127.0.0.1:<random port>/callback`, RFC 8252). The CLI opens the authorization URL; the
Portal asks you to sign in if needed and to approve "HsuLab CLI" for this device. After 核准 or
拒絕 the Portal shows the result and hands it to the local listener, which checks the request's
`state`, exchanges the code and then shows its own page: 已登入 HsuLab CLI, 已取消登入, or
登入未完成 with the reason. In the installed Portal app the hand-over opens in a browser tab
rather than the app window. Each sign-in link can be approved or denied once; opening it again
shows that it was used, and `hsulab auth login` starts a new one.

**Device** (`--device`, or automatically over SSH and on Linux without a display): Device
Authorization Grant (RFC 8628). The CLI prints a link and a code such as `WDJB-MJHT`. Open the
link on any device, sign in, check that the Portal shows the same code, the device name and
address, and approve. With `--device` on a desktop the CLI also opens the link in the local
browser with the code filled in (not with `--no-browser`). The code expires after ten minutes and
works once.

Both flows send `device_name` (the host name, or `--device-name`) and request the Portal API and
website API resources (RFC 8707).

## What a sign-in is

Approving alone signs nothing in: the Portal creates the CLI's session only when the CLI
redeems its code, within ten minutes and while the approving browser is still signed in. A
cancelled or closed CLI therefore leaves nothing behind. The session is a separate Portal
session, listed under the account's signed-in devices as "HsuLab CLI (*device name*)". It lasts
30 days and has exactly the permissions the account has in the web interface; roles are read
from the server on every request, never from the token. Signing out of the browser does not end it. Revoking it there, `hsulab auth logout`,
disabling the account or signing out everywhere ends it immediately.

A sign-in can be narrowed to HsuLab Connect with `hsulab auth login --scope connect`, for a shared
server that only needs to reach its machines. Its session may only create Connect tokens and read its own
identity and status: it cannot administer the Portal, sign device links, or manage other sign-ins. The
sign-in names this computer's enrolled machine when there is one (`hsulab_machine_id`; it grants nothing),
and `hsulab auth status` shows the access as "僅限 Connect". A web session can lower a sign-in to connect
(登入裝置), but never raise it again.

Some actions need an identity check from the last five minutes, exactly as in the web
interface: changing an application's OIDC or SAML settings, creating or rotating client secrets,
and changing NAS access. They fail with `recent_login_required` (exit 4). `hsulab auth verify`
runs the sign-in again with `max_age=0`; the Portal checks your identity (passkey, or email code
plus authenticator when enabled) before you approve, and the new sign-in may perform those
actions for five minutes. The previous sign-in is revoked. A person must approve, so coding agents
should ask their user to run it. Changes to your own sign-in methods remain web-only.

## Tokens

- A **refresh token** is issued at sign-in and rotated on every use. Reusing an old one makes the
  Portal revoke the whole sign-in, so the CLI refreshes under a file lock
  (`credentials.lock`) and re-reads stored credentials before each refresh. Parallel CLI
  processes, such as several agents, therefore share one sign-in safely.
- **Access tokens** are opaque, about five minutes long, and bound to one API (audience). The CLI
  obtains one per API from the refresh token and caches it until shortly before expiry. A token
  rejected with HTTP 401 is replaced once, transparently.

`hsulab auth token [--resource website]` prints a current access token for tools that cannot use
`hsulab api`. Treat it as a secret.

## Credential storage

Credentials live in the operating system's keychain (macOS Keychain, Windows Credential Manager,
Secret Service on Linux) under the service `hsulab-cli`, one item per Portal. Windows Credential
Manager holds at most 2560 bytes per item, so credentials larger than 2 KiB are split over
numbered items (`<portal>#1`, `<portal>#2`, …) and the main item records how many there are. Where no keychain is
available, typically on headless servers, they are stored in `credentials.json` in the settings
directory with permissions `0600`; `hsulab auth status` shows which store is in use.
`HSULAB_CREDENTIAL_STORE=file` forces the file store; so do the automation variables below.

The settings directory is `$HSULAB_CONFIG_DIR`, else `$XDG_CONFIG_HOME/hsulab`, else
`~/.config/hsulab` (`%AppData%\hsulab` on Windows).

## Automation test account

An automation account (created by an administrator in the Portal) signs in with an Ed25519 key instead
of a browser, for end-to-end tests. Set both `HSULAB_AUTOMATION_KEY=/path/to/key.pem` and
`HSULAB_AUTOMATION_USER=<username>`; one without the other is a usage error. Then `hsulab auth login`,
the automatic sign-in before commands such as `machine add`, and re-verification:

1. `POST /api/v1/cli/automation/challenge` with `{"username", "keyId"}`;
2. sign the JCS (RFC 8785) bytes of `{"type": "hsulab.automation-login/1", "origin", "username",
   "keyId", "challenge", "issuedAt"}` (UTC, whole seconds) with the key;
3. call the token endpoint with `grant_type=urn:hsulab:params:oauth:grant-type:automation-key`,
   `client_id`, `challenge_id`, `assertion` and `signature` (both base64url), every `resource` and the
   normal `scope`.

The result is stored like any sign-in, so refresh and revocation are unchanged. Every sign-in is fresh,
which also serves as re-verification. With either variable set, credentials and the device key are
files under the settings directory and the OS keychain is never touched.

The key file is PKCS#8 PEM (mode `0600`); its public key is the base64url of the raw 32 bytes and its
key ID is `sha256:` plus the hex SHA-256 of those bytes. The hidden `hsulab automation keygen [--out
PATH]` creates one and never overwrites a file.

In a container without systemd, start the daemon by hand and enroll with the hidden `--no-service`,
which only the automation account may use, as root:

```sh
export HSULAB_CONFIG_DIR=/hsulab HSULAB_AUTOMATION_KEY=/secrets/robot.pem HSULAB_AUTOMATION_USER=robot
hsulab daemon run &              # add --portal ORIGIN for a non-production Portal
hsulab connect machine add --no-service --name ci1 --yes
```

## Accepted risks

- **A MACHINE key reaches declared services only.** Every enrolled machine is linked into its owner's
  chain as a MACHINE key, which hsulabd opens streams with. A target gives that key:
  - its owner's user and role grants, for service forwards;
  - on the owner's own personal machines, forwards to the services the target's policy declares (what
    owner mounts need; on Linux the mount serves only the owner's account and root).

  Everything else is refused, even on the owner's own machines: any port that is not a declared service,
  SSH, administrator access and, on a lab machine, owner access. Root on one machine therefore cannot pivot
  to its owner's other machines beyond their declared services. Owner ports (`hsulab connect port`) and
  `hsulab connect ssh` use the person's device key through their own tunnel, not the machine key; on a
  computer without a device key the CLI says to run `hsulab auth login` (`device_not_ready`). This narrows
  the owner-level MACHINE link accepted on 2026-12-02.
- **Mounts on macOS and Windows are open to every local account.** On Linux hsulabd serves a mount's
  local connection only from the owner's account or root (it reads the socket's uid from
  `/proc/net/tcp`). macOS and Windows offer no such lookup without privileged APIs, so there any
  local account can use the owner's mounts. Shared computers run Linux.
- **Portal stream keys come from the Portal origin over TLS.** hsulabd trusts exactly the key set
  `https://<portal>/` serves now, checked with the system's TLS roots (as Teleport and Headscale trust
  their control server); a key that leaves the set stops verifying at once. Someone who can get a
  publicly trusted certificate for the Portal's name could serve other keys.
- **A relay REMOVE command is obeyed.** It only takes the machine away (a reduction): keys,
  accounts and passwords stay.

## Known limitations

- **Portal-certificate logins are bound to a device.** A certificate's key ID names the device key it was issued
  to, and sshd accepts it only through a tunnel that device opened, on the machine whose policy holds the grant.
  sshd drops the principals helper's output, so the helper sends each answer to the system log: on the machine,
  `journalctl -t hsulabd-principals` shows every allowed or refused certificate login with its reason code
  (`no_tunnel`, `tunnel_root_mismatch`, …), login name, certificate key ID and connection endpoint.

- **Enrollment-time MachineProof is not refreshed.** A machine's MachineProof is the device-link chain captured when it
  was enrolled. Revoking the device key that enrolled the machine breaks that machine's daemon-originated forwards
  until it is re-enrolled. A follow-up will refresh the proof. Planned follow-up.
