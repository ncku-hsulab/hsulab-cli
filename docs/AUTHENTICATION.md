# Authentication

The CLI is an OAuth 2.0 public client of the Portal's OpenID Provider (`hsulab-cli`, a native
application registered in the Portal itself). It holds no client secret.

## Sign-in flows

`hsulab auth login` first reads `GET /api/v1/cli/config` from the Portal (issuer, client ID and
the two API resources) and the issuer's discovery document.

**Browser** (default on desktops): Authorization Code with PKCE (S256) and a loopback redirect
(`http://127.0.0.1:<random port>/callback`, RFC 8252). The CLI opens the authorization URL; the
Portal asks you to sign in if needed and to approve "HsuLab CLI" for this device; the result is
delivered to the local listener, checked against the request's `state` and exchanged for tokens.

**Device** (`--device`, or automatically over SSH and on Linux without a display): Device
Authorization Grant (RFC 8628). The CLI prints a link and a code such as `WDJB-MJHT`. Open the
link on any device, sign in, check the device name and address shown, and approve. The code
expires after ten minutes.

Both flows send `device_name` (the host name, or `--device-name`) and request the Portal API and
website API resources (RFC 8707).

## What a sign-in is

Approving creates a separate Portal session for the CLI, listed under the account's signed-in
devices as "HsuLab CLI (*device name*)". It lasts 30 days and has exactly the permissions the
account has in the web interface; roles are read from the server on every request, never from the
token. Signing out of the browser does not end it. Revoking it there, `hsulab auth logout`,
disabling the account or signing out everywhere ends it immediately.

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
Secret Service on Linux) under the service `hsulab-cli`, one item per Portal. Where no keychain is
available, typically on headless servers, they are stored in `credentials.json` in the settings
directory with permissions `0600`; `hsulab auth status` shows which store is in use.
`HSULAB_CREDENTIAL_STORE=file` forces the file store.

The settings directory is `$HSULAB_CONFIG_DIR`, else `$XDG_CONFIG_HOME/hsulab`, else
`~/.config/hsulab` (`%AppData%\hsulab` on Windows).
