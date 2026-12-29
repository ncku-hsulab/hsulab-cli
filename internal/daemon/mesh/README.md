# Connect 2

Release builds and native previews use the `connect2` tag. A manual Go build must include `-tags connect2` to match them. The CLI pins the protocol module in go.mod.
From the CLI root, check the preview version without compiling or installing.

```sh
GOWORK=off mise exec -- sh tools/build-preview.sh --connect2 --version-only
```

Omit `--version-only` to build a native preview in `dist/preview-connect2/`.
Choose NEXT_VERSION if the intended stable release is not the next patch.
The preview's prerelease version sorts before that stable release. The updater
still requires a signed release and honors the machine's auto-update preference.
A plain `dev` build cannot self-update. A daemon with the mesh controller refuses legacy SSH, FORWARD and HTTP_ROUTE streams even before it receives a signed policy.

## Review and connect

Both ends need a signed mesh policy, the mesh-aware server and a compatible
daemon. Review the machine ID, machine key, lease and each grant before signing.
These examples use a machine called gpu1. The first command only reads a draft.

```sh
hsulab connect machine mesh gpu1
hsulab connect machine mesh gpu1 --sign
hsulab connect dial gpu1.hsulab.internal 5432
```

Use `--no-owner-access` on the review and sign commands to omit grants to
the owner's other personal machines. A stale draft requires a fresh review.
A successful upload confirms storage. It does not establish that a peer has
connected. The dial command connects standard input and output to an authorized
TCP port through the local daemon. The short name also works in this command.
The privileged macOS daemon also requests split DNS for the active utun. The privileged Linux daemon does the
same for hsulab0 when systemd-resolved 246 or later is running. Windows uses a local NRPT suffix rule. Without system DNS, CLI dial still accepts names.

## Runtime and routing

The controller starts a generation after verifying the directory, signed policy
chains and current revocations. Identical views retain the current stack.
One Runtime per peer uses the authenticated relay carrier. The recipient verifies
the enrolled key and lease independently of the stream header. A single
WireGuard device serves multiple peers. Disconnecting a peer removes its
WireGuard key, return-flow state and host route. A failed route deletion is
retried before reattaching that address. The callback for an older binding
cannot remove a replacement binding.

A machine whose own documents do not verify is left out of the view. The links
to the others stay. The daemon logs "mesh machine left out" once per change with
the code of the fault. The usual ones are:

- signer_revoked: a revoked key signed its newest rules. Another key of its owner
  must sign them again.
- revoked_signer_fork: its chain does not match the chain in which a key was
  revoked.
- signer_not_in_previous_set: its newest rules or its enrollment are not signed by
  a key of its owner's chain, or the chain needs a Portal key this daemon lacks.
- machine_not_verified: a fault without a code, for example a revoked machine key.

Its name, address and key stay reserved, so another person's machine cannot take
its place. A fault of the local machine closes the mesh. The daemon then logs
"mesh directory refused", and the error starts with the same code.
Only the newest rules need a signature by a key that is not revoked. A revoked
chain root still names the chain of the live keys (PROTOCOL.md 12.35).

| Platform | Device selected by the daemon |
|---|---|
| macOS, root | A fresh kernel-named utun with one exact host route per live peer. |
| Linux, root | A nonpersistent, exclusive hsulab0. Requires /dev/net/tun, network administration privileges and iproute2. With no /dev/net/tun (for example, a restricted LXC), the daemon uses a private WireGuard stack for CLI dial and authorized SSH including the browser terminal. It does not install host routes or publish host ports in this mode. |
| Windows | A new hsulab0 Wintun adapter with nonpersistent IP Helper configuration. Requires elevation and a trusted architecture-matched wintun.dll in the application directory or System32. The Go dependency does not supply the DLL. |
| macOS or Linux, unprivileged | An isolated gVisor stack. Applications use the daemon dial path. No system interface or host route is created. |

The device implementations support IPv4 or IPv6 host routes, one family per
binding. The current server signs the IPv4 lease. Conflicting routes are refused.
Closing the TUN releases its device and attached routes. The controller does not
install hosts entries, default routes or firewall rules for mesh.
Uninstalling the daemon must not delete a shared Wintun driver. Confirm device
detachment and unchanged VPN, DNS and default routes before accepting a rollout.

Flow tracking admits replies to authorized outbound TCP, UDP and echo requests
without a reverse grant. Idle relay links do not count as application traffic
for update scheduling. Grant activity is written when a grant is first used,
once an hour while it stays in use, and on close. A crash may shorten an idle window. The signed
WireGuard key is independent of the old Noise key. Expiry or process restart
requires a new binding and may interrupt existing connections.

After authorization each daemon sends one STUN binding request from its
direct UDP socket to stun.cloudflare.com:3478. Cloudflare sees the source
address and port. No machine name, keys or application payload are sent.
Peers exchange signed local and optional mapped IPv4 candidates in
hsulab.mesh-candidates/2. Only a signed response to a fresh challenge from
the expected endpoint can activate a path. LAN takes priority, then a
punched path, then the encrypted relay. A failed lookup takes at most one
second and does not prevent LAN or relay connectivity. A successful LAN size probe can
mark a 1420-byte path. The temporary system tunnel starts at 1280.
Only when every attached peer has a confirmed 1420-byte LAN path does the
tunnel switch to 1420. It checks for path changes once per second and
returns to 1280 before adding a peer. Physical interfaces and the private
userspace stack retain their original settings.

## Names on Windows

The elevated service binds TCP and UDP exclusively on 127.77.0.53 port 53 before adding a local
Name Resolution Policy Table (NRPT) rule for `.hsulab.internal`. Only that suffix goes to the same
verified, grant-aware resolver as on macOS and Linux. Use full names in applications, e.g.
`gpu1.hsulab.internal`. No search domain, interface DNS, hosts file or firewall rule is changed.

The daemon checks both local and effective policy, refuses overlap and checks the effective rule after adding it.
A busy socket, conflicting rule or unavailable DnsClient module leaves Mesh working by IP. Check
`hsulab daemon status` on the source. Use the system resolver, e.g.
`[System.Net.Dns]::GetHostAddresses('gpu1.hsulab.internal')`, to test a name.
A browser with a private resolver may skip system DNS.

Windows persists local NRPT rules. The daemon removes only its own tagged rule with the expected suffix and server
on shutdown, startup and uninstall. After a crash the rule can remain until the service restarts or is uninstalled.
A GitHub-hosted Windows runner exercises overlap, cleanup, recovery and two names through the system resolver.

## Names on Linux

With hsulab0 and a running systemd-resolved, the daemon answers `<machine>.hsulab.internal` for every program that
uses the system resolver. It sets runtime properties of hsulab0 only, over D-Bus: one DNS server, the routing domain
`~hsulab.internal`, default route off, and plain DNS without DNSSEC for this link. No file is written and no
global setting or other link is changed.

- The resolver listens on 127.78.0.53, with a random port. The same address is added to hsulab0 with host scope,
  because systemd-resolved before 250 sends a link's queries through that link. Packets from peers reach only the
  machine's Connect address.
- Only full names work. A short name would need a search domain, which changes how every short name on the host is
  completed and appears in resolv.conf. `hsulab connect dial gpu1 5432` still accepts the short name.
- The settings belong to the interface. When the daemon stops or crashes, the kernel removes hsulab0 and
  systemd-resolved drops them. They survive a restart of systemd-resolved.
- The daemon refuses when hsulab.internal is already configured globally, on a link or as a DNS delegate.
- A systemd-networkd `.network` file must not match hsulab0. When networkd already manages the interface, the daemon
  reports it. A catch-all file that takes the interface over later can replace the settings.
- Without systemd-resolved (containers, minimal servers, NAS), with one older than 246, or with one in another network
  namespace, nothing is changed and resolv.conf is not rewritten. `hsulab daemon status` and the log give the reason.
  `hsulab connect dial` and Connect addresses still work. The daemon tries again when the mesh next starts.
- If /etc/resolv.conf does not point to systemd-resolved, only programs that ask it directly (nss-resolve) see the names.
  The daemon logs a warning.

## Isolated checks

The following selection uses in-memory TUNs and streams or mock route runners.
It does not open a system interface or alter host routes.

```sh
GOWORK=off mise exec -- go test -tags connect2 ./internal/daemon/mesh \
  -run '^Test(RelayOnly|Mesh(ControllerOneWay|PoolLifecycle|PoolHostRoutes|PlatformRouteReattach|MacHostRoutes|LinuxHostRoutes|WindowsRouteScope|WindowsCancelledSetup))$'
```

TestMeshControllerOneWay uses a simulated relay header rewrite and verifies
TCP request and reply, duplicate-view continuity, withdrawal and invalid-view
rejection. TestMeshPoolLifecycle exercises three private stacks. TestMeshIperf
requires iperf3 and HSULAB_TEST_IPERF=1. It forwards loopback TCP over two
private stacks for one second. It measures only the local software path.

## Designated host checks

Only run privileged checks on a designated test host after recording its
interfaces, routes, resolver settings and VPN status. Reserve 10.77.254.250
and 10.77.254.251 for the test. Use an external timeout and compare state after
both normal shutdown and interrupted streams.

- TestMacPairLifecycle requires root and HSULAB_TEST_UTUN=1. This single-pair
  test covers a UDP round trip, cancellation, stream loss and a second start.
  It does not certify the multi-peer daemon.
- TestMeshDNSLinuxResolved requires root, systemd-resolved and HSULAB_TEST_RESOLVED set to a duration such as 10s.
  It opens hsulab0, resolves one test name through the system resolver and checks that the name is gone afterwards.
- TestMeshWindowsWintun requires elevation, wintun.dll and HSULAB_TEST_WINTUN=1.
  It creates, removes and recreates a host route, closes the adapter and repeats
  the cycle. Cross-compilation alone cannot verify the driver or route cleanup.
- Before a signed rollout, attach two peers to the same daemon. Disconnect one
  and verify that the other continues transferring data. Stop the daemon,
  check that its interface and routes disappear, then restart and confirm the
  same leases. Test signed replacement and complete uninstall separately.

## Personal SSH preview

The machine owner can review a specific login with
`hsulab connect machine mesh <machine> --owner-ssh-account <login>`.
Use `--clear-owner-ssh` to remove the list. Only `--sign` submits the
reviewed change. An all-ports grant alone does not grant SSH login.

On a privileged Unix receiver with Portal certificate mode enabled, a private
network stack intercepts TCP 22. A per-connection OpenSSH process requires the
existing host keys, CA, principals helper and local account map. The helper
checks the verified owner, eligible CLI keys and explicit accounts. No
password or ordinary authorized_keys login is available on this path.
The LAN server is unchanged. The isolated tests cover routing, sockets,
credential checks and process cancellation separately. The isolated Linux
OpenSSH test also checks owner login and rejects a different device and an ordinary key. The full daemon-to-daemon login and gateway and web-terminal cutovers are still pending.

Cross-owner connections use the projected MeshNeighbor card, a Portal
signer proof and an invitation. The daemon verifies the key against the
current root and revocation state, then checks the local signed grant on
inbound packets. No other owner's policy history is required. The isolated
controller test uses simulated identity records and real encrypted sockets.

The privileged macOS preview starts a loopback-only UDP and TCP DNS responder.
It requests a temporary SystemConfiguration entry for the current utun and
hsulab.internal. Closing the scutil session releases its entry. No resolver
file is written. An existing /etc/resolver/hsulab.internal blocks registration.
The index contains live, authorized destinations only. A receive-only peer
and an expired invitation cannot be looked up. The CLI dial path still works
if OS registration fails. Test lookup, search suffix behavior and cleanup
with the actual system resolver before enabling this in a release.

### Machine groups (preview only)

In the Portal administrator console, open Connect, create a machine group,
select its members and confirm with a Passkey. Reopen the group to copy its
ID. Each machine must also grant the group the ports it accepts. For example,
review the following on both participating hosts, replacing GROUP_ID with
the copied UUID and gpu1 with the respective machine name.

```sh
hsulab connect machine mesh gpu1 --group GROUP_ID --group-port TCP:8080
```

Add `--sign` after reviewing to commit the change. Repeat `--group-port`
for other ports or ranges such as `UDP:8000-8010`. The list replaces
that group's previous ports. Using `all` grants TCP, UDP and ping.
SSH accounts remain separate. To withdraw the local grant, review
`hsulab connect machine mesh gpu1 --remove-group GROUP_ID` and sign.
A port change keeps the grant's idle clock. A lapsed grant requires
removal and new authorization.

Only the administrator receives the roster. Peers verify salted membership
proofs and a Portal attestation of the current head. A withdrawal removes
the affected group links. Without a refresh, the evidence expires within
ten minutes. A lab machine never acts as the registering user.
