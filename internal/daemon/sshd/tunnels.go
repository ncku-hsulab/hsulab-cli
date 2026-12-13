package sshd

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// TunnelsVersion is the layout of the tunnel table file.
const TunnelsVersion = 1

// Reason codes of the tunnel check (H3). A Portal-certificate login is allowed only through the
// hsulabd tunnel that carried it, so each refusal below names what was missing.
const (
	// ReasonMissingEndpoint means sshd did not pass its %C endpoint: the drop-in predates it.
	ReasonMissingEndpoint    = "missing_client_endpoint"
	ReasonTunnelsUnavailable = "tunnels_unavailable"
	// ReasonTunnelStale means the table belongs to an hsulabd process that is no longer running.
	ReasonTunnelStale = "tunnel_stale"
	// ReasonNoTunnel means the login did not come through a hsulabd tunnel (direct or LAN connection).
	ReasonNoTunnel             = "no_tunnel"
	ReasonTunnelUserMismatch   = "tunnel_user_mismatch"
	ReasonTunnelGrantMismatch  = "tunnel_grant_mismatch"
	ReasonTunnelRootMismatch   = "tunnel_root_mismatch"
	ReasonTunnelDeviceMismatch = "tunnel_device_mismatch"
	// ReasonTunnelAccountMismatch means the login name is not the account the tunnel was opened for (PROTOCOL.md 12.28).
	ReasonTunnelAccountMismatch = "tunnel_account_mismatch"
)

// TunnelFile is the table hsulabd publishes for the principals helper. It is a snapshot of the tunnels
// open in the running hsulabd process: every open, close and startup rewrites it atomically. It is
// readable by root and the helper's group (sshd runs the helper as nobody) and holds only the identities of the
// verified requesters, the same kind of facts the policy index holds.
type TunnelFile struct {
	Version int `json:"version"`
	// PID is the hsulabd process that wrote the table. The helper refuses a table whose process has
	// exited, so a crash never leaves usable entries behind.
	PID int `json:"pid"`
	// PIDStart is the hsulabd process start time (procStart). A pid that was reused by another process differs.
	PIDStart int64         `json:"pidStart"`
	Instance string        `json:"instance"`
	Tunnels  []TunnelEntry `json:"tunnels"`
}

// TunnelEntry is one SSH tunnel hsulabd holds open to sshd. Client is the local endpoint of
// hsulabd's connection to sshd: it is the client endpoint sshd reports in %C. Server is the sshd
// endpoint hsulabd dialed. The requester fields are the identity hsulabd verified for the tunnel.
type TunnelEntry struct {
	Mesh        *MeshLogin     `json:"mesh,omitempty"`
	Client      netip.AddrPort `json:"client"`
	Server      netip.AddrPort `json:"server"`
	UserID      string         `json:"userId"`
	GrantID     string         `json:"grantId"`
	RootKeyID   string         `json:"rootKeyId,omitempty"`
	DeviceKeyID string         `json:"deviceKeyId,omitempty"`
	// Account is the login the tunnel is bound to (StreamHeader.ssh_account, PROTOCOL.md 12.28): the principals helper
	// accepts no other login name on it. Every tunnel has one.
	Account string    `json:"account"`
	Opened  time.Time `json:"opened"`
}

// TunnelTable records the SSH tunnels that forward opens toward sshd and closes when they end. It
// writes the TunnelFile only while Portal-certificate login is active, so a disabled mode leaves no
// file behind. The in-memory table is always kept, so enabling the mode publishes the tunnels already
// open.
type TunnelTable struct {
	path     string
	pid      int
	pidStart int64
	instance string
	log      *slog.Logger
	now      func() time.Time
	// publish writes the table file (writeHelperFile). A test replaces it to make writes fail.
	publish func(path string, data []byte) (bool, error)

	mu     sync.Mutex
	active bool
	open   map[netip.AddrPort]TunnelEntry
}

// NewTunnelTable returns an empty table that publishes to path. Nothing is written until Reset or
// SetActive(true).
func NewTunnelTable(path string, log *slog.Logger) (*TunnelTable, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	// A start time that cannot be read is recorded as 0, which no table matches (fail closed).
	start, _ := procStart(os.Getpid())
	return &TunnelTable{
		path: path, pid: os.Getpid(), pidStart: start, instance: hex.EncodeToString(b[:]), log: log,
		now: time.Now, publish: writeHelperFile, open: map[netip.AddrPort]TunnelEntry{},
	}, nil
}

// Reset is called at daemon start. A file left by an earlier hsulabd process is rewritten empty, so its
// entries vanish even before the mode is reconciled. A missing file stays missing.
func (t *TunnelTable) Reset() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := os.Stat(t.path); err != nil {
		return nil // no file: nothing to clear
	}
	return t.writeLocked()
}

// SetActive turns publishing on or off. Turning it on writes the current snapshot, so a file from
// before (or a missing one) matches the tunnels open now. Turning it off stops further writes; the
// caller removes the file.
func (t *TunnelTable) SetActive(on bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.active = on
	if !on {
		return nil
	}
	return t.writeLocked()
}

// Open records a tunnel. client is hsulabd's local endpoint toward sshd and server the endpoint it
// dialed. A failed write refuses the tunnel: the caller must not splice it. The entry is kept in
// memory either way, so Close always removes it.
func (t *TunnelTable) Open(client, server netip.AddrPort, req policystore.Requester, grantID, account string) error {
	if account == "" {
		return errors.New("sshd: a tunnel needs its login account")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	client = normalize(client)
	t.open[client] = TunnelEntry{
		Client: client, Server: normalize(server), UserID: req.UserID, GrantID: grantID,
		RootKeyID: req.RootKeyID, DeviceKeyID: req.DeviceKeyID, Account: account, Opened: t.now().UTC(),
	}
	if !t.active {
		return nil
	}
	return t.writeLocked()
}

// Close forgets the tunnel at client. The caller runs it before the sshd connection closes, so a
// port sshd sees is never free while its entry still exists.
func (t *TunnelTable) Close(client netip.AddrPort) {
	t.mu.Lock()
	defer t.mu.Unlock()
	client = normalize(client)
	if _, ok := t.open[client]; !ok {
		return
	}
	delete(t.open, client)
	if !t.active {
		return
	}
	// The entry must not outlive its connection. A failed write is retried once. If it fails again the table file
	// is removed: the helper then refuses every certificate login (tunnels_unavailable) instead of trusting an entry
	// whose connection is about to close. Close returns before the caller closes the socket.
	first := t.writeLocked()
	if first == nil {
		return
	}
	err := t.writeLocked()
	if err == nil {
		t.log.Warn("ssh tunnel table write failed; the retry succeeded", "error", first.Error())
		return
	}
	t.log.Error("ssh tunnel table write failed twice; removing the table", "error", err.Error())
	if rmErr := os.Remove(t.path); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
		t.log.Error("ssh tunnel table could not be removed", "error", rmErr.Error())
	}
}

// writeLocked publishes the snapshot. Entries are sorted so the file is stable.
func (t *TunnelTable) writeLocked() error {
	entries := make([]TunnelEntry, 0, len(t.open))
	for _, e := range t.open {
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b TunnelEntry) int { return strings.Compare(a.Client.String(), b.Client.String()) })
	data, err := json.MarshalIndent(TunnelFile{Version: TunnelsVersion, PID: t.pid, PIDStart: t.pidStart, Instance: t.instance, Tunnels: entries}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	// Root and the helper's group only (writeHelperFile): other local accounts do not learn who is connected.
	_, err = t.publish(t.path, data)
	return err
}

// normalize turns an IPv4-mapped IPv6 address into its IPv4 form, the form sshd reports for a
// loopback connection on either socket family.
func normalize(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// ReadTunnels loads the table file.
func ReadTunnels(path string) (TunnelFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TunnelFile{}, err
	}
	var f TunnelFile
	if err := json.Unmarshal(data, &f); err != nil {
		return TunnelFile{}, fmt.Errorf("ssh tunnels: %w", err)
	}
	if f.Version != TunnelsVersion {
		return TunnelFile{}, errors.New("ssh tunnels: unsupported version")
	}
	return f, nil
}

// FindTunnel returns the live tunnel that is the connection with endpoints a and b, or the reason it has none. The
// table must belong to a running hsulabd process. The two endpoints may come in either order (see ParseEndpoint): an
// entry matches when one is its client and the other its server. That is unambiguous: the entry's client is the local
// endpoint of hsulabd's own open connection to sshd, so no sshd connection can have it as its server endpoint.
func FindTunnel(f TunnelFile, a, b netip.AddrPort) (TunnelEntry, string) {
	if !processAlive(f.PID, f.PIDStart) {
		return TunnelEntry{}, ReasonTunnelStale
	}
	a, b = normalize(a), normalize(b)
	for _, e := range f.Tunnels {
		if (e.Client == a && e.Server == b) || (e.Client == b && e.Server == a) {
			return e, ""
		}
	}
	return TunnelEntry{}, ReasonNoTunnel
}

// processAlive reports whether the table's hsulabd process still runs: the pid exists and its start time is the one the
// table recorded. A reused pid starts later, so it does not match. A missing start time matches nothing.
func processAlive(pid int, start int64) bool {
	if pid <= 0 || start == 0 {
		return false
	}
	cur, err := procStart(pid)
	return err == nil && cur == start
}

// ParseEndpoint reads sshd's %C value: the two endpoints of the connection, each an address and a port. sshd_config(5)
// documents the client endpoint first, but OpenSSH expands %C for AuthorizedPrincipalsCommand with sshd's own
// (local) endpoint first and the client second (seen on OpenSSH 9.6p1 and 10.5p1, Debian and Ubuntu builds), so the
// order is not relied on: FindTunnel matches either. sshd may pass the four words as one argument or as several, so
// they are joined and split again.
func ParseEndpoint(words []string) (a, b netip.AddrPort, ok bool) {
	f := strings.Fields(strings.Join(words, " "))
	if len(f) != 4 {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	a, okA := parseAddrPort(f[0], f[1])
	b, okB := parseAddrPort(f[2], f[3])
	return a, b, okA && okB
}

func parseAddrPort(addr, port string) (netip.AddrPort, bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), true
}

// MeshLogin restricts a single private OpenSSH socket to the intersection
// of the signed owner grant and the live principals index.
type MeshLogin struct {
	Keys     []string `json:"keys"`
	Accounts []string `json:"accounts"`
}
