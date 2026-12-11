package forward

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// Suffix is the DNS suffix of local forward names (design section 1, D9).
const Suffix = "hsulab.internal"

// setupTimeout bounds opening a forward: the stream, the header and the Noise handshake.
const setupTimeout = 30 * time.Second

// Self is this device's identity when it opens FORWARD streams: the user, the device key ID the
// relay and the targets know it by, its X25519 Noise key, and the chain proof that ties that key to
// the user's device chain (device-link envelopes from the chain root to this device, whose last
// link carries Noise). A device without a proof cannot open forwards: targets refuse it.
type Self struct {
	UserID      string
	DeviceKeyID string
	Noise       noise.Keypair
	Proof       []policy.Envelope
}

// IsMachine reports whether the proof ends in a MACHINE link (or the enrollment approval that embeds it): the daemon's
// own key, which targets refuse for grants.
func (s Self) IsMachine() bool {
	if len(s.Proof) == 0 {
		return false
	}
	raw, err := policy.DecodeBase64URL(s.Proof[len(s.Proof)-1].Payload)
	if err != nil {
		return false
	}
	if policy.IsApprovalPayload(raw) {
		return true
	}
	var link policy.DeviceLink
	return json.Unmarshal(raw, &link) == nil && link.Kind == policy.KindMachine
}

// TargetKeys returns the pinned X25519 Noise key of a machine. The key comes from the machine's
// signed policy or enrollment document. An error means the key is not known yet, and the forward
// fails closed.
type TargetKeys interface {
	TargetNoiseKey(ctx context.Context, machineID string) ([]byte, error)
}

// Authorizer is the daemon's verified policy: it proves requesters from their chain proofs, checks
// target genesis documents, and authorizes streams. policystore.Store satisfies it.
type Authorizer interface {
	// VerifyRequester proves a requester from its chain proof and the handshake's static key.
	VerifyRequester(links []policy.Envelope, noiseStatic []byte) (policystore.Requester, error)
	// VerifyTerminalRequester proves a browser terminal from a v2 requester proof and the handshake's static
	// key at now, for a new stream (PROTOCOL.md 12.8).
	VerifyTerminalRequester(proof policy.RequesterProof, noiseStatic []byte, now time.Time) (policystore.Requester, policy.TerminalKey, error)
	// TerminalKeyLive reports whether a browser stream opened with key may stay open at now: before expiresAt,
	// with the key, its signer and the delegating Passkey unrevoked.
	TerminalKeyLive(now time.Time, key policy.TerminalKey) error
	// VerifyTarget checks an access entry's genesis policy against the Noise key it carries.
	VerifyTarget(machineID string, genesis, noiseKey []byte) error
	// Authorize decides one stream.
	Authorize(now time.Time, req policystore.Requester, kind policystore.Kind, target policystore.Target) policystore.Decision
	// Refresh recomputes a proven requester's rights (Owner, Roles, Admin) from the current policy and directory.
	// Rechecks use it so an open stream loses rights the moment they are gone (PROTOCOL.md 12.7).
	Refresh(req policystore.Requester) policystore.Requester
	// ReplayChain replays an open stream's chain proof against the current revocations and policy. A failure ends the
	// stream (H-8).
	ReplayChain(links []policy.Envelope) error
	// ServicePort is the port the verified policy publishes for a service. A public route dials this port,
	// never the one the relay names (PROTOCOL HTTP_ROUTE; the relay is not trusted for ports).
	ServicePort(service string) (int, bool)
}

// Service is a published service on a machine that this person may reach.
type Service struct {
	Name    string
	Port    int
	GrantID string
}

// Machine is a machine this person can reach, as listed by Connect. NoiseKey is the machine's
// pinned X25519 key; Owner is true for the machines this person owns (any-port access applies).
type Machine struct {
	ID    string
	Name  string
	Owner bool
	// GrantID is the access entry's grant: "owner", "admin" or a grant ID. SSH tunnels name it.
	GrantID  string
	NoiseKey []byte
	Services []Service
}

// Config wires the manager. Zero values pick production defaults where one exists.
type Config struct {
	GOOS     string
	Root     string
	StateDir string
	// HostsPath overrides HostsPath(GOOS, Root); tests use it.
	HostsPath string
	Self      Self
	// SelfFunc, when set, supplies this device's identity at the time each stream opens. The daemon
	// uses it because the owner is learned at genesis, after the manager starts. Nil uses Self.
	SelfFunc func() Self
	// MachineID returns this machine's ID, or "" before enrollment. A machine never mounts its own
	// services: the owner reaches them on 127.0.0.1 (PROTOCOL.md E2E-2 follow-ups).
	MachineID func() string
	Keys      TargetKeys
	Policy    Authorizer
	Net       Net
	Log       *slog.Logger
	Now       func() time.Time
	// Listen opens a local listener. Nil uses net.Listen.
	Listen func(ctx context.Context, addr string) (net.Listener, error)
	// Dial opens a connection to a service on this machine. Nil uses net.Dialer.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// LocalUserAllowed decides which local account may use a mount (localPeerAllowed): the owner's and root. Nil allows
	// every account.
	LocalUserAllowed func(uid int) bool
	// SSH decides SSH tunnels toward this machine's sshd. Nil refuses SSH streams.
	SSH SSHGate
	// SSHTunnels records each open SSH tunnel under its sshd endpoint, so the principals check can tie a
	// certificate login to the tunnel that carried it (H3). Nil records nothing, which leaves the
	// principals check without tunnels.
	SSHTunnels SSHTunnelTable
}

// mount is one declared service the person mounts: it listens on its machine's address, on the service's port.
type mount struct {
	key       string // machineID/service
	machineID string
	machine   string // current name
	service   string
	port      int // the service's port on the machine: the forward target and the listening port here
	grantID   string
	addr      netip.Addr
}

// hostName is the name the machine answers to on this computer.
func (m mount) hostName() string { return m.machine + "." + Suffix }

// Manager runs the client-side mounts and the target-side responder.
type Manager struct {
	cfg   Config
	state *StateStore
	hosts HostsFile

	mu        sync.Mutex
	access    map[string]Machine    // machines and services from the last access view
	accessVer uint64                // version of the last applied access view
	lastView  *controlv1.AccessView // the last view applied, re-applied when a changed key is confirmed
	// awaitingDirectory is set when the last view had an entry refused only because no fresh directory snapshot
	// anchored its genesis. Recheck re-applies lastView once a snapshot arrives (PROTOCOL.md 12.8).
	awaitingDirectory bool
	// pendingKeys holds a machine's new Noise key that differs from the pinned one; it is not used until confirmed.
	pendingKeys map[string][]byte
	// keyAlerts holds the zh-Hant message for each machine whose key changed, shown by `connect status`.
	keyAlerts map[string]string
	routes    map[string]routeRef // public routes attached by the relay, by route ID
	listeners map[string]*listener
	problems  map[string]string     // mount key -> problem
	addrs     map[string]netip.Addr // machine ID -> its address, from the last reconcile
	used      map[netip.Addr]bool   // addresses with an alias from the last reconcile

	sessMu sync.Mutex
	sess   transport.Session

	spMu    sync.Mutex
	splices map[*splice]struct{}
	// clientTunnels holds the SSH tunnels this daemon opened for `hsulab connect ssh proxy` (guarded by spMu).
	clientTunnels map[*clientSSH]struct{}
	active        atomic.Int64
	// preauth holds a slot for each stream before its handshake ends (H1); localForwards one per carried
	// local connection.
	preauth       chan struct{}
	preauthPeers  peerSlots
	localForwards chan struct{}
	refusals      logLimiter
	nowFunc       func() time.Time
	listenFn      func(ctx context.Context, addr string) (net.Listener, error)
	dialFn        func(ctx context.Context, addr string) (net.Conn, error)
}

// listener is one bound loopback socket. Identity is (address, port): a listener is kept while the
// mount on that socket is unchanged, and released before a new one binds the same socket when it changes.
type listener struct {
	ln   net.Listener
	addr netip.Addr
	port int
	key  string
	// mount is what the listener serves: the grant, the target and the expiry travel with each stream.
	mount mount
}

// sameListening reports whether a live listener may keep serving the desired mount. The machine's name is not part of
// it: a rename changes only the hosts block.
func sameListening(live, want mount) bool {
	return live.key == want.key && live.machineID == want.machineID && live.service == want.service &&
		live.port == want.port && live.grantID == want.grantID
}

// NewManager loads the persisted state and returns a manager. It does not touch the system:
// call Reconcile (or Run) to rebuild the hosts block and listeners.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Net == nil {
		cfg.Net = NewSystemNet(cfg.GOOS)
	}
	hostsPath := cfg.HostsPath
	if hostsPath == "" {
		hostsPath = HostsPath(cfg.GOOS, cfg.Root)
	}
	st, err := OpenState(stateFile(cfg.StateDir))
	if err != nil {
		return nil, err
	}
	m := &Manager{
		cfg:           cfg,
		state:         st,
		hosts:         HostsFile{Path: hostsPath, GOOS: cfg.GOOS},
		access:        map[string]Machine{},
		pendingKeys:   map[string][]byte{},
		keyAlerts:     map[string]string{},
		listeners:     map[string]*listener{},
		problems:      map[string]string{},
		used:          map[netip.Addr]bool{},
		splices:       map[*splice]struct{}{},
		preauth:       make(chan struct{}, maxPreauthStreams),
		localForwards: make(chan struct{}, maxLocalForwards),
		nowFunc:       cfg.Now,
		listenFn:      cfg.Listen,
		dialFn:        cfg.Dial,
	}
	if m.listenFn == nil {
		m.listenFn = func(ctx context.Context, addr string) (net.Listener, error) {
			return (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
		}
	}
	if m.dialFn == nil {
		m.dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
		}
	}
	return m, nil
}

// self returns this device's identity for a stream that is opening now.
func (m *Manager) self() Self {
	if m.cfg.SelfFunc != nil {
		return m.cfg.SelfFunc()
	}
	return m.cfg.Self
}

func stateFile(dir string) string { return filepath.Join(dir, "forwards.json") }

// Recover is run at daemon start: it removes leftovers of an interrupted hosts write, then
// rebuilds the managed block from the persisted state.
func (m *Manager) Recover(ctx context.Context) error {
	CleanupTemp(m.hosts.Path)
	return m.Reconcile(ctx)
}

// SetAccess replaces the persistent mounts with the machines and services Connect lists for this
// person. Services that disappear are unmounted; mounts the person turned off stay off.
func (m *Manager) SetAccess(ctx context.Context, machines []Machine) error {
	for _, mc := range machines {
		if err := checkMachineNames(mc.Name, mc.Services); err != nil {
			return err
		}
	}
	if err := m.pruneRequested(machines); err != nil {
		return err
	}
	m.mu.Lock()
	m.access = map[string]Machine{}
	for _, mc := range machines {
		m.access[mc.ID] = mc
	}
	m.mu.Unlock()
	m.dropStaleClientSSH(machines)
	return m.Reconcile(ctx)
}

// SetService turns one mount on or off (`hsulab connect service mount|unmount <svc>.<machine>`). key is
// "<machineId>/<service>", or "<machineId>/*" for an any-port mount.
func (m *Manager) SetService(ctx context.Context, key string, enabled bool) error {
	if err := m.state.Update(func(st *State) {
		st.Disabled = removeString(st.Disabled, key)
		if !enabled {
			st.Disabled = append(st.Disabled, key)
		}
	}); err != nil {
		return err
	}
	return m.Reconcile(ctx)
}

// ErrNotReachable means the access view does not list the machine, so it has no address to give.
var ErrNotReachable = errors.New("forward: machine is not in the access view")

// Address is one machine's loopback address and the name it answers to in the hosts file.
type Address struct {
	Machine string
	Addr    netip.Addr
	Host    string
}

// MachineAddress returns the loopback address of a machine the access view lists, allocating it and naming it in the
// hosts file on first use. Owner ports are not served here: the agent of `hsulab connect port` uses the address.
func (m *Manager) MachineAddress(ctx context.Context, machineID string) (Address, error) {
	m.mu.Lock()
	mc, ok := m.access[machineID]
	m.mu.Unlock()
	if !ok {
		return Address{}, ErrNotReachable
	}
	addr, err := m.state.MachineAddress(machineID)
	if err != nil {
		return Address{}, err
	}
	if err := m.Reconcile(ctx); err != nil {
		// A broken mount of another service must not stop this machine's address; it stays in Status.
		m.cfg.Log.Info("reconcile after address request", "error", err)
	}
	return Address{Machine: mc.Name, Addr: addr, Host: mc.Name + "." + Suffix}, nil
}

// Rename changes the name a machine answers to. Listeners do not move: they are keyed by the
// stable address, so only the hosts block changes.
func (m *Manager) Rename(ctx context.Context, machineID, name string) error {
	if !names.ValidLabel(name) {
		return errBadName("machine", name)
	}
	m.mu.Lock()
	if mc, ok := m.access[machineID]; ok {
		mc.Name = name
		m.access[machineID] = mc
	}
	m.mu.Unlock()
	return m.Reconcile(ctx)
}

// Run rechecks open target-side streams against the current policy every 30 seconds, until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.closeAll()
			return
		case <-ticker.C:
			m.Recheck()
		}
	}
}

// desired returns the service mounts the access view lists, enabled or not, before the disabled filter.
func (m *Manager) desired() []mount {
	var out []mount
	for _, mc := range m.access {
		for _, s := range mc.Services {
			out = append(out, mount{
				key: mc.ID + "/" + s.Name, machineID: mc.ID, machine: mc.Name,
				service: s.Name, port: s.Port, grantID: s.GrantID,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
}

// sortedMachines returns the access view's machines in ID order, so the hosts block and the aliases are stable.
func sortedMachines(in map[string]Machine) []Machine {
	ids := make([]string, 0, len(in))
	for id := range in {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Machine, 0, len(ids))
	for _, id := range ids {
		out = append(out, in[id])
	}
	return out
}

// Reconcile makes the listeners, loopback aliases and the hosts block match the access view and the service mounts.
// It is idempotent; errors for one mount are recorded in Status and do not stop the others.
func (m *Manager) Reconcile(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ss := m.state.Snapshot()
	disabled := map[string]bool{}
	for _, k := range ss.Disabled {
		disabled[k] = true
	}
	var firstErr error
	problems := map[string]string{}

	// One address per machine: every machine the access view lists gets its address, its alias and its name in the
	// hosts block, whether or not one of its services is mounted.
	addrs := map[string]netip.Addr{}
	usedAddrs := map[netip.Addr]bool{}
	var lines []HostLine
	for _, mc := range sortedMachines(m.access) {
		addr, err := m.state.MachineAddress(mc.ID)
		if err != nil {
			firstErr = errors.Join(firstErr, err)
			continue
		}
		addrs[mc.ID] = addr
		usedAddrs[addr] = true
		lines = append(lines, HostLine{Addr: addr.String(), Name: mc.Name + "." + Suffix})
	}
	// Machines an owner named that the view does not list keep an address and a name as well; the view's name wins.
	for _, id := range sortedRequested(ss.Requested) {
		if _, inView := m.access[id]; inView {
			continue
		}
		addr, err := m.state.MachineAddress(id)
		if err != nil {
			firstErr = errors.Join(firstErr, err)
			continue
		}
		usedAddrs[addr] = true
		lines = append(lines, HostLine{Addr: addr.String(), Name: ss.Requested[id] + "." + Suffix})
	}

	// Mounts: the enabled services. This daemon opens streams with its machine key. Targets give it grants and the
	// owner's declared services only (no administrator access), so those services do not mount.
	machineKey := m.self().IsMachine()
	var mounts []mount
	for _, d := range m.desired() {
		if disabled[d.key] {
			continue
		}
		if machineKey && d.grantID == policystore.GrantAdmin {
			problems[d.key] = "machine_key_not_admin"
			continue
		}
		if machineKey && d.grantID == "" {
			problems[d.key] = "machine_key_not_owner"
			continue
		}
		addr, ok := addrs[d.machineID]
		if !ok {
			problems[d.key] = "address_unavailable"
			continue
		}
		d.addr = addr
		mounts = append(mounts, d)
	}

	want := map[string]mount{}
	for _, d := range mounts {
		lkey := listenerKey(d.addr, d.port)
		if _, dup := want[lkey]; dup {
			continue
		}
		want[lkey] = d
	}

	// Aliases come first so that a listener can bind.
	aliasFailed := map[netip.Addr]bool{}
	for addr := range usedAddrs {
		if m.used[addr] {
			continue
		}
		if err := m.cfg.Net.AddAlias(ctx, addr); err != nil {
			aliasFailed[addr] = true
			firstErr = errors.Join(firstErr, err)
		}
	}
	for _, d := range mounts {
		if aliasFailed[d.addr] {
			problems[d.key] = "alias_failed"
		}
	}

	// Listeners: release every listener whose socket is no longer wanted, or whose mount changed, before
	// opening any new one, so a socket is never bound twice. Unchanged listeners stay open.
	for lkey, l := range m.listeners {
		if w, ok := want[lkey]; ok && sameListening(l.mount, w) {
			continue
		}
		_ = l.ln.Close()
		delete(m.listeners, lkey)
	}
	for lkey, d := range want {
		if _, ok := m.listeners[lkey]; ok {
			continue
		}
		addr := net.JoinHostPort(d.addr.String(), strconv.Itoa(d.port))
		ln, err := m.listenFn(ctx, addr)
		if err != nil {
			problems[d.key] = listenProblem(d.port, err)
			// A port held by a local wildcard listener (0.0.0.0 or [::]) is a state of the mount (problem), not an
			// error of the whole view. Other bind failures stay errors.
			if problems[d.key] != "port_in_use_by_local_wildcard" {
				firstErr = errors.Join(firstErr, fmt.Errorf("listen %s: %w", addr, err))
			}
			continue
		}
		l := &listener{ln: ln, addr: d.addr, port: d.port, key: d.key, mount: d}
		m.listeners[lkey] = l
		go m.acceptLocal(l, d)
	}

	// Hosts: the name of every machine the access view lists.
	changed, eolAdded, err := m.hosts.Update(lines, ss.HostsEOLAdded)
	if err != nil {
		firstErr = errors.Join(firstErr, err)
	} else if eolAdded != ss.HostsEOLAdded {
		if err := m.state.Update(func(st *State) { st.HostsEOLAdded = eolAdded }); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	if changed {
		if err := m.cfg.Net.FlushDNS(ctx); err != nil {
			m.cfg.Log.Warn("DNS cache flush failed", "error", err)
		}
	}

	// Aliases no longer used are removed after their names are gone.
	for addr := range m.used {
		if usedAddrs[addr] {
			continue
		}
		if err := m.cfg.Net.RemoveAlias(ctx, addr); err != nil {
			firstErr = errors.Join(firstErr, err)
		}
	}
	m.used = usedAddrs
	m.addrs = addrs
	m.problems = problems
	return firstErr
}

// listenProblem names why a mount could not listen. A port that a local wildcard listener (0.0.0.0 or [::]) already
// holds is reported as port_in_use_by_local_wildcard: the mount cannot listen on the machine's address until the other
// program lets go of the port.
func listenProblem(port int, err error) string {
	if errors.Is(err, syscall.EADDRINUSE) && wildcardListening(port) {
		return "port_in_use_by_local_wildcard"
	}
	return "listen_failed"
}

func listenerKey(addr netip.Addr, port int) string {
	return net.JoinHostPort(addr.String(), strconv.Itoa(port))
}

// acceptLocal carries each connection accepted on a mount over a FORWARD stream.
func (m *Manager) acceptLocal(l *listener, d mount) {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return
		}
		if !localPeerAllowed(conn, m.cfg.LocalUserAllowed) {
			m.refused(slog.LevelWarn, "forward refused: local account is not the owner", "mount", d.key)
			_ = conn.Close()
			continue
		}
		select {
		case m.localForwards <- struct{}{}:
		default:
			m.refused(slog.LevelWarn, "forward refused: too many local connections", "mount", d.key)
			_ = conn.Close()
			continue
		}
		go func() {
			defer func() { <-m.localForwards }()
			m.forwardConn(d, conn)
		}()
	}
}

// forwardConn opens a FORWARD stream to the machine and splices conn to it.
func (m *Manager) forwardConn(d mount, local net.Conn) {
	defer func() { _ = local.Close() }()
	// Listeners outlive the request that created them, so the setup uses its own bounded context.
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	if len(m.self().Proof) == 0 {
		m.cfg.Log.Info("forward refused: this device has no chain proof", "mount", d.key)
		return
	}
	sess := m.session()
	if sess == nil {
		m.cfg.Log.Info("forward refused: not connected to the relay", "mount", d.key)
		return
	}
	target, err := m.targetKey(ctx, d.machineID)
	if err != nil {
		m.cfg.Log.Info("forward refused: target key unknown", "machine", d.machineID)
		return
	}
	hdr := &controlv1.StreamHeader{
		Kind:            controlv1.StreamHeader_KIND_FORWARD,
		Service:         d.service,
		Port:            uint32(d.port), //nolint:gosec // validated 1..65535
		Requester:       &controlv1.Requester{UserId: m.self().UserID, DeviceKeyId: m.self().DeviceKeyID},
		GrantId:         d.grantID,
		TargetMachineId: d.machineID,
	}
	conn, err := openStream(ctx, sess, m.self(), hdr, target)
	if err != nil {
		m.cfg.Log.Info("forward refused by target", "mount", d.key, "error", err)
		return
	}
	spliceDuplex(asDuplex(local), conn)
}

func (m *Manager) session() transport.Session {
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	return m.sess
}

// Serve implements the daemon's stream hook: it serves FORWARD streams the relay opens toward this
// machine for as long as the session lasts, and makes the session available to client mounts.
func (m *Manager) Serve(ctx context.Context, sess transport.Session) {
	m.sessMu.Lock()
	m.sess = sess
	m.sessMu.Unlock()
	defer func() {
		m.sessMu.Lock()
		if m.sess == sess {
			m.sess = nil
		}
		m.sessMu.Unlock()
	}()
	// Every requester's streams arrive on this one session: it may hold maxSessionStreams at once, and at most
	// maxPreauthStreams of all sessions may still be before their handshake (H1).
	open := make(chan struct{}, maxSessionStreams)
	for {
		st, err := sess.AcceptStream(ctx)
		if err != nil {
			return
		}
		select {
		case open <- struct{}{}:
		default:
			m.refused(slog.LevelWarn, "stream refused: session stream limit")
			_ = st.Close()
			continue
		}
		go func() {
			defer func() { <-open }()
			m.serveLimited(ctx, st)
		}()
	}
}

// serveLimited serves one stream once it holds a pre-handshake slot. It waits for a slot at most headerDeadline;
// the slot is returned when the stream is authenticated (ready) or ends.
func (m *Manager) serveLimited(ctx context.Context, st transport.Stream) {
	t := time.NewTimer(headerDeadline)
	defer t.Stop()
	select {
	case m.preauth <- struct{}{}:
	case <-t.C:
		m.refused(slog.LevelWarn, "stream refused: too many streams before their handshake")
		_ = st.Close()
		return
	case <-ctx.Done():
		_ = st.Close()
		return
	}
	var once sync.Once
	ready := func() { once.Do(func() { <-m.preauth }) }
	defer ready()
	m.serveTarget(ctx, st, ready)
}

// ActiveStreams counts FORWARD streams currently spliced on this machine (target side). The
// updater reads it to decide whether an update may install now.
func (m *Manager) ActiveStreams() int { return int(m.active.Load()) }

// Recheck closes target-side streams that the current policy no longer allows. Called after
// revocations and policy changes, and periodically. Each stream's requester is recomputed from its proven
// identity first, so a demoted administrator loses the admin and root rights of an open stream (PROTOCOL.md 12.7).
func (m *Manager) Recheck() {
	m.mu.Lock()
	reapply, view := m.awaitingDirectory, m.lastView
	m.mu.Unlock()
	if reapply && view != nil {
		if err := m.ApplyAccessView(context.Background(), view); err != nil {
			m.cfg.Log.Info("access view re-applied with mount problems", "version", view.GetVersion(), "error", err)
		}
	}
	now := m.nowFunc()
	m.spMu.Lock()
	var stale []*splice
	reasons := map[*splice]string{}
	for sp := range m.splices {
		if len(sp.links) > 0 {
			if err := m.cfg.Policy.ReplayChain(sp.links); err != nil {
				stale = append(stale, sp)
				reasons[sp] = policy.CodeOf(err)
				continue
			}
		}
		req := m.cfg.Policy.Refresh(sp.req)
		if sp.kind == policystore.KindSSH {
			if err := m.recheckSSH(now, sp, req); err != nil {
				stale = append(stale, sp)
				reasons[sp] = err.Error()
			}
			continue
		}
		if sp.kind == policystore.KindHTTPRoute {
			if d := m.cfg.Policy.Authorize(now, req, policystore.KindHTTPRoute, sp.target); !d.Allowed {
				stale = append(stale, sp)
				reasons[sp] = d.Reason
			}
			continue
		}
		d := m.cfg.Policy.Authorize(now, req, policystore.KindForward, sp.target)
		if !d.Allowed {
			stale = append(stale, sp)
			reasons[sp] = d.Reason
		}
	}
	m.spMu.Unlock()
	for _, sp := range stale {
		m.cfg.Log.Info("closing stream: no longer authorized", "kind", sp.kind, "service", sp.target.Service, "reason", reasons[sp])
		sp.kill()
	}
}

func (m *Manager) closeAll() {
	m.mu.Lock()
	for k, l := range m.listeners {
		_ = l.ln.Close()
		delete(m.listeners, k)
	}
	m.mu.Unlock()
	m.spMu.Lock()
	for sp := range m.splices {
		sp.kill()
	}
	m.spMu.Unlock()
}

// Status describes every mount for `hsulab connect status`.
func (m *Manager) Status() localapi.ConnectStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	var alerts []string
	for _, id := range sortedMapKeys(m.keyAlerts) {
		alerts = append(alerts, m.keyAlerts[id])
	}
	disabled := map[string]bool{}
	for _, k := range m.state.Snapshot().Disabled {
		disabled[k] = true
	}
	var out localapi.ConnectStatus
	out.Alerts = alerts
	out.ActiveStreams = m.ActiveStreams()
	for _, d := range m.desired() {
		row := localapi.ConnectMount{
			MachineID: d.machineID, Machine: d.machine, Service: d.service, Port: d.port,
			Host: d.hostName(), Enabled: !disabled[d.key],
		}
		if addr, ok := m.addrs[d.machineID]; ok {
			row.Address = addr.String()
			_, row.Listening = m.listeners[listenerKey(addr, d.port)]
		}
		row.Problem = m.problems[d.key]
		if row.Problem == "" && !m.hasKey(d.machineID) {
			row.Problem = "target_key_unknown"
		}
		if row.Problem == "" && len(m.self().Proof) == 0 {
			row.Problem = "requester_unavailable"
		}
		out.Mounts = append(out.Mounts, row)
	}
	return out
}

// hasKey reports whether a Noise key is known for the machine (caller holds m.mu).
func (m *Manager) hasKey(machineID string) bool {
	if m.cfg.Keys != nil {
		return true
	}
	mc, ok := m.access[machineID]
	return ok && len(mc.NoiseKey) > 0
}

func removeString(list []string, s string) []string {
	out := list[:0]
	for _, v := range list {
		if v != s {
			out = append(out, v)
		}
	}
	return out
}

// sortedMapKeys returns the keys of m in order, so status output is stable.
func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
