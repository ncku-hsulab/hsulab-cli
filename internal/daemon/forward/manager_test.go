package forward

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// ---- fakes -----------------------------------------------------------------

// fakeNet records loopback alias and DNS calls instead of touching the system.
type fakeNet struct {
	mu      sync.Mutex
	aliases map[string]bool
	flushes int
}

func newFakeNet() *fakeNet { return &fakeNet{aliases: map[string]bool{}} }

func (f *fakeNet) AliasBoot(context.Context) (string, error) { return "test-boot", nil }
func (f *fakeNet) AddAlias(_ context.Context, a netip.Addr) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	created := !f.aliases[a.String()]
	f.aliases[a.String()] = true
	return created, nil
}

func (f *fakeNet) RemoveAlias(_ context.Context, a netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.aliases, a.String())
	return nil
}

func (f *fakeNet) FlushDNS(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushes++
	return nil
}

func (f *fakeNet) hasAlias(a string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.aliases[a]
}

// fakeNetwork is an in-memory listener table: a listener is keyed by its address, so two
// services on port 8888 at different loopback addresses both exist.
type fakeNetwork struct {
	mu        sync.Mutex
	listeners map[string]*fakeListener
}

func newFakeNetwork() *fakeNetwork { return &fakeNetwork{listeners: map[string]*fakeListener{}} }

func (n *fakeNetwork) listen(_ context.Context, addr string) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if l, ok := n.listeners[addr]; ok && !l.isClosed() {
		return nil, errors.New("address already in use")
	}
	l := &fakeListener{addr: addr, conns: make(chan net.Conn, 16), closed: make(chan struct{})}
	n.listeners[addr] = l
	return l, nil
}

func (n *fakeNetwork) live(addr string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	l, ok := n.listeners[addr]
	return ok && !l.isClosed()
}

// dial connects a local client to addr and returns the client end.
func (n *fakeNetwork) dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	n.mu.Lock()
	l, ok := n.listeners[addr]
	n.mu.Unlock()
	if !ok || l.isClosed() {
		t.Fatalf("no listener at %s", addr)
	}
	client, server := net.Pipe()
	l.conns <- server
	return client
}

type fakeListener struct {
	addr   string
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *fakeListener) isClosed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{} }

// pipeStream adapts net.Pipe to transport.Stream.
type pipeStream struct{ net.Conn }

func (p pipeStream) CloseWrite() error { return p.Close() }

// fakeSession is one end of a pair. OpenStream on one end delivers the other end to AcceptStream.
type fakeSession struct {
	incoming chan transport.Stream
	peer     *fakeSession
	done     chan struct{}
	once     sync.Once
}

func sessionPair() (*fakeSession, *fakeSession) {
	a := &fakeSession{incoming: make(chan transport.Stream, 16), done: make(chan struct{})}
	b := &fakeSession{incoming: make(chan transport.Stream, 16), done: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (s *fakeSession) Kind() transport.Kind { return transport.KindQUIC }

func (s *fakeSession) OpenStream(context.Context) (transport.Stream, error) {
	a, b := net.Pipe()
	select {
	case s.peer.incoming <- pipeStream{b}:
		return pipeStream{a}, nil
	case <-s.done:
		return nil, net.ErrClosed
	}
}

func (s *fakeSession) AcceptStream(ctx context.Context) (transport.Stream, error) {
	select {
	case st := <-s.incoming:
		return st, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, net.ErrClosed
	}
}

func (s *fakeSession) PeerKeyID() string          { return "" }
func (s *fakeSession) RemoteAddr() netip.AddrPort { return netip.AddrPort{} }
func (s *fakeSession) Done() <-chan struct{}      { return s.done }
func (s *fakeSession) Close() error {
	s.once.Do(func() { close(s.done) })
	return nil
}

// ---- helpers ---------------------------------------------------------------

func newKeypair(t *testing.T) noise.Keypair {
	t.Helper()
	k, err := noise.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newClient builds a client-side manager with fake system and network.
func newClient(t *testing.T, self Self, net *fakeNet, nw *fakeNetwork, now func() time.Time) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(Config{
		GOOS: "linux", StateDir: filepath.Join(dir, "state"), HostsPath: hosts,
		Self: self, Net: net, Now: now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Listen: nw.listen, Policy: clientStore(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, hosts
}

// waitSession waits until Serve has attached the session, so a dial made after it cannot race the
// attach (a mount with no session refuses the connection).
func waitSession(t *testing.T, m *Manager) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for m.session() == nil {
		if time.Now().After(deadline) {
			t.Fatal("session never attached")
		}
		time.Sleep(time.Millisecond)
	}
}

func hostsText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ---- tests -----------------------------------------------------------------

// Two services on port 8888 on different machines coexist, each on its own loopback address. A
// disabled service disappears from the hosts block and its alias goes away.
func TestTwoServicesOnSamePortCoexist(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	err := m.SetAccess(ctx, []Machine{
		{ID: "m1", Name: "gpu1", Services: []Service{{Name: "jupyter", Port: 8888}}},
		{ID: "m2", Name: "gpu2", Services: []Service{{Name: "jupyter", Port: 8888}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	a1 := "127.77.0.2:8888"
	a2 := "127.77.0.3:8888"
	if !nw.live(a1) || !nw.live(a2) {
		t.Fatalf("listeners missing: %v", nw.listeners)
	}
	text := hostsText(t, hosts)
	for _, want := range []string{"127.77.0.2 jupyter.gpu1.hsulab.internal", "127.77.0.3 jupyter.gpu2.hsulab.internal"} {
		if !strings.Contains(text, want) {
			t.Fatalf("hosts block lacks %q:\n%s", want, text)
		}
	}
	if err := m.SetService(ctx, "m2/jupyter", false); err != nil {
		t.Fatal(err)
	}
	if nw.live(a2) || fn.hasAlias("127.77.0.3") {
		t.Fatal("disabled service still listening or aliased")
	}
	if !nw.live(a1) {
		t.Fatal("the other service was disturbed")
	}
	if strings.Contains(hostsText(t, hosts), "gpu2") {
		t.Fatal("disabled service still in the hosts block")
	}
}

// Stable allocation: the same key gets the same address after a restart of the manager.
func TestAllocatorStableAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenState(filepath.Join(dir, "forwards.json"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := st.Address("m1/jupyter")
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.Address("m1/ssh")
	if err != nil {
		t.Fatal(err)
	}
	if a == b || a.String() != "127.77.0.2" || b.String() != "127.77.0.3" {
		t.Fatalf("allocations %s and %s", a, b)
	}
	again, err := OpenState(filepath.Join(dir, "forwards.json"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := again.Address("m1/jupyter")
	if err != nil || got != a {
		t.Fatalf("after restart got %s, %v; want %s", got, err, a)
	}
	if !Pool.Contains(got) {
		t.Fatal("address outside the pool")
	}
}

// A rename changes the hosts block; the listener stays on the same address.
func TestRenameUpdatesHostsNotListeners(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	if err := m.SetAccess(ctx, []Machine{{ID: "m1", Name: "gpu1", Services: []Service{{Name: "jupyter", Port: 8888}}}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Rename(ctx, "m1", "gpu9"); err != nil {
		t.Fatal(err)
	}
	text := hostsText(t, hosts)
	if strings.Contains(text, "gpu1") || !strings.Contains(text, "127.77.0.2 jupyter.gpu9.hsulab.internal") {
		t.Fatalf("hosts block after rename:\n%s", text)
	}
	if !nw.live("127.77.0.2:8888") {
		t.Fatal("listener moved or closed by rename")
	}
}

// Full removal leaves the hosts file byte-identical to its state before the first mount.
func TestUninstallLeavesHostsByteIdentical(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	before, _ := os.ReadFile(hosts)
	ctx := context.Background()
	if err := m.SetAccess(ctx, []Machine{{ID: "m1", Name: "gpu1", Services: []Service{{Name: "jupyter", Port: 8888}}}}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAccess(ctx, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(hosts)
	if !bytes.Equal(before, after) {
		t.Fatalf("hosts changed after uninstall:\n%q\nbefore:\n%q", after, before)
	}
	if nw.live("127.77.0.2:8888") || fn.hasAlias("127.77.0.2") {
		t.Fatal("listener or alias left after removal")
	}
}

// After a crash the daemon rebuilds the block from its state: a stale block is replaced.
func TestRecoverRebuildsFromState(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	if err := m.SetAccess(ctx, []Machine{{ID: "m1", Name: "gpu1", Services: []Service{{Name: "jupyter", Port: 8888}}}}); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash that left an outdated block behind.
	stale := "127.0.0.1 localhost\n" + BeginMarker + "\n127.77.0.9 old.gone.hsulab.internal\n" + EndMarker + "\n"
	if err := os.WriteFile(hosts, []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	text := hostsText(t, hosts)
	if strings.Contains(text, "old.gone") || !strings.Contains(text, "jupyter.gpu1.hsulab.internal") {
		t.Fatalf("block not rebuilt:\n%s", text)
	}
}

// The owner's temporary any-port mount gets its own address and expires on its own.
func TestTemporaryPortExpires(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	clock := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	m, hosts := newClient(t, Self{}, fn, nw, func() time.Time { return clock })
	ctx := context.Background()
	if err := m.OpenPort(ctx, "m1", "gpu1", 5432, 1); err != nil {
		t.Fatal(err)
	}
	if !nw.live("127.77.0.2:5432") {
		t.Fatal("any-port listener not open")
	}
	if !strings.Contains(hostsText(t, hosts), "127.77.0.2 gpu1.hsulab.internal") {
		t.Fatal("any-port name missing")
	}
	clock = clock.Add(2 * time.Minute)
	m.pruneExpired(ctx)
	if nw.live("127.77.0.2:5432") || strings.Contains(hostsText(t, hosts), "gpu1.hsulab.internal") {
		t.Fatal("expired any-port mount still active")
	}
	if err := m.OpenPort(ctx, "m1", "gpu1", 0, 0); err == nil {
		t.Fatal("port 0 accepted")
	}
}

// Real TCP on 127.77.x.y requires the loopback alias on macOS. Where a bind to the pool fails, the
// test is skipped; on Linux 127/8 is loopback, so it runs in CI.
func TestRealLoopbackTwoServicesOnPort(t *testing.T) {
	probe, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.77.0.2:0")
	if err != nil {
		t.Skipf("127.77.0.0/16 is not usable here: %v", err)
	}
	_ = probe.Close()
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hosts, nil, 0o644)
	m, err := NewManager(Config{GOOS: "linux", StateDir: dir, HostsPath: hosts, Net: newFakeNet()})
	if err != nil {
		t.Fatal(err)
	}
	// Use a free port so the test can run anywhere.
	free, _ := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	port := free.Addr().(*net.TCPAddr).Port
	_ = free.Close()
	ctx := context.Background()
	if err := m.SetAccess(ctx, []Machine{
		{ID: "m1", Name: "gpu1", Services: []Service{{Name: "a", Port: port}}},
		{ID: "m2", Name: "gpu2", Services: []Service{{Name: "a", Port: port}}},
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.SetAccess(ctx, nil) }()
	for _, addr := range []string{"127.77.0.2", "127.77.0.3"} {
		c, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
		if err != nil {
			t.Fatalf("%s:%d not reachable: %v", addr, port, err)
		}
		_ = c.Close()
	}
}

// End to end: the client's FORWARD stream reaches the target's service through Noise, the
// target checks the policy and the directory, and bytes flow both ways.
// forwardWorld starts the target and client managers over one fake session and returns the
// client, the target, and the fake network the client's mounts listen on.
func forwardWorld(t *testing.T, ctx context.Context, w fxWorld, dialed *[]string) (*Manager, *Manager, *fakeNetwork) {
	t.Helper()
	var mu sync.Mutex
	targetMgr, err := NewManager(Config{
		GOOS: "linux", StateDir: t.TempDir(), HostsPath: filepath.Join(t.TempDir(), "hosts"),
		Self: Self{Noise: w.target}, Policy: w.targetStore, Net: newFakeNet(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dial: func(_ context.Context, addr string) (net.Conn, error) {
			mu.Lock()
			if dialed != nil {
				*dialed = append(*dialed, addr)
			}
			mu.Unlock()
			client, server := net.Pipe()
			go func() { _, _ = io.Copy(server, server) }()
			return client, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nw := newFakeNetwork()
	clientMgr, _ := newClient(t, w.deviceSelf(), newFakeNet(), nw, time.Now)
	cs, ts := sessionPair()
	go clientMgr.Serve(ctx, cs)
	waitSession(t, clientMgr)
	go targetMgr.Serve(ctx, ts)
	return clientMgr, targetMgr, nw
}

// mountView is the access view the relay pushes for one machine.
func mountView(version uint64, name string, w fxWorld, noiseKey []byte, genesis []byte) *controlv1.AccessView {
	return &controlv1.AccessView{Version: version, Entries: []*controlv1.AccessEntry{{
		MachineId: fxMachineID, MachineName: name, NoiseKey: noiseKey, GenesisPolicy: genesis,
		GrantId: fxGrantID, Services: []*controlv1.AccessService{{Name: "jupyter", Protocol: "TCP", Port: 8888, Enabled: proto.Bool(true)}},
	}}}
}

func TestEndToEndForward(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	var dialed []string
	clientMgr, targetMgr, nw := forwardWorld(t, ctx, w, &dialed)
	if err := clientMgr.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public,
		Services: []Service{{Name: "jupyter", Port: 8888, GrantID: fxGrantID}},
	}}); err != nil {
		t.Fatal(err)
	}

	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("hello target")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("hello target"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hello target" {
		t.Fatalf("echo through forward = %q, %v", got, err)
	}
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:8888" {
		t.Fatalf("target dialed %v", dialed)
	}
	if targetMgr.ActiveStreams() != 1 {
		t.Fatalf("active streams = %d, want 1", targetMgr.ActiveStreams())
	}
}

// A service the policy does not publish is refused before any byte reaches the target.
func TestUnpublishedPortRefused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	var dialed []string
	clientMgr, _, nw := forwardWorld(t, ctx, w, &dialed)
	if err := clientMgr.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public,
		Services: []Service{{Name: "ssh", Port: 22, GrantID: fxGrantID}},
	}}); err != nil {
		t.Fatal(err)
	}
	conn := nw.dial(t, "127.77.0.2:22")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("SSH-2.0"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("refused forward delivered data")
	}
	if len(dialed) != 0 {
		t.Fatal("target dialed for an unpublished service")
	}
}

// A grant pinned to another chain root refuses the owner's device, though the proof is valid.
func TestWrongRootRefused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, func(o fxOwner) []policy.Grant {
		g := ownerGrant(o)
		g[0].Grantee.ChainRootKeyID = policy.KeyIDFor(make([]byte, 32)) // not this person's root
		return g
	})
	var dialed []string
	clientMgr, _, nw := forwardWorld(t, ctx, w, &dialed)
	if err := clientMgr.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public,
		Services: []Service{{Name: "jupyter", Port: 8888, GrantID: fxGrantID}},
	}}); err != nil {
		t.Fatal(err)
	}
	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("x"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("grant with a foreign root served the device")
	}
	if len(dialed) != 0 {
		t.Fatal("target dialed for a refused requester")
	}
}

// A handshake whose static key is not the device's Noise key in its proof is refused, so a proof
// cannot be replayed by someone who does not hold the device's key.
func TestUnknownRequesterFailsClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	var dialed []string
	clientMgr, _, nw := forwardWorld(t, ctx, w, &dialed)
	impostor := newKeypair(t)
	clientMgr.cfg.Self.Noise = impostor
	if err := clientMgr.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public,
		Services: []Service{{Name: "jupyter", Port: 8888, GrantID: fxGrantID}},
	}}); err != nil {
		t.Fatal(err)
	}
	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("x"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("a proof replayed with another Noise key was served")
	}
	if len(dialed) != 0 {
		t.Fatal("target dialed for a refused requester")
	}
}

// Revoking the grant closes the spliced stream: the policy denies it, Recheck runs, and the local
// connection ends.
func TestRevocationClosesSplice(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	clientMgr, targetMgr, nw := forwardWorld(t, ctx, w, nil)
	if err := clientMgr.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public,
		Services: []Service{{Name: "jupyter", Port: 8888, GrantID: fxGrantID}},
	}}); err != nil {
		t.Fatal(err)
	}
	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("a"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatalf("splice not established: %v", err)
	}
	if _, err := w.targetStore.ApplyRevocations([]policystore.Revocation{{Seq: 1, Kind: "grant", GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	targetMgr.Recheck()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked splice still carries data")
	}
	deadline := time.Now().Add(5 * time.Second)
	for targetMgr.ActiveStreams() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if targetMgr.ActiveStreams() != 0 {
		t.Fatal("active stream count did not drop after revocation")
	}
}

// The relay's access view drives the mounts end to end: a verified entry mounts and forwards, a
// rename moves the name without moving the listener, a stale view is ignored, and an entry whose
// genesis does not name its Noise key mounts nothing.
type meshOnly struct{}

func (meshOnly) Handles(kind controlv1.StreamHeader_Kind) bool {
	return kind == controlv1.StreamHeader_KIND_MESH
}

func (meshOnly) ServeMesh(context.Context, transport.Stream, *controlv1.StreamHeader, func()) error {
	panic("unexpected stream")
}

func (meshOnly) ActiveStreams() int { return 0 }
func (meshOnly) Recheck()           {}

func TestMeshReplacesLegacyMountsAndStreams(t *testing.T) {
	m, hosts := newClient(t, Self{}, newFakeNet(), newFakeNetwork(), time.Now)
	m.cfg.Mesh = meshOnly{}
	ctx := t.Context()
	if !m.acceptsKind(controlv1.StreamHeader_KIND_MESH) ||
		m.acceptsKind(controlv1.StreamHeader_KIND_FORWARD) || m.acceptsKind(controlv1.StreamHeader_KIND_SSH) ||
		m.acceptsKind(controlv1.StreamHeader_KIND_HTTP_ROUTE) {
		t.Fatal("expected exclusively mesh streams")
	}
	if err := m.SetAccess(ctx, []Machine{{ID: "one", Name: "gpu1", Services: []Service{{Name: "app", Port: 8080}}}}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(m.OpenPort(ctx, "one", "gpu1", 8080, 10), errLegacyMount) || len(m.Status().Mounts) != 0 {
		t.Fatal("legacy mount accepted")
	}
	if data, err := os.ReadFile(hosts); err != nil || string(data) != "127.0.0.1 localhost\n" {
		t.Fatalf("unexpected hosts file: %q, %v", data, err)
	}
}

func TestAccessViewDrivesMounts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	clientMgr, _, nw := forwardWorld(t, ctx, w, nil)
	client := anchoredClientStore(t, w.owner)
	clientMgr.cfg.Policy = client

	if err := clientMgr.ApplyAccessView(ctx, mountView(1, "gpu1", w, w.target.Public, w.genesis)); err != nil {
		t.Fatal(err)
	}
	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("view"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "view" {
		t.Fatalf("mount from access view did not forward: %q %v", got, err)
	}
	if st := clientMgr.Status(); len(st.Mounts) != 1 || st.Mounts[0].Name != "jupyter.gpu1."+Suffix {
		t.Fatalf("status after view = %+v", st.Mounts)
	}

	// Rename: a new view, the same listener, the new name.
	if err := clientMgr.ApplyAccessView(ctx, mountView(2, "gpu2", w, w.target.Public, w.genesis)); err != nil {
		t.Fatal(err)
	}
	if st := clientMgr.Status(); len(st.Mounts) != 1 || st.Mounts[0].Name != "jupyter.gpu2."+Suffix || !st.Mounts[0].Listening {
		t.Fatalf("status after rename = %+v", st.Mounts)
	}
	// A stale view does not roll the name back.
	if err := clientMgr.ApplyAccessView(ctx, mountView(1, "gpu1", w, w.target.Public, w.genesis)); err != nil {
		t.Fatal(err)
	}
	if st := clientMgr.Status(); st.Mounts[0].Name != "jupyter.gpu2."+Suffix {
		t.Fatalf("stale view applied: %+v", st.Mounts)
	}
	// A key the genesis does not name is refused: nothing mounts for that entry.
	wrongKey := newKeypair(t)
	if err := clientMgr.ApplyAccessView(ctx, mountView(3, "gpu3", w, wrongKey.Public, w.genesis)); err != nil {
		t.Fatal(err)
	}
	if st := clientMgr.Status(); len(st.Mounts) != 0 {
		t.Fatalf("entry with a Noise key outside the genesis was mounted: %+v", st.Mounts)
	}
}

// A machine whose Noise key is unknown fails closed on the client side, and the status says why.
func TestUnknownTargetKeyReported(t *testing.T) {
	nw := newFakeNetwork()
	m, _ := newClient(t, Self{}, newFakeNet(), nw, time.Now)
	if err := m.SetAccess(context.Background(), []Machine{{ID: "m1", Name: "gpu1", Services: []Service{{Name: "jupyter", Port: 8888}}}}); err != nil {
		t.Fatal(err)
	}
	st := m.Status()
	if len(st.Mounts) != 1 || st.Mounts[0].Problem != "target_key_unknown" {
		t.Fatalf("status = %+v", st.Mounts)
	}
	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("x"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("forward without a target key delivered data")
	}
}

// machineSelf is a daemon identity: a MACHINE link under the owner's root.
func machineSelf(t *testing.T, w fxWorld) Self {
	t.Helper()
	machinePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n := newKeypair(t)
	return Self{UserID: w.owner.userID, DeviceKeyID: policy.KeyIDFor(machinePub), Noise: n, Proof: w.owner.machineProofFor(t, machinePub, n)}
}

// A daemon mounts a service shared with its owner: the target matches the machine key's user grant for a forward.
func TestMachineKeyMountsSharedService(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	var dialed []string
	clientMgr, _, nw := forwardWorld(t, ctx, w, &dialed)
	clientMgr.cfg.Self = machineSelf(t, w)
	if !clientMgr.cfg.Self.IsMachine() {
		t.Fatal("fixture is not a machine key")
	}
	if err := clientMgr.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public,
		Services: []Service{{Name: "jupyter", Port: 8888, GrantID: fxGrantID}},
	}}); err != nil {
		t.Fatal(err)
	}
	if st := clientMgr.Status(); len(st.Mounts) != 1 || st.Mounts[0].Problem != "" {
		t.Fatalf("mounts = %+v", st.Mounts)
	}
	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("mach"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "mach" {
		t.Fatalf("machine-key forward over a grant failed: %q %v", got, err)
	}
}

// A daemon mounts its owner's declared services on the owner's other machines with its machine key.
func TestMachineKeyMountsOwnerService(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant)
	var dialed []string
	clientMgr, _, nw := forwardWorld(t, ctx, w, &dialed)
	clientMgr.cfg.Self = machineSelf(t, w)
	if err := clientMgr.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, Owner: true, GrantID: policystore.GrantOwner,
		Services: []Service{{Name: "jupyter", Port: 8888, GrantID: policystore.GrantOwner}},
	}}); err != nil {
		t.Fatal(err)
	}
	if st := clientMgr.Status(); len(st.Mounts) != 1 || st.Mounts[0].Problem != "" {
		t.Fatalf("mounts = %+v", st.Mounts)
	}
	conn := nw.dial(t, "127.77.0.2:8888")
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("own!"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "own!" {
		t.Fatalf("owner mount over a machine key failed: %q %v", got, err)
	}
}

// anyPortPolicy lets the owner forward any port (ownerAnyPort).
func anyPortPolicy(doc *policy.MachinePolicy) { doc.OwnerAnyPort = true }

// A machine key never reaches an undeclared port, even on its owner's machine with ownerAnyPort, and never SSH or
// administrator access: hsulabd refuses `connect port`, and the target refuses the stream if a daemon tries anyway.
func TestMachineKeyRefusedAnyPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant, anyPortPolicy)
	var dialed []string
	clientMgr, _, _ := forwardWorld(t, ctx, w, &dialed)
	self := machineSelf(t, w)
	clientMgr.cfg.Self = self
	if err := clientMgr.OpenPort(ctx, fxMachineID, "gpu1", 9000, 10); !errors.Is(err, ErrMachineKeyNotOwner) {
		t.Fatalf("any-port with a machine key: %v", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := make(chan error, 1)
	go func() {
		_ = ServePort(ctx, clientMgr.session(), self, fxMachineID, 9000, w.target.Public, ln, func(err error) { refused <- err })
	}()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	select {
	case err := <-refused:
		if err == nil {
			t.Fatal("refusal without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the target did not refuse an any-port stream from a machine key")
	}

	req, err := w.targetStore.VerifyRequester(self.Proof, self.Noise.Public)
	if err != nil {
		t.Fatal(err)
	}
	if !req.Owner || req.Admin || !req.Machine {
		t.Fatalf("machine requester = %+v", req)
	}
	now := time.Now()
	for name, c := range map[string]struct {
		kind   policystore.Kind
		target policystore.Target
		reason string
	}{
		"any port":  {policystore.KindForward, policystore.Target{Port: 9000}, "machine_key_not_owner"},
		"owner ssh": {policystore.KindSSH, policystore.Target{GrantID: policystore.GrantOwner}, "machine_key_no_ssh"},
		"admin":     {policystore.KindForward, policystore.Target{Service: "jupyter", Port: 8888, GrantID: policystore.GrantAdmin}, "machine_key_not_admin"},
		"grant ssh": {policystore.KindSSH, policystore.Target{Account: "ubuntu", GrantID: fxGrantID}, "machine_key_no_ssh"},
	} {
		if d := w.targetStore.Authorize(now, req, c.kind, c.target); d.Allowed || d.Reason != c.reason {
			t.Errorf("%s from a machine key: %+v, want %s", name, d, c.reason)
		}
	}
	if d := w.targetStore.Authorize(now, req, policystore.KindForward, policystore.Target{Service: "jupyter", Port: 8888, GrantID: policystore.GrantOwner}); !d.Allowed {
		t.Fatalf("declared service from a machine key: %+v", d)
	}
	if len(dialed) != 0 {
		t.Fatalf("target dialed %v", dialed)
	}
}

// `hsulab connect port` with this computer's device key: ServePort carries a local connection to any port of the
// owner's machine.
func TestServePortWithDeviceKey(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, ownerGrant, anyPortPolicy)
	var dialed []string
	clientMgr, _, _ := forwardWorld(t, ctx, w, &dialed)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- ServePort(ctx, clientMgr.session(), w.deviceSelf(), fxMachineID, 9000, w.target.Public, ln, func(err error) { t.Errorf("refused: %v", err) })
	}()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("port"))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "port" {
		t.Fatalf("any-port forward with a device key: %q %v", got, err)
	}
	_ = c.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("ServePort: %v", err)
	}
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:9000" {
		t.Fatalf("target dialed %v", dialed)
	}
}

// Re-applying an access view never fails to bind. An identical view keeps every listener; a rename keeps the
// socket; a changed grant or port on the same socket releases the old listener before the new one binds.
func TestReapplyAccessNeverFailsToBind(t *testing.T) {
	ctx := context.Background()
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	const addr = "127.77.0.2:8888"
	get := func() *fakeListener {
		nw.mu.Lock()
		defer nw.mu.Unlock()
		return nw.listeners[addr]
	}
	view := func(name, grant string, port int) []Machine {
		return []Machine{{ID: "m1", Name: name, Services: []Service{{Name: "jupyter", Port: port, GrantID: grant}}}}
	}
	apply := func(machines []Machine) {
		t.Helper()
		if err := m.SetAccess(ctx, machines); err != nil {
			t.Fatalf("apply %+v: %v", machines, err)
		}
		if st := m.Status(); len(st.Mounts) != 1 || !st.Mounts[0].Listening {
			t.Fatalf("status after apply = %+v", st.Mounts)
		}
	}

	apply(view("gpu1", "g1", 8888))
	first := get()
	if first == nil || first.isClosed() {
		t.Fatal("first apply did not listen")
	}
	for i := 0; i < 3; i++ {
		apply(view("gpu1", "g1", 8888))
	}
	if get() != first {
		t.Fatal("identical view rebound the listener")
	}

	apply(view("gpu2", "g1", 8888))
	if get() != first || first.isClosed() {
		t.Fatal("rename rebound the listener")
	}

	// A new grant on the same socket: the old listener is released and the new one carries the new grant.
	apply(view("gpu2", "g2", 8888))
	second := get()
	if second == first || !first.isClosed() || second.isClosed() {
		t.Fatal("changed grant did not replace the listener")
	}
	if got := m.listeners[addr].mount.grantID; got != "g2" {
		t.Fatalf("listener serves grant %q, want g2", got)
	}

	// Alternating changes keep binding cleanly.
	for i := 0; i < 4; i++ {
		grant := "g1"
		if i%2 == 0 {
			grant = "g3"
		}
		apply(view("gpu2", grant, 8888))
	}

	// Leaving the socket drops it; the port is then free for a later view.
	apply(view("gpu2", "g3", 8889))
	if !nw.live("127.77.0.2:8889") {
		t.Fatal("new port did not listen")
	}
	if nw.live(addr) {
		t.Fatal("old socket still listening after the port moved")
	}
	apply(view("gpu2", "g3", 8888))
	if !nw.live(addr) {
		t.Fatal("port moved back but the socket is not listening")
	}
}

// closeRecorder stands in for a client SSH tunnel and records that it was closed.
type closeRecorder struct {
	mu     sync.Mutex
	closed int
}

func (c *closeRecorder) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed++
	return nil
}

func (c *closeRecorder) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// A reduction in the access view closes the client SSH tunnel to a machine whose grant or key it no longer
// names, and keeps tunnels that are still granted.
func TestAccessReductionClosesClientSSH(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	key := []byte("noise-key-a")
	granted := &closeRecorder{}
	reduced := &closeRecorder{}
	rekeyed := &closeRecorder{}
	m.trackClientSSH(&clientSSH{machineID: "m-keep", grantID: "g1", noise: key, conn: granted})
	m.trackClientSSH(&clientSSH{machineID: "m-cut", grantID: "g1", noise: key, conn: reduced})
	m.trackClientSSH(&clientSSH{machineID: "m-rekey", grantID: "g1", noise: key, conn: rekeyed})

	if err := m.SetAccess(context.Background(), []Machine{
		{ID: "m-keep", Name: "a", GrantID: "g1", NoiseKey: key},
		{ID: "m-cut", Name: "b", GrantID: "g2", NoiseKey: key},
		{ID: "m-rekey", Name: "c", GrantID: "g1", NoiseKey: []byte("other")},
	}); err != nil {
		t.Fatal(err)
	}
	if granted.count() != 0 {
		t.Fatal("a still-granted tunnel was closed")
	}
	if reduced.count() != 1 || rekeyed.count() != 1 {
		t.Fatalf("reduced closed %d, rekeyed closed %d; want 1 and 1", reduced.count(), rekeyed.count())
	}
	m.spMu.Lock()
	left := len(m.clientTunnels)
	m.spMu.Unlock()
	if left != 1 {
		t.Fatalf("%d tunnels still tracked, want 1", left)
	}
}

// Closing a tunnel through the local API stops tracking it, and CloseWrite is passed through.
func TestTrackedSSHCloseUntracks(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	cs := &clientSSH{machineID: "m1", grantID: "g1", conn: &closeRecorder{}}
	m.trackClientSSH(cs)
	stream := &trackedSSH{ReadWriteCloser: pipeStreamRW{}, m: m, cs: cs}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	m.spMu.Lock()
	left := len(m.clientTunnels)
	m.spMu.Unlock()
	if left != 0 {
		t.Fatalf("closed tunnel still tracked (%d)", left)
	}
}

// pipeStreamRW is an in-memory stream with a CloseWrite, for the tracked wrapper.
type pipeStreamRW struct{}

func (pipeStreamRW) Read([]byte) (int, error)    { return 0, io.EOF }
func (pipeStreamRW) Write(p []byte) (int, error) { return len(p), nil }
func (pipeStreamRW) Close() error                { return nil }
func (pipeStreamRW) CloseWrite() error           { return nil }

// Names from the relay's access view, the local API and the rename path are checked before they can reach
// the hosts file: a hostile machine name leaves the hosts file byte-identical.
func TestHostileNamesNeverReachHostsFile(t *testing.T) {
	ctx := context.Background()
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	before := hostsText(t, hosts)
	evil := "gpu1\n127.0.0.1 evil.example.com"
	if err := m.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: evil, NoiseKey: make([]byte, 32)}}); err == nil {
		t.Fatal("SetAccess accepted a machine name that is not a DNS label")
	}
	if err := m.SetAccess(ctx, []Machine{{
		ID: fxMachineID, Name: "gpu1", NoiseKey: make([]byte, 32),
		Services: []Service{{Name: "jupyter x", Port: 8888}},
	}}); err == nil {
		t.Fatal("SetAccess accepted a service name with a space")
	}
	if err := m.Rename(ctx, fxMachineID, "gpu#1"); err == nil {
		t.Fatal("Rename accepted a name with #")
	}
	if err := m.OpenPort(ctx, fxMachineID, evil, 8080, 5); err == nil {
		t.Fatal("OpenPort accepted a hostile machine name")
	}
	if after := hostsText(t, hosts); after != before {
		t.Fatalf("hosts file changed:\n%q\n%q", before, after)
	}
	if err := m.ConnectSetAccess(ctx, localapi.ConnectAccess{Machines: []localapi.ConnectMachine{{ID: "x", Name: evil}}}); err == nil {
		t.Fatal("ConnectSetAccess accepted a hostile machine name")
	}
}

func TestOfflineCleanupOwnership(t *testing.T) {
	for _, mode := range []string{"created", "existing", "previousBoot"} {
		t.Run(mode, func(t *testing.T) {
			fn, nw := newFakeNet(), newFakeNetwork()
			m, hosts := newClient(t, Self{}, fn, nw, time.Now)
			original := []byte("127.0.0.1 localhost")
			if err := os.WriteFile(hosts, original, 0o600); err != nil {
				t.Fatal(err)
			}
			const addr = "127.77.0.2"
			if mode == "existing" {
				fn.aliases[addr] = true
			}
			if err := m.SetAccess(t.Context(), []Machine{{ID: "m", Name: "gpu1", Services: []Service{{Name: "web", Port: 8080}}}}); err != nil {
				t.Fatal(err)
			}
			m.closeAll()
			if mode == "previousBoot" {
				if err := m.state.Update(func(s *State) { s.Entries[0].AliasBoot = "old-boot" }); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if err := Cleanup(t.Context(), m.cfg); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(hosts)
				if err != nil || !bytes.Equal(got, original) || fn.hasAlias(addr) != (mode != "created") {
					t.Fatalf("unexpected cleanup hosts=%q alias=%v err=%v", got, fn.hasAlias(addr), err)
				}
			}
		})
	}
}

func TestRepeatedAllocationSkipsRewrite(t *testing.T) {
	path := stateFile(t.TempDir())
	store, err := OpenState(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Address("m/app"); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Address("m/app"); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("unchanged allocation was rewritten")
	}
}
