package forward

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// fakeGate is an SSH gate whose answer the test controls. It records who asked.
type fakeGate struct {
	mu    sync.Mutex
	allow bool
	asked []policystore.Requester
	grant []string
	// account records the bound account of each request; accounts is what Accounts answers.
	account  []string
	accounts []string
}

func (g *fakeGate) Allow(_ time.Time, req policystore.Requester, grantID, account string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, req)
	g.grant = append(g.grant, grantID)
	g.account = append(g.account, account)
	if !g.allow {
		return errors.New("no_grant")
	}
	return nil
}

func (g *fakeGate) Port() int { return SSHPort }

func (g *fakeGate) Accounts(time.Time, policystore.Requester, string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.accounts...)
}

func (g *fakeGate) setAccounts(accounts ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.accounts = accounts
}

func (g *fakeGate) set(allow bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.allow = allow
}

// sshGrant lets the owner's chain open SSH for the account alice on this machine.
func sshGrant(o fxOwner) []policy.Grant {
	return []policy.Grant{{
		ID:          fxGrantID,
		Grantee:     policy.Grantee{Type: "user", ID: o.userID, ChainRootKeyID: o.pin.ID},
		Permissions: []string{"SSH"}, SSHAccounts: []string{"alice"},
	}}
}

// sshWorld starts a client manager (the CLI or daemon of the requester) and a target manager with
// the gate, connected through a fake relay session. Dials to the target's sshd are recorded and
// served by an echo.
func sshWorld(t *testing.T, ctx context.Context, w fxWorld, gate SSHGate, dialed *[]string) (*Manager, *Manager) {
	t.Helper()
	var mu sync.Mutex
	targetMgr, err := NewManager(Config{
		GOOS: "linux", StateDir: t.TempDir(), HostsPath: filepath.Join(t.TempDir(), "hosts"),
		Self: Self{Noise: w.target}, Policy: w.targetStore, Net: newFakeNet(), SSH: gate,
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
	clientMgr, _ := newClient(t, w.deviceSelf(), newFakeNet(), newFakeNetwork(), time.Now)
	cs, ts := sessionPair()
	go clientMgr.Serve(ctx, cs)
	waitSession(t, clientMgr)
	go targetMgr.Serve(ctx, ts)
	return clientMgr, targetMgr
}

func TestSSHTunnelThroughNoiseWithProof(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	gate := &fakeGate{allow: true}
	var dialed []string
	clientMgr, targetMgr := sshWorld(t, ctx, w, gate, &dialed)
	if err := clientMgr.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}

	conn, err := clientMgr.ConnectSSH(ctx, "gpu1")
	if err != nil {
		t.Fatalf("ConnectSSH: %v", err)
	}
	defer func() { _ = conn.Close() }()
	const hello = "SSH-2.0-hsulab-test\r\n"
	if _, err := conn.Write([]byte(hello)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(hello))
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != hello {
		t.Fatalf("echo through the tunnel = %q, %v", got, err)
	}
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:22" {
		t.Fatalf("sshd dialed %v, want 127.0.0.1:22 only", dialed)
	}
	if len(gate.asked) != 1 || gate.asked[0].UserID != w.owner.userID || gate.asked[0].DeviceKeyID != w.deviceKeyID {
		t.Fatalf("gate asked %+v", gate.asked)
	}
	if gate.grant[0] != fxGrantID {
		t.Fatalf("gate got grant %q", gate.grant[0])
	}
	if targetMgr.ActiveStreams() != 1 {
		t.Fatalf("active streams = %d, want 1", targetMgr.ActiveStreams())
	}
}

func TestSSHTunnelRefusedBeforeAnyByte(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	var dialed []string
	clientMgr, _ := sshWorld(t, ctx, w, &fakeGate{allow: false}, &dialed)
	if err := clientMgr.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := clientMgr.ConnectSSH(ctx, "gpu1"); err == nil {
		t.Fatal("tunnel opened without an allowing gate")
	}
	if len(dialed) != 0 {
		t.Fatalf("sshd dialed for a refused tunnel: %v", dialed)
	}
}

func TestSSHWithoutGateOrWithoutAccessRefused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	clientMgr, _ := sshWorld(t, ctx, w, nil, nil)
	if err := clientMgr.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := clientMgr.ConnectSSH(ctx, "gpu1"); err == nil {
		t.Fatal("tunnel opened to a target with no SSH gate")
	}
	if _, err := clientMgr.ConnectSSH(ctx, "nowhere"); err == nil {
		t.Fatal("tunnel opened to a machine that is not in the access view")
	}
}

func TestSSHTunnelClosesOnRevocation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	gate := &fakeGate{allow: true}
	clientMgr, targetMgr := sshWorld(t, ctx, w, gate, nil)
	if err := clientMgr.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	conn, err := clientMgr.ConnectSSH(ctx, "gpu1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}

	// The grant is revoked: the next Recheck closes the open tunnel.
	gate.set(false)
	targetMgr.Recheck()
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("tunnel still open after the grant was revoked")
	}
}

func TestOpenSSHStreamDirect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	gate := &fakeGate{allow: true}
	targetMgr := mustSSHTarget(t, ctx, w, gate)
	_ = targetMgr
	cs, ts := sessionPair()
	go targetMgr.Serve(ctx, ts)
	conn, err := OpenSSHStream(ctx, cs, w.deviceSelf(), fxMachineID, fxGrantID, "", w.target.Public)
	if err != nil {
		t.Fatalf("OpenSSHStream: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("direct")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 6)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "direct" {
		t.Fatalf("echo = %q, %v", got, err)
	}

	// A requester with no chain proof is refused before any stream opens.
	bare := w.deviceSelf()
	bare.Proof = nil
	if _, err := OpenSSHStream(ctx, cs, bare, fxMachineID, fxGrantID, "", w.target.Public); err == nil {
		t.Fatal("OpenSSHStream sent a requester without a proof")
	}
	// And a machine key the caller does not pin is refused by the handshake.
	if _, err := OpenSSHStream(ctx, cs, w.deviceSelf(), fxMachineID, fxGrantID, "", nil); err == nil {
		t.Fatal("OpenSSHStream without the machine's Noise key")
	}
}

// mustSSHTarget builds only the target side, with the gate, for direct-stream tests.
func mustSSHTarget(t *testing.T, ctx context.Context, w fxWorld, gate SSHGate) *Manager {
	t.Helper()
	m, err := NewManager(Config{
		GOOS: "linux", StateDir: t.TempDir(), HostsPath: filepath.Join(t.TempDir(), "hosts"),
		Self: Self{Noise: w.target}, Policy: w.targetStore, Net: newFakeNet(), SSH: gate,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dial: func(context.Context, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() { _, _ = io.Copy(server, server) }()
			return client, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// setDeadline sets the deadline of a tunnel connection (the Noise connection has SetDeadline).
func setDeadline(c io.ReadWriteCloser, t time.Time) error {
	if d, ok := c.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}

// echoText writes b and reads it back, so the tunnel is known to be open.
func echoText(t *testing.T, conn io.ReadWriteCloser, b string) {
	t.Helper()
	if _, err := conn.Write([]byte(b)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(b))
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
}

// TestSSHTunnelCarriesItsAccount (PROTOCOL.md 12.28): the account a client binds reaches the target's gate, and a
// recheck asks about that account only, so taking another account away leaves the tunnel open.
func TestSSHTunnelCarriesItsAccount(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	gate := &fakeGate{allow: true, accounts: []string{"alice", "root"}}
	targetMgr := mustSSHTarget(t, ctx, w, gate)
	cs, ts := sessionPair()
	go targetMgr.Serve(ctx, ts)
	conn, err := OpenSSHStream(ctx, cs, w.deviceSelf(), fxMachineID, "admin", "alice", w.target.Public)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	echoText(t, conn, "bound")
	gate.mu.Lock()
	seen := append([]string(nil), gate.account...)
	gate.mu.Unlock()
	if len(seen) != 1 || seen[0] != "alice" {
		t.Fatalf("gate saw accounts %v", seen)
	}
	gate.setAccounts("alice")
	targetMgr.Recheck()
	echoText(t, conn, "still")
	gate.mu.Lock()
	seen = append([]string(nil), gate.account...)
	gate.mu.Unlock()
	if seen[len(seen)-1] != "alice" {
		t.Fatalf("recheck asked about %q", seen[len(seen)-1])
	}
}

// TestUnboundSSHTunnelClosesWhenAnyAccountGoes: a tunnel from an older client names no account, so it could be any
// login its grant allowed at open. Taking away one of them (root) closes it (conservative, PROTOCOL.md 12.28).
func TestUnboundSSHTunnelClosesWhenAnyAccountGoes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	gate := &fakeGate{allow: true, accounts: []string{"alice", "root"}}
	targetMgr := mustSSHTarget(t, ctx, w, gate)
	cs, ts := sessionPair()
	go targetMgr.Serve(ctx, ts)
	conn, err := OpenSSHStream(ctx, cs, w.deviceSelf(), fxMachineID, "admin", "", w.target.Public)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	echoText(t, conn, "legacy")
	targetMgr.Recheck()
	echoText(t, conn, "same")
	gate.setAccounts("alice")
	targetMgr.Recheck()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("unbound tunnel still open after root was taken away")
	}
}
