package forward

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// recordingTunnels is an SSH tunnel table that keeps what forward opened and closed.
type recordingTunnels struct {
	mu       sync.Mutex
	failOpen bool
	live     map[netip.AddrPort]recordedTunnel
	closed   []netip.AddrPort
}

type recordedTunnel struct {
	server netip.AddrPort
	req    policystore.Requester
	grant  string
}

func newRecordingTunnels() *recordingTunnels {
	return &recordingTunnels{live: map[netip.AddrPort]recordedTunnel{}}
}

func (r *recordingTunnels) Open(client, server netip.AddrPort, req policystore.Requester, grantID, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failOpen {
		return errors.New("write failed")
	}
	r.live[client] = recordedTunnel{server: server, req: req, grant: grantID}
	return nil
}

func (r *recordingTunnels) Close(client netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.live, client)
	r.closed = append(r.closed, client)
}

func (r *recordingTunnels) get(client netip.AddrPort) (recordedTunnel, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.live[client]
	return t, ok
}

func (r *recordingTunnels) liveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.live)
}

// echoSSHD stands in for sshd: every dial is a real loopback TCP connection that echoes, so the tunnel
// has a local endpoint to record, as it would toward a real sshd.
type echoSSHD struct {
	ln     net.Listener
	mu     sync.Mutex
	dialed []net.Conn
}

func startEchoSSHD(t *testing.T) *echoSSHD {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	return &echoSSHD{ln: ln}
}

func (s *echoSSHD) dial(ctx context.Context, _ string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.ln.Addr().String())
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dialed = append(s.dialed, c)
	return c, nil
}

// clientEndpoint is hsulabd's local endpoint toward sshd for the last dial: what sshd reports as the client.
func (s *echoSSHD) clientEndpoint(t *testing.T) netip.AddrPort {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.dialed) == 0 {
		t.Fatal("sshd was never dialed")
	}
	return netip.MustParseAddrPort(s.dialed[len(s.dialed)-1].LocalAddr().String())
}

// readOrFail reads one byte under its own timer: the noise connection ignores read deadlines here.
func readOrFail(t *testing.T, conn io.Reader, timeout time.Duration) error {
	t.Helper()
	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		return err
	case <-time.After(timeout):
		t.Fatal("the tunnel is still open")
		return nil
	}
}

func openEchoTunnel(t *testing.T, ctx context.Context, w fxWorld, gate SSHGate, tunnels SSHTunnelTable) (*Manager, *Manager, *echoSSHD, io.ReadWriteCloser) {
	t.Helper()
	clientMgr, targetMgr := sshWorld(t, ctx, w, gate, nil)
	sshd := startEchoSSHD(t)
	targetMgr.dialFn = sshd.dial
	targetMgr.cfg.SSHTunnels = tunnels
	if err := clientMgr.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	conn, err := clientMgr.ConnectSSH(ctx, "gpu1", "alice")
	if err != nil {
		t.Fatalf("ConnectSSH: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return clientMgr, targetMgr, sshd, conn
}

// The tunnel is recorded under sshd's client endpoint with the requester the stream was verified for. When
// the grant is removed, the next Recheck closes it and forgets it, before the sshd connection goes away.
func TestSSHTunnelRecordedAndForgottenWhenPolicyCutsIt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	gate := &fakeGate{allow: true}
	tunnels := newRecordingTunnels()
	_, targetMgr, sshd, conn := openEchoTunnel(t, ctx, w, gate, tunnels)

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}

	client := sshd.clientEndpoint(t)
	rec, ok := tunnels.get(client)
	if !ok {
		t.Fatalf("tunnel at %v not recorded", client)
	}
	if rec.server != netip.MustParseAddrPort("127.0.0.1:22") || rec.grant != fxGrantID ||
		rec.req.UserID != w.owner.userID || rec.req.RootKeyID != w.owner.pin.ID || rec.req.DeviceKeyID != w.deviceKeyID {
		t.Fatalf("recorded tunnel = %+v", rec)
	}

	gate.set(false)
	targetMgr.Recheck()
	if err := readOrFail(t, conn, 5*time.Second); err == nil {
		t.Fatal("tunnel of a revoked grant returned data")
	}
	if _, ok := tunnels.get(client); ok || tunnels.liveCount() != 0 {
		t.Fatalf("tunnel still recorded after the cut: %d live", tunnels.liveCount())
	}
	if len(tunnels.closed) != 1 || tunnels.closed[0] != client {
		t.Fatalf("closed = %v, want %v", tunnels.closed, client)
	}
}

// A tunnel the client ends is forgotten too, so the table never lists a port that sshd no longer sees.
func TestSSHTunnelForgottenWhenClientCloses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	tunnels := newRecordingTunnels()
	_, _, sshd, conn := openEchoTunnel(t, ctx, w, &fakeGate{allow: true}, tunnels)
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	client := sshd.clientEndpoint(t)
	if _, ok := tunnels.get(client); !ok {
		t.Fatal("tunnel not recorded")
	}
	_ = conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for tunnels.liveCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tunnels.liveCount() != 0 {
		t.Fatal("tunnel still recorded after the client closed it")
	}
}

// If the table cannot record the tunnel, the stream is refused before any byte reaches sshd: the client
// either fails to open it or reads nothing from it.
func TestSSHTunnelRefusedWhenNotRecorded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	tunnels := newRecordingTunnels()
	tunnels.failOpen = true
	clientMgr, targetMgr := sshWorld(t, ctx, w, &fakeGate{allow: true}, nil)
	sshd := startEchoSSHD(t)
	targetMgr.dialFn = sshd.dial
	targetMgr.cfg.SSHTunnels = tunnels
	if err := clientMgr.SetAccess(ctx, []Machine{{ID: fxMachineID, Name: "gpu1", NoiseKey: w.target.Public, GrantID: fxGrantID}}); err != nil {
		t.Fatal(err)
	}
	conn, err := clientMgr.ConnectSSH(ctx, "gpu1", "alice")
	if err == nil {
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("x"))
		if readErr := readOrFail(t, conn, 5*time.Second); readErr == nil {
			t.Fatal("tunnel was spliced without a record")
		}
	}
	if tunnels.liveCount() != 0 {
		t.Fatal("refused tunnel left an entry")
	}
	// sshd's endpoint is only known once the local connection exists, so the TCP connect happens before
	// the record. Nothing is spliced, so no SSH byte reaches sshd from the client.
	_ = sshd
}
