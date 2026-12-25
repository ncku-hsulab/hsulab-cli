package forward

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// routeAuth is an Authorizer whose signed policy publishes "web" on signedPort as a public route. Like
// policystore.Store, Authorize decides HTTP_ROUTE from the service alone; the port is the caller's job.
type routeAuth struct {
	signedPort int
}

func (routeAuth) VerifyRequester([]policy.Envelope, []byte) (policystore.Requester, error) {
	return policystore.Requester{}, nil
}

func (routeAuth) VerifyTerminalRequester(policy.RequesterProof, []byte, time.Time) (policystore.Requester, policy.TerminalKey, error) {
	return policystore.Requester{}, policy.TerminalKey{}, errors.New("no terminals")
}

func (routeAuth) TerminalLive(time.Time, []policy.Envelope, policy.TerminalKey) error { return nil }

func (routeAuth) ReplayChain([]policy.Envelope) error { return nil }

func (routeAuth) VerifyTarget(string, []byte, []byte) error { return nil }

func (routeAuth) Refresh(req policystore.Requester) policystore.Requester { return req }

func (a routeAuth) ServicePort(service string) (int, bool) {
	if service != "web" {
		return 0, false
	}
	return a.signedPort, true
}

func (a routeAuth) Authorize(_ time.Time, _ policystore.Requester, kind policystore.Kind, target policystore.Target) policystore.Decision {
	if kind != policystore.KindHTTPRoute {
		return policystore.Decision{Reason: "unexpected_kind"}
	}
	if target.Service != "web" {
		return policystore.Decision{Reason: "service_not_public"}
	}
	return policystore.Decision{Allowed: true, Reason: "public_route"}
}

// dialLog records every address the route handler dials.
type dialLog struct {
	mu    sync.Mutex
	addrs []string
}

func (d *dialLog) dial(_ context.Context, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	client, server := net.Pipe()
	go func() { _ = server.Close() }()
	return client, nil
}

func (d *dialLog) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

func newRouteManager(t *testing.T, auth Authorizer, dl *dialLog) *Manager {
	t.Helper()
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(Config{
		GOOS: "linux", StateDir: filepath.Join(dir, "state"), HostsPath: hosts,
		Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Net:    newFakeNet(),
		Listen: newFakeNetwork().listen,
		Policy: auth, Dial: dl.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The relay names a port that the signed policy does not publish. The daemon must not dial the relay's
// port: it refuses the stream (or dials the signed port). Here the policy says 9001 and the relay says 8001.
func TestHTTPRouteIgnoresRelayPort(t *testing.T) {
	dl := &dialLog{}
	m := newRouteManager(t, routeAuth{signedPort: 9001}, dl)
	m.AttachRoute("route-1", "web", 8001)

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	hdr := &controlv1.StreamHeader{RouteId: "route-1"}
	m.serveHTTPRoute(context.Background(), pipeStream{server}, hdr, func() {})

	for _, addr := range dl.dialed() {
		if addr == "127.0.0.1:8001" {
			t.Fatalf("daemon dialed the relay's port: %v", dl.dialed())
		}
	}
}

// When the relay and the signed policy agree, the daemon dials the signed port.
func TestHTTPRouteDialsSignedPort(t *testing.T) {
	dl := &dialLog{}
	m := newRouteManager(t, routeAuth{signedPort: 9001}, dl)
	m.AttachRoute("route-2", "web", 9001)

	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		m.serveHTTPRoute(context.Background(), pipeStream{server}, &controlv1.StreamHeader{RouteId: "route-2"}, func() {})
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(dl.dialed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	_ = client.Close()
	<-done
	got := dl.dialed()
	if len(got) != 1 || got[0] != "127.0.0.1:9001" {
		t.Fatalf("dialed %v, want [127.0.0.1:9001]", got)
	}
}
