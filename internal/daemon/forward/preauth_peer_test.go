package forward

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// TestPreauthSlotsPerPeer (review L5): one requester that opens streams and stops after the header holds at most
// maxPreauthPerPeer of the shared pre-handshake slots; its next stream is closed, and another requester still gets in.
func TestPreauthSlotsPerPeer(t *testing.T) {
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	_ = os.WriteFile(hosts, nil, 0o644)
	m, err := NewManager(Config{
		GOOS: "linux", StateDir: dir, HostsPath: hosts, Net: newFakeNet(),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// open starts one target stream for a requester and writes its header only, so it waits for the proof.
	open := func(device string) net.Conn {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		go m.serveLimited(ctx, pipeStream{server})
		h := &controlv1.StreamHeader{
			Kind: controlv1.StreamHeader_KIND_FORWARD, Service: "ssh", Port: 22,
			Requester: &controlv1.Requester{UserId: "u-" + device, DeviceKeyId: device},
		}
		if err := clientstream.WriteHeader(client, h); err != nil {
			t.Fatal(err)
		}
		return client
	}
	waitHeld := func(peer string, n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for m.preauthPeers.held(peer) != n {
			if time.Now().After(deadline) {
				t.Fatalf("%s holds %d slots, want %d", peer, m.preauthPeers.held(peer), n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	var held []net.Conn
	for range maxPreauthPerPeer {
		held = append(held, open("dev-a"))
	}
	waitHeld("device:dev-a", maxPreauthPerPeer)

	// The next stream of the same requester is closed at once.
	over := open("dev-a")
	_ = over.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := over.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("a stream over the per-peer cap was kept: %v", err)
	}
	waitHeld("device:dev-a", maxPreauthPerPeer)

	// Another requester still gets a slot.
	open("dev-b")
	waitHeld("device:dev-b", 1)

	// Slots come back when the streams end.
	for _, c := range held {
		_ = c.Close()
	}
	waitHeld("device:dev-a", 0)
	open("dev-a")
	waitHeld("device:dev-a", 1)
}

func TestPreauthPeerNames(t *testing.T) {
	route := &controlv1.StreamHeader{
		Kind: controlv1.StreamHeader_KIND_HTTP_ROUTE, RouteId: "r1",
		Requester: &controlv1.Requester{DeviceKeyId: "d"},
	}
	if got := preauthPeer(route); got != "route:r1" {
		t.Fatalf("route peer %q", got)
	}
	if got := preauthPeer(&controlv1.StreamHeader{Requester: &controlv1.Requester{UserId: "u"}}); got != "user:u" {
		t.Fatalf("user peer %q", got)
	}
	if got := preauthPeer(&controlv1.StreamHeader{}); got != "unnamed" {
		t.Fatalf("empty peer %q", got)
	}
}
