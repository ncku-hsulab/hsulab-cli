//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

type localCarrier struct {
	transport.Session
	stream   transport.Stream
	accepted atomic.Bool
}

func (c *localCarrier) OpenStream(context.Context) (transport.Stream, error) { return c.stream, nil }

func (c *localCarrier) AcceptStream(ctx context.Context) (transport.Stream, error) {
	if !c.accepted.Swap(true) {
		return c.stream, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestMeshRuntime(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, b := makeEndpoint(t, "a", "10.77.1.1"), makeEndpoint(t, "b", "10.77.1.2")
	identities := map[*endpoint]*keys.MeshKeys{}
	for _, ep := range []*endpoint{a, b} {
		id, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		identities[ep] = &keys.MeshKeys{Identity: id}
	}
	enroll := func(e *endpoint) Enrollment {
		pin, err := identities[e].Identity.PinnedKey()
		if err != nil {
			t.Fatal(err)
		}
		return Enrollment{Machine: e.peer.Binding.Node(), IP: e.peer.Binding.Address(), Pin: pin}
	}
	var revoked atomic.Bool
	runtimeFor := func(src, dst *endpoint) *Runtime {
		return &Runtime{
			Handshake: Handshake{Local: enroll(src), Remote: enroll(dst), Peer: authz.Peer{Kind: "machine", Owner: "owner"}, Revoked: func(string) bool { return false }},
			Keys:      identities[src], Target: func() authz.Target { return *src.policy.Load() },
			Allowed: func() bool { return !revoked.Load() }, StateDir: t.TempDir(),
			Open: func(_ context.Context, l protocol.Binding, p PeerStream, k *ecdh.PrivateKey, activity *Activity) (Pair, error) {
				return OpenDevice(src.nic.TUN(), l, p, k, activity)
			},
		}
	}
	caller, receiver := runtimeFor(a, b), runtimeFor(b, a)
	m, err := forward.NewManager(forward.Config{Mesh: receiver, StateDir: t.TempDir(), Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	left, x := net.Pipe()
	y, right := net.Pipe()
	defer x.Close()
	defer y.Close()
	go m.Serve(ctx, &localCarrier{stream: handshakePipe{right}})
	// Mimic the authenticated relay's header rewrite. It sees only framed data
	// after that point. No private keys or policy snapshots cross the pipe.
	go func() {
		defer x.Close()
		defer y.Close()
		h, err := clientstream.ReadHeader(x)
		if err != nil || h.GetTargetMachineId() != "b" {
			return
		}
		h.TargetMachineId = ""
		h.Requester = &controlv1.Requester{DeviceKeyId: caller.Handshake.Local.Pin.ID}
		if clientstream.WriteHeader(y, h) != nil {
			return
		}
		go func() { defer x.Close(); _, _ = io.Copy(x, y) }()
		_, _ = io.Copy(y, x)
	}()
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- caller.Dial(ctx, &localCarrier{stream: handshakePipe{left}}, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("dial: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	ping := tuntest.Ping(b.peer.Binding.Address(), a.peer.Binding.Address())
	select {
	case a.nic.Outbound <- ping:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case got := <-b.nic.Inbound:
		if !bytes.Equal(got, ping) {
			t.Fatal("packet changed")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if m.ActiveStreams() != 1 {
		t.Fatal("updater cannot see mesh stream")
	}
	revoked.Store(true)
	limit := time.After(time.Second)
	m.Recheck()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-limit:
		t.Fatal("revocation left caller connected")
	}
	for m.ActiveStreams() != 0 {
		select {
		case <-limit:
			t.Fatal("revocation left receiver connected")
		case <-time.After(time.Millisecond):
		}
	}
	restored, err := OpenActivity(receiver.StateDir, "b", receiver.Target)
	if err != nil || restored.Target().Activity["owner"].IsZero() {
		t.Fatal("lost grant activity after shutdown", err)
	}
}
