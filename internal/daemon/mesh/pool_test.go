//go:build connect2

package mesh

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

func poolActivity(t *testing.T, e *endpoint) *Activity {
	t.Helper()
	a, err := OpenActivity("", e.peer.Binding.Node(), func() authz.Target { return *e.policy.Load() })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// All three use real encrypted netstack devices, without host networking.
func TestMeshPoolLifecycle(t *testing.T) {
	a, b, c := makeEndpoint(t, "a", "10.77.1.1"), makeEndpoint(t, "b", "10.77.1.2"), makeEndpoint(t, "c", "10.77.1.3")
	pool := func(e *endpoint) *Userspace {
		t.Helper()
		u, err := OpenUserspacePool(e.peer.Binding, e.private, poolActivity(t, e))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = u.Close() })
		return u
	}
	hub, left, right := pool(a), pool(b), pool(c)
	connect := func(e *endpoint, u *Userspace) (Pair, Pair) {
		t.Helper()
		x, y := net.Pipe()
		p, err := hub.Attach(PeerStream{Peer: e.peer, Stream: x})
		if err != nil {
			t.Fatal(err)
		}
		q, err := u.Attach(PeerStream{Peer: a.peer, Stream: y})
		if err != nil {
			t.Fatal(err)
		}
		return p, q
	}
	ab, ba := connect(b, left)
	ac, ca := connect(c, right)
	dup, other := net.Pipe()
	defer dup.Close()
	defer other.Close()
	if _, err := hub.Attach(PeerStream{Peer: b.peer, Stream: dup}); err == nil {
		t.Fatal("duplicate peer accepted")
	}
	// This covers all encrypted connections, transfers and reattachments.
	// macOS race instrumentation can take several seconds across three stacks.
	// Peer withdrawal below still has a separate one-second deadline.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	listen := func(u *Userspace) net.Listener {
		t.Helper()
		l, err := u.ListenTCP(8080)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	leftL, rightL := listen(left), listen(right)
	open := func(u *Userspace, l net.Listener) func() {
		t.Helper()
		dst := netip.AddrPortFrom(u.local, 8080)
		client, err := hub.DialContext(ctx, "tcp", dst.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		server, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		_ = client.SetDeadline(deadline)
		_ = server.SetDeadline(deadline)
		return func() {
			t.Helper()
			if _, err := client.Write([]byte("test")); err != nil {
				t.Fatal(err)
			}
			var buf [4]byte
			if _, err := io.ReadFull(server, buf[:]); err != nil || string(buf[:]) != "test" {
				t.Fatalf("TCP transfer: %v", err)
			}
		}
	}
	open(left, leftL)()
	check := open(right, rightL)
	check()
	wait := func(p Pair) {
		t.Helper()
		select {
		case <-p.Done():
		case <-time.After(time.Second):
			t.Fatal("peer still connected")
		}
	}
	_ = ba.Close()
	wait(ab)
	if hub.connected(left.local) || hub.node.wg.LookupPeer(b.peer.Binding.PublicKey()) != nil {
		t.Fatal("stale route after EOF")
	}
	check()
	ab2, _ := connect(b, left)
	_ = ab.Close()
	open(left, leftL)()
	hub.node.Revoke(left.local)
	wait(ab2)
	check()
	_ = hub.Close()
	wait(ac)
	wait(ca)
	if _, err := hub.Attach(PeerStream{Peer: b.peer, Stream: dup}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("attach after shutdown: %v", err)
	}
}

type testRoutedTUN struct {
	tun.Device
	addErr error
	peers  map[protocol.Binding]bool
}

func (n *testRoutedTUN) AddPeer(b protocol.Binding) error {
	if n.addErr != nil {
		return n.addErr
	}
	n.peers[b] = true
	return nil
}

func (n *testRoutedTUN) RemovePeer(b protocol.Binding) error {
	delete(n.peers, b)
	return nil
}

func TestMeshPoolHostRoutes(t *testing.T) {
	a, b := makeEndpoint(t, "a", "10.77.1.1"), makeEndpoint(t, "b", "10.77.1.2")
	nic := &testRoutedTUN{Device: a.nic.TUN(), peers: make(map[protocol.Binding]bool), addErr: errors.New("route conflict")}
	n, err := OpenPool(nic, a.peer.Binding, a.private, poolActivity(t, a))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	x, y := net.Pipe()
	defer y.Close()
	if _, err = n.Attach(PeerStream{Peer: b.peer, Stream: x}); !errors.Is(err, nic.addErr) || n.wg.LookupPeer(b.peer.Binding.PublicKey()) != nil {
		t.Fatalf("route failure did not unwind: %v", err)
	}
	nic.addErr = nil
	x2, y2 := net.Pipe()
	defer y2.Close()
	p, err := n.Attach(PeerStream{Peer: b.peer, Stream: x2})
	if err != nil || !nic.peers[b.peer.Binding] {
		t.Fatalf("missing host route: %v", err)
	}
	if err = p.Close(); err != nil || len(nic.peers) != 0 {
		t.Fatalf("stale host route: %v", err)
	}
}
