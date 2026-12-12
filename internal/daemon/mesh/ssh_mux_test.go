//go:build connect2

package mesh

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

func TestMeshOverlaySSH(t *testing.T) {
	t.Run("userspace", func(t *testing.T) {
		client, server := testStacks(t, true)
		testSSHListener(t, client, server)
		// A dedicated listener cannot add a network grant in reverse.
		l, err := client.ListenOverlaySSH()
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		assertSSHDenied(t, server, client)
	})
	t.Run("isolated host interface", func(t *testing.T) {
		a, b := makeEndpoint(t, "client", "10.77.1.1"), makeEndpoint(t, "server", "10.77.1.2")
		host := &testRoutedTUN{Device: b.nic.TUN(), peers: make(map[protocol.Binding]bool)}
		nic, err := wrapSSHDevice(host, b.peer.Binding.Address())
		if err != nil {
			t.Fatal(err)
		}
		node, err := OpenPool(nic, b.peer.Binding, b.private, poolActivity(t, b))
		if err != nil {
			t.Fatal(err)
		}
		defer node.Close()
		x, y := net.Pipe()
		pair, err := node.Attach(PeerStream{Peer: a.peer, Stream: y})
		if err != nil || !host.peers[a.peer.Binding] {
			t.Fatalf("attach host route: %v", err)
		}
		client, err := OpenUserspace(a.peer.Binding, PeerStream{Peer: b.peer, Stream: x}, a.private, poolActivity(t, a))
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server := &Userspace{node: node, local: b.peer.Binding.Address(), done: node.Done()}
		testSSHListener(t, client, server)
		// A normal packet must still reach the host after SSH is disabled.
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		ping, err := client.stack.DialPingAddr(client.local, server.local)
		if err != nil {
			t.Fatal(err)
		}
		defer ping.Close()
		if _, err := ping.Write([]byte{8, 0, 0, 0, 0, 0, 0, 1}); err != nil {
			t.Fatal(err)
		}
		select {
		case raw := <-b.nic.Inbound:
			if q, ok := packet(raw, server.local); !ok || q.Protocol != "ICMP_ECHO" {
				t.Fatal("unexpected delivery to host")
			}
		case <-ctx.Done():
			t.Fatal("normal host traffic lost")
		}
		select {
		case b.nic.Outbound <- tuntest.Ping(client.local, server.local):
		case <-ctx.Done():
			t.Fatal("host reader stopped")
		}
		if err := pair.Close(); err != nil || host.peers[a.peer.Binding] {
			t.Fatalf("remove host route: %v", err)
		}
	})
}

func assertSSHDenied(t *testing.T, client, server *Userspace) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if c, err := client.DialContext(ctx, "tcp", netip.AddrPortFrom(server.local, 22).String()); err == nil {
		_ = c.Close()
		t.Fatal("unexpected SSH connection")
	}
}

func testSSHListener(t *testing.T, client, server *Userspace) {
	t.Helper()
	if _, err := server.ListenTCP(22); err == nil {
		t.Fatal("public listener exposed port 22")
	}
	addr := netip.AddrPortFrom(server.local, 22).String()
	assertSSHDenied(t, client, server)
	l, err := server.ListenOverlaySSH()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	c, err := client.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	deadline, _ := ctx.Deadline()
	_ = s.SetDeadline(deadline)
	_ = c.SetDeadline(deadline)
	if _, err := s.Write([]byte("SSH")); err != nil {
		t.Fatal(err)
	}
	var buf [3]byte
	if _, err := io.ReadFull(c, buf[:]); err != nil || string(buf[:]) != "SSH" {
		t.Fatalf("overlay response: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	assertSSHDenied(t, client, server)
}
