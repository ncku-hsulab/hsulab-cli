//go:build connect2 && darwin

package mesh

import (
	"bytes"
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"golang.org/x/sys/unix"
)

func TestMacPairLifecycle(t *testing.T) {
	if os.Getenv("HSULAB_TEST_UTUN") != "1" || os.Geteuid() != 0 {
		t.Skip("requires explicit privileged utun test")
	}
	for _, mode := range []string{"stop", "disconnect"} {
		if !t.Run(mode, func(t *testing.T) {
			a, b := makeEndpoint(t, "a", "10.77.254.250"), makeEndpoint(t, "b", "10.77.254.251")
			left, right := net.Pipe()
			server := b.start(t, a.peer, right)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pair, err := StartMacPair(ctx, a.private, a.peer.Binding, PeerStream{Peer: b.peer, Stream: left}, func() authz.Target { return *a.policy.Load() })
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := pair.Close(); err != nil {
					t.Error(err)
				}
			}()
			testEcho(t, pair, a, b)
			if mode == "stop" {
				cancel()
			} else {
				server.Close()
			}
			select {
			case <-pair.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("session did not stop")
			}
			if err := pair.Close(); err != nil {
				t.Fatal(err)
			}
			for _, e := range []*endpoint{a, b} {
				if dst, _, err := routeFor(t.Context(), e.peer.Binding.Address()); err != nil || dst != "default" {
					t.Fatalf("route not restored: %q %v", dst, err)
				}
			}
		}) {
			return
		}
	}
}

func testEcho(t *testing.T, pair *MacPair, a, b *endpoint) {
	iface, err := net.InterfaceByName(pair.name)
	if err != nil {
		t.Fatal(err)
	}
	src, dst := a.peer.Binding.Address(), b.peer.Binding.Address()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: src.AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var bindErr error
	if err = raw.Control(func(fd uintptr) {
		bindErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
	}); err != nil || bindErr != nil {
		t.Fatal(err, bindErr)
	}
	deadline := time.Now().Add(3 * time.Second)
	if err = c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	payload := []byte("hsulab temporary interface")
	if _, err = c.WriteToUDP(payload, &net.UDPAddr{IP: dst.AsSlice(), Port: 45321}); err != nil {
		t.Fatal(err)
	}
	select {
	case buf := <-b.nic.Inbound:
		q, ok := packet(buf, dst)
		if !ok || q.Source != src || q.Protocol != "UDP" || q.Port != 45321 || !bytes.Equal(buf[28:], payload) {
			t.Fatal("unexpected payload")
		}
		// Exchanging source/destination preserves both one's-complement checksums.
		reply := bytes.Clone(buf)
		copy(reply[12:16], buf[16:20])
		copy(reply[16:20], buf[12:16])
		copy(reply[20:22], buf[22:24])
		copy(reply[22:24], buf[20:22])
		select {
		case b.nic.Outbound <- reply:
		case <-time.After(time.Until(deadline)):
			t.Fatal("echo blocked")
		}
	case <-time.After(time.Until(deadline)):
		t.Fatal("utun packet missing")
	}
	var buf [128]byte
	n, from, err := c.ReadFromUDPAddrPort(buf[:])
	if err != nil || from.Addr() != dst || from.Port() != 45321 || !bytes.Equal(buf[:n], payload) {
		t.Fatalf("echo failed: %v", err)
	}
}
