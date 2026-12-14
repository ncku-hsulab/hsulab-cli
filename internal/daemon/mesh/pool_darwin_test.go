//go:build connect2 && darwin

package mesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// Exercise the ownership decisions without launching commands or opening utun.
func TestMeshMacHostRoutes(t *testing.T) {
	for _, tc := range []struct{ family, ip, peer string }{
		{"-inet", "10.77.2.1", "10.77.2.2"},
		{"-inet6", "fd68:7375:6c61::201", "fd68:7375:6c61::202"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			local := makeEndpoint(t, "local", tc.ip).peer.Binding
			p := makeEndpoint(t, "peer", tc.peer).peer.Binding
			old := makeEndpoint(t, "old", tc.peer).peer.Binding
			const name = "utunTest"
			var owner string
			var adds, deletes int
			var failCheck bool
			run := func(_ context.Context, prog string, args ...string) ([]byte, error) {
				t.Helper()
				if prog == "/sbin/ifconfig" {
					want := []string{name, "inet", tc.ip, tc.ip, "netmask", "255.255.255.255", "up"}
					if tc.family == "-inet6" {
						want = []string{name, "inet6", tc.ip, "prefixlen", "128", "up"}
					}
					if !slices.Equal(want, args) {
						t.Fatalf("unexpected interface config %v", args)
					}
					return nil, nil
				}
				if prog != "/sbin/route" || len(args) < 4 || args[0] != "-n" || args[2] != tc.family {
					t.Fatalf("unexpected command %s %v", prog, args)
				}
				if args[1] == "get" {
					if args[3] != tc.peer {
						t.Fatal("unexpected route lookup")
					}
					if failCheck && owner == name {
						failCheck = false
						return nil, errors.New("query failed")
					}
					if owner == "" {
						if tc.family == "-inet6" {
							return []byte("route: writing to routing socket: not in table"), errors.New("no route")
						}
						return []byte("destination: default\ninterface: en0\n"), nil
					}
					return []byte(fmt.Sprintf("destination: %s\ninterface: %s\n", tc.peer, owner)), nil
				}
				if !slices.Equal(args[3:], []string{"-host", tc.peer, "-interface", name}) {
					t.Fatalf("not a scoped host operation %v", args)
				}
				switch args[1] {
				case "add":
					if owner != "" {
						t.Fatal("tried to replace route")
					}
					owner = name
					adds++
				case "delete":
					if owner != name {
						t.Fatal("tried to delete foreign route")
					}
					owner = ""
					deletes++
				default:
					t.Fatalf("unexpected route command %v", args)
				}
				return nil, nil
			}
			m := &macTUN{local: local, name: name, run: run, peers: make(platformRoutes)}
			if err := m.setup(t.Context(), []protocol.Binding{p}); err != nil {
				t.Fatal(err)
			}
			if err := m.RemovePeer(old); err != nil || owner != name {
				t.Fatal("stale binding removed peer")
			}
			owner = "utunOther"
			if err := m.RemovePeer(p); err != nil || deletes != 0 {
				t.Fatal("foreign route changed")
			}
			if err := m.AddPeer(p); err == nil || adds != 1 {
				t.Fatal("conflict ignored")
			}
			owner = ""
			failCheck = true
			if err := m.AddPeer(p); err == nil || owner != "" || deletes != 1 {
				t.Fatal("failed verification did not roll back")
			}
			if err := m.AddPeer(p); err != nil {
				t.Fatal(err)
			}
			if err := m.RemovePeer(p); err != nil || owner != "" || deletes != 2 {
				t.Fatal("failed to remove owned route")
			}
			if err := m.RemovePeer(p); err != nil || deletes != 2 {
				t.Fatal("double remove")
			}
		})
	}
}

func TestMeshMacMTU(t *testing.T) {
	a := makeEndpoint(t, "local", "10.77.2.1")
	nic := a.nic.TUN()
	defer nic.Close()
	failed := errors.New("ifconfig failed")
	var calls []string
	m := &macTUN{Device: nic, name: "utun42", local: a.peer.Binding, run: func(ctx context.Context, prog string, args ...string) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 2*time.Second || ctx.Err() != nil {
			t.Fatal("missing command deadline")
		}
		calls = append(calls, prog+" "+strings.Join(args, " "))
		if len(calls) == 3 {
			return nil, failed
		}
		return nil, nil
	}}
	for _, mtu := range []int{1420, 1280} {
		if err := m.setMeshMTU(mtu); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.setMeshMTU(1500); err == nil {
		t.Fatal("unnegotiated MTU accepted")
	}
	if err := m.setMeshMTU(1420); !errors.Is(err, failed) {
		t.Fatalf("command error lost: %v", err)
	}
	m.name = "en0"
	if err := m.setMeshMTU(1280); err == nil {
		t.Fatal("non-utun device accepted")
	}
	m.name = "utun42"
	// Do not invoke macTUN.Close: the real teardown inspects system interfaces.
	m.closed = true
	if err := m.setMeshMTU(1280); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed utun: %v", err)
	}
	want := []string{"/sbin/ifconfig utun42 mtu 1420", "/sbin/ifconfig utun42 mtu 1280", "/sbin/ifconfig utun42 mtu 1420"}
	if !slices.Equal(calls, want) {
		t.Fatalf("unexpected commands: %v", calls)
	}
}

// scriptedTUN returns one queued packet per Read, as a utun does, and records what is written back.
type scriptedTUN struct {
	tun.Device
	queue   [][]byte
	written [][]byte
}

func (s *scriptedTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(s.queue) == 0 {
		return 0, net.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], s.queue[0])
	s.queue = s.queue[1:]
	return 1, nil
}

func (s *scriptedTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		s.written = append(s.written, slices.Clone(b[offset:]))
	}
	return len(bufs), nil
}

// Packets this Mac sends to its own address go back to the kernel. Everything else reaches WireGuard.
func TestMeshMacSelfTraffic(t *testing.T) {
	a := makeEndpoint(t, "local", "10.77.2.1")
	own, peer := ipv4Packet(a.peer.Binding.Address()), ipv4Packet(netip.MustParseAddr("10.77.2.2"))
	own[27], peer[27] = 1, 2
	nic := &scriptedTUN{queue: [][]byte{own, own, peer, own}}
	m := &macTUN{Device: nic, name: "utun42", local: a.peer.Binding}
	const offset = 16
	bufs, sizes := [][]byte{make([]byte, offset+1500)}, []int{0}
	n, err := m.Read(bufs, sizes, offset)
	if err != nil || n != 1 || !slices.Equal(bufs[0][offset:offset+sizes[0]], peer) {
		t.Fatalf("peer packet not delivered: %d %v", n, err)
	}
	if len(nic.written) != 2 || !slices.Equal(nic.written[0], own) || !slices.Equal(nic.written[1], own) {
		t.Fatalf("own packets not returned to the kernel: %d", len(nic.written))
	}
	if _, err = m.Read(bufs, sizes, offset); !errors.Is(err, net.ErrClosed) || len(nic.written) != 3 {
		t.Fatalf("closed device: %v, %d returned", err, len(nic.written))
	}
}
