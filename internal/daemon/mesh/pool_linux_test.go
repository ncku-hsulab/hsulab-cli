//go:build connect2 && linux

package mesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// This test never invokes ip or opens /dev/net/tun.
func TestMeshLinuxHostRoutes(t *testing.T) {
	for _, tc := range []struct{ family, local, peer, mask string }{
		{"-4", "10.77.2.1", "10.77.2.2", "/32"},
		{"-6", "fd68:7375:6c61::201", "fd68:7375:6c61::202", "/128"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			a := makeEndpoint(t, "a", tc.local)
			p := makeEndpoint(t, "b", tc.peer).peer.Binding
			stale := makeEndpoint(t, "stale", tc.peer).peer.Binding
			var owner string
			var deletes int
			var fail bool
			prefix := tc.peer + tc.mask
			query := "-j " + tc.family + " route "
			spec := prefix + " dev hsulab0 proto static src " + tc.local
			run := func(_ context.Context, args ...string) ([]byte, error) {
				t.Helper()
				cmd := strings.Join(args, " ")
				switch cmd {
				case tc.family + " address add " + tc.local + tc.mask + " dev hsulab0 noprefixroute", "link set dev hsulab0 up":
					return nil, nil
				case query + "show table all match " + prefix, query + "show table main exact " + prefix + " proto static":
					if owner == "" {
						return []byte(`[{"dst":"default","dev":"eth0"}]`), nil
					}
					return fmt.Appendf(nil, `[{"dst":"%s","dev":"%s"}]`, tc.peer, owner), nil
				case tc.family + " route add " + spec:
					if owner != "" {
						t.Fatal("replaced foreign route")
					}
					owner = linuxTunnelName
					return nil, nil
				case query + "get " + tc.peer + " from " + tc.local:
					if fail {
						return []byte("not JSON"), nil
					}
					return fmt.Appendf(nil, `[{"dst":"%s","dev":"%s"}]`, tc.peer, owner), nil
				case tc.family + " route del " + spec:
					if owner != linuxTunnelName {
						t.Fatal("deleted foreign route")
					}
					owner = ""
					deletes++
					return nil, nil
				default:
					t.Fatalf("unexpected command %s", cmd)
				}
				return nil, nil
			}
			d := &linuxTUN{Device: a.nic.TUN(), local: a.peer.Binding, run: run, peers: make(platformRoutes)}
			defer d.Close()
			if err := d.setup(t.Context(), []protocol.Binding{p}); err != nil {
				t.Fatal(err)
			}
			if err := d.RemovePeer(stale); err != nil || owner != linuxTunnelName {
				t.Fatal("old handle removed new route")
			}
			owner = "vpn0"
			if err := d.RemovePeer(p); err != nil || deletes != 0 {
				t.Fatal("removed foreign route")
			}
			if err := d.AddPeer(p); err == nil {
				t.Fatal("accepted conflicting route")
			}
			owner = ""
			fail = true
			if err := d.AddPeer(p); err == nil || owner != "" || deletes != 1 {
				t.Fatal("failed verification did not unwind")
			}
			fail = false
			if err := d.AddPeer(p); err != nil {
				t.Fatal(err)
			}
			if err := d.RemovePeer(p); err != nil || owner != "" || deletes != 2 {
				t.Fatal("failed to remove owned route")
			}
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
			if err := d.AddPeer(p); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("add after shutdown: %v", err)
			}
		})
	}
}

func TestMeshLinuxMTU(t *testing.T) {
	a := makeEndpoint(t, "local", "10.77.2.1")
	failed := errors.New("ip failed")
	var calls []string
	d := &linuxTUN{Device: a.nic.TUN(), local: a.peer.Binding, run: func(ctx context.Context, args ...string) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 2*time.Second || ctx.Err() != nil {
			t.Fatal("missing command deadline")
		}
		calls = append(calls, strings.Join(args, " "))
		if len(calls) == 3 {
			return nil, failed
		}
		return nil, nil
	}}
	defer d.Close()
	for _, mtu := range []int{1420, 1280} {
		if err := d.setMeshMTU(mtu); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.setMeshMTU(1500); err == nil {
		t.Fatal("unnegotiated MTU accepted")
	}
	if err := d.setMeshMTU(1420); !errors.Is(err, failed) {
		t.Fatalf("command error lost: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.setMeshMTU(1280); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed TUN: %v", err)
	}
	want := []string{"link set dev hsulab0 mtu 1420", "link set dev hsulab0 mtu 1280", "link set dev hsulab0 mtu 1420"}
	if !slices.Equal(calls, want) {
		t.Fatalf("unexpected commands: %v", calls)
	}
}
