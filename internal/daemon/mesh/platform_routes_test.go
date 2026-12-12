//go:build connect2 && (darwin || linux || windows)

package mesh

import (
	"errors"
	"net/netip"
	"testing"
)

func TestMeshPlatformRouteReattach(t *testing.T) {
	local := makeEndpoint(t, "l", "10.77.1.1").peer.Binding
	peer := makeEndpoint(t, "p", "10.77.1.2").peer.Binding
	renewed := makeEndpoint(t, "p", "10.77.1.2").peer.Binding
	other := makeEndpoint(t, "q", "10.77.1.3").peer.Binding
	routes := platformRoutes{peer.Address(): {binding: peer}, other.Address(): {binding: other}}
	calls := 0
	busy := errors.New("temporary route error")
	remove := func(ip netip.Addr) error {
		t.Helper()
		if ip != peer.Address() {
			t.Fatal("affected unrelated peer")
		}
		calls++
		if calls < 3 {
			return busy
		}
		return nil
	}
	if err := routes.prepare(local, renewed, remove); err == nil || calls != 0 {
		t.Fatal("replaced an active route")
	}
	if err := routes.release(peer, remove); !errors.Is(err, busy) {
		t.Fatal("lost deletion error", err)
	}
	if err := routes.prepare(local, renewed, remove); !errors.Is(err, busy) {
		t.Fatal("lost pending removal", err)
	}
	if err := routes.prepare(local, renewed, remove); err != nil || calls != 3 || len(routes) != 1 {
		t.Fatal("route not recovered on reconnect", err)
	}
	routes[renewed.Address()] = platformRoute{binding: renewed}
	if err := routes.release(peer, remove); err != nil || calls != 3 || len(routes) != 2 {
		t.Fatal("stale removal after reconnect", err)
	}
}
