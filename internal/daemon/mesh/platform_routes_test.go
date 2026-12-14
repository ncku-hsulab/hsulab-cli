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

func ipv4Packet(dst netip.Addr) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	d := dst.As4()
	copy(p[16:20], d[:])
	return p
}

func TestSelfAddressed(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.77.4.9"), netip.MustParseAddr("fd68:7375:6c61::409")
	six := make([]byte, 48)
	six[0] = 0x60
	d := v6.As16()
	copy(six[24:40], d[:])
	for _, tc := range []struct {
		name   string
		packet []byte
		local  netip.Addr
		want   bool
	}{
		{"own IPv4", ipv4Packet(v4), v4, true},
		{"peer IPv4", ipv4Packet(netip.MustParseAddr("10.77.4.10")), v4, false},
		{"own IPv6", six, v6, true},
		{"IPv6 against an IPv4 address", six, v4, false},
		{"truncated", ipv4Packet(v4)[:19], v4, false},
		{"empty", nil, v4, false},
		{"not IP", []byte{0x10, 0, 0, 0}, v4, false},
	} {
		if got := selfAddressed(tc.packet, tc.local); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
