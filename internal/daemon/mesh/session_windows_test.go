//go:build connect2 && windows

package mesh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/windows"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

func TestMeshWindowsRouteScope(t *testing.T) {
	for _, value := range []string{"10.77.254.251", "fd68:7375:6c61::fefb"} {
		ip := netip.MustParseAddr(value)
		row := windowsRouteRow(123, ip)
		if row.InterfaceLuid != 123 || windowsPrefix(row.DestinationPrefix) != netip.PrefixFrom(ip, ip.BitLen()) {
			t.Fatal("expected single-host route on the owned interface")
		}
		if row.NextHop != (windows.RawSockaddrInet{Family: row.DestinationPrefix.Prefix.Family}) {
			t.Fatal("next hop must be on-link")
		}
	}
}

func TestMeshWindowsCancelledSetup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := CreateWindowsTUN(ctx, protocol.Binding{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestMeshWindowsMTURequiresOwnedDevice(t *testing.T) {
	w := &windowsTUN{}
	w.mtu.Store(1280)
	for _, mtu := range []int{-1, 0, 1279, 1280, 1420, 1500} {
		if err := w.setMeshMTU(mtu); err == nil {
			t.Fatalf("unowned adapter accepted MTU %d", mtu)
		}
	}
	w.closed = true
	if err := w.setMeshMTU(1420); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed adapter: %v", err)
	}
	if mtu, err := w.MTU(); err != nil || mtu != 1280 {
		t.Fatal("failed update changed reported MTU")
	}
}

func TestMeshWindowsWintun(t *testing.T) {
	if os.Getenv("HSULAB_TEST_WINTUN") != "1" {
		t.Skip("requires an explicitly designated elevated Windows test host with wintun.dll")
	}
	for range 2 {
		a, b := makeEndpoint(t, "a", "10.77.254.250"), makeEndpoint(t, "b", "10.77.254.251")
		dev, err := CreateWindowsTUN(t.Context(), a.peer.Binding, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := dev.Close(); err != nil {
				t.Error(err)
			}
		})
		nic := dev.(*windowsTUN)
		for _, mtu := range []int{1420, 1280} {
			if err := nic.setMeshMTU(mtu); err != nil {
				t.Fatal(err)
			}
			iface := windows.MibIpInterfaceRow{InterfaceLuid: nic.luid, Family: windows.AF_INET}
			if err := windows.GetIpInterfaceEntry(&iface); err != nil {
				t.Fatal(err)
			}
			if got, err := nic.MTU(); err != nil || got != mtu || int(iface.NlMtu) != mtu || iface.ForwardingEnabled != 0 || iface.DisableDefaultRoutes != 1 {
				t.Fatal("MTU or routing settings diverged")
			}
		}
		if err := nic.AddPeer(b.peer.Binding); err != nil {
			t.Fatal(err)
		}
		row := windowsRouteRow(nic.luid, b.peer.Binding.Address())
		if err := windows.GetIpForwardEntry2(&row); err != nil {
			t.Fatal(err)
		}
		if err := nic.RemovePeer(b.peer.Binding); err != nil {
			t.Fatal(err)
		}
		if err := checkWindowsRoute(b.peer.Binding.Address()); err != nil {
			t.Fatal(err)
		}
		if err := nic.AddPeer(b.peer.Binding); err != nil {
			t.Fatal(err)
		}
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		for _, e := range []*endpoint{a, b} {
			if err := checkWindowsRoute(e.peer.Binding.Address()); err != nil {
				t.Fatal(err)
			}
		}
	}
}
