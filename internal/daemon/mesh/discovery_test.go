//go:build connect2

package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

func testDiscoveryIdentity(t *testing.T) (*keys.Identity, policy.PinnedKey) {
	t.Helper()
	_, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := &keys.Identity{Ed25519Private: sk}
	pin, err := id.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	return id, pin
}

func TestMeshDiscoveryExchange(t *testing.T) {
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	a := makeEndpoint(t, "a", "10.77.1.8").peer.Binding
	b := makeEndpoint(t, "b", "10.77.1.9").peer.Binding
	as, ap := testDiscoveryIdentity(t)
	bs, bp := testDiscoveryIdentity(t)
	offer := []netip.AddrPort{netip.MustParseAddrPort("10.22.1.8:60401")}
	done := make(chan error, 1)
	go func() {
		list, err := exchangeCandidates(t.Context(), y, b, a, ap, bs, candidateSet{LAN: []netip.AddrPort{}})
		if err == nil && !slices.Equal(list.LAN, offer) {
			t.Errorf("got %+v", list)
		}
		if err == nil {
			err = protocol.WriteDatagram(y, []byte("wireguard"))
		}
		done <- err
	}()
	list, err := exchangeCandidates(t.Context(), x, a, b, bp, as, candidateSet{LAN: offer})
	if err != nil || list.LAN == nil || len(list.LAN) != 0 {
		t.Fatalf("empty offer %v: %v", list, err)
	}
	next, err := protocol.ReadDatagram(x, make([]byte, 16))
	if err != nil || string(next) != "wireguard" {
		t.Fatalf("frame boundary: %q, %v", next, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

type discoveryFrame struct{ bytes.Buffer }

func (*discoveryFrame) Close() error                { return nil }
func (*discoveryFrame) SetDeadline(time.Time) error { return nil }

func TestMeshDiscoveryRejects(t *testing.T) {
	a := makeEndpoint(t, "a", "10.77.1.8").peer.Binding
	b := makeEndpoint(t, "b", "10.77.1.9").peer.Binding
	rekey := makeEndpoint(t, "a", "10.77.1.8").peer.Binding
	signer, pin := testDiscoveryIdentity(t)
	_, other := testDiscoveryIdentity(t)
	ep := netip.MustParseAddrPort("192.168.2.4:9000")
	for _, tc := range []struct {
		name     string
		expected protocol.Binding
		trust    policy.PinnedKey
		offer    []netip.AddrPort
	}{
		{"wrong pin", a, other, []netip.AddrPort{ep}},
		{"rekey", rekey, pin, []netip.AddrPort{ep}},
		{"duplicate", a, pin, []netip.AddrPort{ep, ep}},
		{"loopback", a, pin, []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9000")}},
		{"privileged", a, pin, []netip.AddrPort{netip.MustParseAddrPort("192.168.2.4:53")}},
		{"public", a, pin, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:9000")}},
		{"overlay", a, pin, []netip.AddrPort{netip.MustParseAddrPort("10.77.7.8:9000")}},
		{"missing", a, pin, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := signCandidates(b, a, signer, candidateSet{LAN: tc.offer})
			if err != nil {
				t.Fatal(err)
			}
			var st discoveryFrame
			if err = protocol.WriteDatagram(&st, raw); err != nil {
				t.Fatal(err)
			}
			if _, err = readCandidates(&st, tc.expected, b, tc.trust); err == nil {
				t.Fatal("unexpected candidate accepted")
			}
		})
	}
}

func TestMeshDiscoveryLocalSubnet(t *testing.T) {
	a := []netip.Prefix{netip.MustParsePrefix("10.1.1.2/24"), netip.MustParsePrefix("192.168.5.2/24")}
	b := []netip.Prefix{netip.MustParsePrefix("192.168.5.3/24"), netip.MustParsePrefix("10.1.1.3/24")}
	offer := func(ifaces []netip.Prefix) []netip.AddrPort {
		return []netip.AddrPort{netip.AddrPortFrom(ifaces[0].Addr(), 9000), netip.AddrPortFrom(ifaces[1].Addr(), 9000)}
	}
	ao, bo := offer(a), offer(b)
	if selectLAN(a, ao, bo) != bo[1] || selectLAN(b, bo, ao) != ao[0] {
		t.Fatal("asymmetric selection")
	}
	for _, bad := range []string{"10.1.1.255", "10.1.1.0", "192.168.5.2", "10.1.2.3", "172.16.0.2"} {
		if selectLAN(a, ao, []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(bad), 9000)}).IsValid() {
			t.Errorf("bad destination %v", bad)
		}
	}
}

func TestMeshDiscoveryMapped(t *testing.T) {
	a, b := makeEndpoint(t, "a", "10.77.1.8").peer.Binding, makeEndpoint(t, "b", "10.77.1.9").peer.Binding
	signer, pin := testDiscoveryIdentity(t)
	for _, addr := range []string{"192.0.2.1:60911", "10.77.1.8:60911", "127.0.0.1:60911", "100.64.2.1:60911", "192.168.1.1:60911", "192.0.2.1:53", "[::1]:60911"} {
		mapped := netip.MustParseAddrPort(addr)
		raw, err := signCandidates(a, b, signer, candidateSet{LAN: []netip.AddrPort{}, Mapped: &mapped})
		if err != nil {
			t.Fatal(err)
		}
		var st discoveryFrame
		if err = protocol.WriteDatagram(&st, raw); err != nil {
			t.Fatal(err)
		}
		got, err := readCandidates(&st, b, a, pin)
		if addr == "192.0.2.1:60911" {
			if err != nil || got.Mapped == nil || *got.Mapped != mapped {
				t.Fatalf("lost signed candidate %v: %v", got, err)
			}
		} else if err == nil {
			t.Fatalf("accepted %s", addr)
		}
	}
}
